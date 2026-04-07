"""OAuth2 Authorization Code Flow with PKCE."""

import base64
import hashlib
import secrets
import time
import webbrowser
from typing import Dict, List, Optional, Tuple, Any
from urllib.parse import urlencode

import requests

from prometheus_mcp_server.logging_config import get_logger
from .callback_server import CallbackServer
from .token_manager import TokenManager, TokenData
from .exceptions import (
    OAuth2AuthenticationError,
    OAuth2ConfigurationError,
    TokenRefreshError,
)

logger = get_logger()


class OAuth2Flow:
    """OAuth2 Authorization Code Flow with PKCE."""

    def __init__(
        self,
        issuer_url: str,
        client_id: str,
        client_secret: Optional[str] = None,
        redirect_uri: str = "http://localhost:8765/callback",
        scopes: Optional[List[str]] = None,
        token_manager: Optional[TokenManager] = None,
    ):
        """Initialize OAuth2 flow.

        Args:
            issuer_url: OAuth2 issuer URL (e.g., https://your-domain.okta.com/oauth2/default)
            client_id: OAuth2 client ID
            client_secret: OAuth2 client secret (optional for public clients)
            redirect_uri: Redirect URI for OAuth2 callback (default: http://localhost:8765/callback)
            scopes: List of OAuth2 scopes to request (default: ["openid", "profile", "email"])
            token_manager: TokenManager instance (optional, will be created if not provided)
        """
        self.issuer_url = issuer_url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes or ["openid", "profile", "email"]

        # Validate configuration
        if not self.issuer_url:
            raise OAuth2ConfigurationError("issuer_url is required")
        if not self.client_id:
            raise OAuth2ConfigurationError("client_id is required")
        if not self.redirect_uri:
            raise OAuth2ConfigurationError("redirect_uri is required")

        # Fetch OIDC discovery document
        self._discovery = self._fetch_oidc_discovery()
        self.authorization_endpoint = self._discovery.get("authorization_endpoint")
        self.token_endpoint = self._discovery.get("token_endpoint")
        self.jwks_uri = self._discovery.get("jwks_uri")

        if not self.authorization_endpoint or not self.token_endpoint:
            raise OAuth2ConfigurationError("Invalid OIDC discovery document: missing required endpoints")

        # Initialize or use provided token manager
        if token_manager:
            self.token_manager = token_manager
        else:
            # This will be set later when token_file_path is known
            self.token_manager = None

        logger.info("OAuth2Flow initialized", issuer=self.issuer_url, client_id=self.client_id)

    def _fetch_oidc_discovery(self) -> Dict[str, Any]:
        """Fetch OIDC discovery document from issuer.

        Returns:
            OIDC discovery document

        Raises:
            OAuth2ConfigurationError: If discovery fails
        """
        discovery_url = f"{self.issuer_url}/.well-known/openid-configuration"
        try:
            logger.debug("Fetching OIDC discovery document", url=discovery_url)
            response = requests.get(discovery_url, timeout=10)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error("Failed to fetch OIDC discovery document", error=str(e))
            raise OAuth2ConfigurationError(f"Failed to fetch OIDC discovery: {e}")

    def generate_pkce_pair(self) -> Tuple[str, str]:
        """Generate PKCE code_verifier and code_challenge.

        Returns:
            Tuple of (code_verifier, code_challenge)
        """
        # Generate random code_verifier (43-128 characters)
        code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("utf-8").rstrip("=")

        # Generate code_challenge = base64url(sha256(code_verifier))
        code_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("utf-8")).digest())
            .decode("utf-8")
            .rstrip("=")
        )

        logger.debug("Generated PKCE pair")
        return code_verifier, code_challenge

    def build_authorization_url(self) -> Tuple[str, str, str]:
        """Build authorization URL with PKCE and state.

        Returns:
            Tuple of (authorization_url, state, code_verifier)
        """
        # Generate state for CSRF protection
        state = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("utf-8").rstrip("=")

        # Generate PKCE pair
        code_verifier, code_challenge = self.generate_pkce_pair()

        # Build authorization URL
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(self.scopes),
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }

        authorization_url = f"{self.authorization_endpoint}?{urlencode(params)}"
        logger.debug("Built authorization URL", state=state)

        return authorization_url, state, code_verifier

    def exchange_code_for_tokens(self, code: str, code_verifier: str) -> TokenData:
        """Exchange authorization code for tokens.

        Args:
            code: Authorization code from callback
            code_verifier: PKCE code verifier

        Returns:
            TokenData with access token and refresh token

        Raises:
            OAuth2AuthenticationError: If token exchange fails
        """
        try:
            logger.info("Exchanging authorization code for tokens")

            data = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "client_id": self.client_id,
                "code_verifier": code_verifier,
            }

            if self.client_secret:
                data["client_secret"] = self.client_secret

            response = requests.post(
                self.token_endpoint,
                data=data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=10,
            )
            response.raise_for_status()
            token_response = response.json()

            # Calculate expiry timestamp
            expires_in = token_response.get("expires_in", 3600)
            expires_at = time.time() + expires_in

            # Create TokenData
            token_data = TokenData(
                access_token=token_response["access_token"],
                refresh_token=token_response.get("refresh_token"),
                expires_at=expires_at,
                token_type=token_response.get("token_type", "Bearer"),
                id_token=token_response.get("id_token"),
                scope=token_response.get("scope"),
            )

            logger.info("Successfully exchanged code for tokens", expires_in=expires_in)
            return token_data

        except requests.exceptions.RequestException as e:
            logger.error("Failed to exchange authorization code", error=str(e))
            if hasattr(e.response, "text"):
                logger.error("Token endpoint response", response=e.response.text)
            raise OAuth2AuthenticationError(f"Token exchange failed: {e}")

    def authenticate(self) -> TokenData:
        """Execute full OAuth2 authentication flow.

        This method:
        1. Builds authorization URL with PKCE
        2. Opens browser to authorization URL
        3. Starts local callback server
        4. Waits for callback with authorization code
        5. Validates state parameter
        6. Exchanges code for tokens
        7. Saves tokens via token_manager
        8. Returns TokenData

        Returns:
            TokenData with access token and refresh token

        Raises:
            OAuth2AuthenticationError: If authentication fails
        """
        logger.info("Starting OAuth2 authentication flow")

        # Build authorization URL
        authorization_url, expected_state, code_verifier = self.build_authorization_url()

        # Parse port from redirect_uri
        from urllib.parse import urlparse
        parsed_uri = urlparse(self.redirect_uri)
        callback_port = parsed_uri.port or 8765

        # Start callback server
        callback_server = CallbackServer(port=callback_port, timeout=300)

        logger.info("Opening browser for authentication", url=authorization_url)
        print(f"\nOpening browser for authentication...")
        print(f"If the browser doesn't open automatically, please visit:\n{authorization_url}\n")

        # Open browser
        webbrowser.open(authorization_url)

        # Wait for callback
        try:
            authorization_code, received_state = callback_server.start_and_wait_for_callback()
        except OAuth2AuthenticationError as e:
            logger.error("Callback failed", error=str(e))
            raise

        # Validate state parameter (CSRF protection)
        if received_state != expected_state:
            logger.error("State parameter mismatch", expected=expected_state, received=received_state)
            raise OAuth2AuthenticationError("State parameter mismatch (possible CSRF attack)")

        logger.info("State parameter validated successfully")

        # Exchange code for tokens
        token_data = self.exchange_code_for_tokens(authorization_code, code_verifier)

        # Save tokens if token_manager is available
        if self.token_manager:
            self.token_manager.save_tokens(token_data)
            logger.info("Tokens saved successfully")

        logger.info("OAuth2 authentication completed successfully")
        print("\n✓ Authentication successful! Tokens have been saved.\n")

        return token_data

    def get_valid_token(self) -> str:
        """Get valid access token, refreshing if needed.

        This method:
        1. Checks if tokens exist and are valid
        2. If expired or needs refresh, refreshes the token
        3. If no tokens exist or refresh fails, triggers full authentication
        4. Returns valid access token

        Returns:
            Valid access token

        Raises:
            OAuth2AuthenticationError: If unable to get valid token
        """
        if not self.token_manager:
            raise OAuth2ConfigurationError("TokenManager not configured")

        # Check if tokens exist and are valid
        if self.token_manager.is_token_valid():
            tokens = self.token_manager.load_tokens()
            logger.debug("Using cached valid token")
            return tokens.access_token

        # Check if tokens need refresh
        if self.token_manager.needs_refresh():
            try:
                logger.info("Token needs refresh, refreshing...")
                new_tokens = self.token_manager.refresh_access_token()
                return new_tokens.access_token
            except TokenRefreshError as e:
                logger.warning("Token refresh failed, falling back to full authentication", error=str(e))
                # Fall through to full authentication

        # No valid tokens, trigger full authentication
        logger.info("No valid tokens, triggering full authentication")
        token_data = self.authenticate()
        return token_data.access_token
