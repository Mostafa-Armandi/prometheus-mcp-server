"""Token management for OAuth2 authentication."""

import json
import os
import time
import tempfile
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional, Dict, Any
from urllib.parse import urljoin

import requests
from authlib.jose import JsonWebKey, jwt
from authlib.jose.errors import JoseError

from prometheus_mcp_server.logging_config import get_logger
from .exceptions import TokenRefreshError, TokenValidationError

logger = get_logger()


@dataclass
class TokenData:
    """OAuth2 token information."""
    access_token: str
    expires_at: float  # Unix timestamp
    refresh_token: Optional[str] = None
    token_type: str = "Bearer"
    id_token: Optional[str] = None
    scope: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TokenData":
        """Create TokenData from dictionary."""
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


class TokenManager:
    """Manages OAuth2 token lifecycle including storage, refresh, and validation."""

    def __init__(
        self,
        token_file_path: str,
        issuer_url: str,
        client_id: str,
        client_secret: Optional[str] = None,
        token_endpoint: Optional[str] = None,
        jwks_uri: Optional[str] = None,
    ):
        """Initialize TokenManager.

        Args:
            token_file_path: Path to token storage file (e.g., ~/.prometheus-mcp/tokens.json)
            issuer_url: OAuth2 issuer URL (e.g., https://your-domain.okta.com/oauth2/default)
            client_id: OAuth2 client ID
            client_secret: OAuth2 client secret (optional for public clients)
            token_endpoint: Token endpoint URL (optional, will be discovered if not provided)
            jwks_uri: JWKS endpoint URL (optional, will be discovered if not provided)
        """
        self.token_file_path = Path(os.path.expanduser(token_file_path))
        self.issuer_url = issuer_url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self._token_endpoint = token_endpoint
        self._jwks_uri = jwks_uri
        self._jwks_cache: Optional[Dict[str, Any]] = None

        # Ensure parent directory exists
        self.token_file_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def token_endpoint(self) -> str:
        """Get token endpoint URL (with lazy discovery)."""
        if not self._token_endpoint:
            discovery = self._fetch_oidc_discovery()
            self._token_endpoint = discovery.get("token_endpoint")
            if not self._token_endpoint:
                raise TokenValidationError("token_endpoint not found in OIDC discovery document")
        return self._token_endpoint

    @property
    def jwks_uri(self) -> str:
        """Get JWKS URI (with lazy discovery)."""
        if not self._jwks_uri:
            discovery = self._fetch_oidc_discovery()
            self._jwks_uri = discovery.get("jwks_uri")
            if not self._jwks_uri:
                raise TokenValidationError("jwks_uri not found in OIDC discovery document")
        return self._jwks_uri

    def _fetch_oidc_discovery(self) -> Dict[str, Any]:
        """Fetch OIDC discovery document from issuer."""
        discovery_url = f"{self.issuer_url}/.well-known/openid-configuration"
        try:
            logger.debug("Fetching OIDC discovery document", url=discovery_url)
            response = requests.get(discovery_url, timeout=10)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error("Failed to fetch OIDC discovery document", error=str(e))
            raise TokenValidationError(f"Failed to fetch OIDC discovery: {e}")

    def save_tokens(self, token_data: TokenData) -> None:
        """Save tokens to file with secure permissions (0600).

        Uses atomic write (write to temp file, then rename) to prevent corruption.

        Args:
            token_data: Token data to save
        """
        try:
            # Write to temporary file first (atomic write)
            with tempfile.NamedTemporaryFile(
                mode="w",
                dir=self.token_file_path.parent,
                delete=False,
                suffix=".tmp",
            ) as temp_file:
                json.dump(token_data.to_dict(), temp_file, indent=2)
                temp_path = temp_file.name

            # Set secure permissions (owner read/write only)
            os.chmod(temp_path, 0o600)

            # Atomic rename
            os.replace(temp_path, self.token_file_path)

            logger.info("Tokens saved successfully", path=str(self.token_file_path))
        except Exception as e:
            logger.error("Failed to save tokens", error=str(e))
            raise

    def load_tokens(self) -> Optional[TokenData]:
        """Load tokens from file.

        Returns:
            TokenData if tokens exist and are valid, None otherwise
        """
        if not self.token_file_path.exists():
            logger.debug("Token file does not exist", path=str(self.token_file_path))
            return None

        try:
            with open(self.token_file_path, "r") as f:
                data = json.load(f)
            token_data = TokenData.from_dict(data)
            logger.debug("Tokens loaded successfully", expires_at=token_data.expires_at)
            return token_data
        except Exception as e:
            logger.error("Failed to load tokens", error=str(e))
            return None

    def is_token_valid(self, buffer_seconds: int = 60) -> bool:
        """Check if stored token is valid and not expired.

        Args:
            buffer_seconds: Buffer time before expiry to consider token invalid (default: 60s)

        Returns:
            True if token exists and is valid, False otherwise
        """
        tokens = self.load_tokens()
        if not tokens:
            return False

        current_time = time.time()
        return tokens.expires_at > (current_time + buffer_seconds)

    def needs_refresh(self, threshold_seconds: int = 300) -> bool:
        """Check if token needs refresh (expires soon).

        Args:
            threshold_seconds: Time threshold before expiry to trigger refresh (default: 5 minutes)

        Returns:
            True if token exists and expires within threshold, False otherwise
        """
        tokens = self.load_tokens()
        if not tokens or not tokens.refresh_token:
            return False

        current_time = time.time()
        time_until_expiry = tokens.expires_at - current_time
        return 0 < time_until_expiry <= threshold_seconds

    def refresh_access_token(self) -> TokenData:
        """Refresh access token using refresh token.

        Returns:
            New TokenData with refreshed tokens

        Raises:
            TokenRefreshError: If refresh fails
        """
        tokens = self.load_tokens()
        if not tokens or not tokens.refresh_token:
            raise TokenRefreshError("No refresh token available")

        try:
            logger.info("Refreshing access token")

            data = {
                "grant_type": "refresh_token",
                "refresh_token": tokens.refresh_token,
                "client_id": self.client_id,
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

            # Create new TokenData
            new_tokens = TokenData(
                access_token=token_response["access_token"],
                refresh_token=token_response.get("refresh_token", tokens.refresh_token),  # Use old if not provided
                expires_at=expires_at,
                token_type=token_response.get("token_type", "Bearer"),
                id_token=token_response.get("id_token"),
                scope=token_response.get("scope"),
            )

            # Save new tokens
            self.save_tokens(new_tokens)
            logger.info("Access token refreshed successfully")

            return new_tokens

        except requests.exceptions.RequestException as e:
            logger.error("Failed to refresh access token", error=str(e))
            raise TokenRefreshError(f"Token refresh failed: {e}")

    def _fetch_jwks(self) -> Dict[str, Any]:
        """Fetch JWKS from issuer (with caching).

        Returns:
            JWKS data
        """
        if self._jwks_cache:
            return self._jwks_cache

        try:
            logger.debug("Fetching JWKS", uri=self.jwks_uri)
            response = requests.get(self.jwks_uri, timeout=10)
            response.raise_for_status()
            self._jwks_cache = response.json()
            return self._jwks_cache
        except Exception as e:
            logger.error("Failed to fetch JWKS", error=str(e))
            raise TokenValidationError(f"Failed to fetch JWKS: {e}")

    def validate_token(self, token: str) -> Dict[str, Any]:
        """Validate JWT token signature and claims.

        Args:
            token: JWT token to validate

        Returns:
            Decoded token claims

        Raises:
            TokenValidationError: If validation fails
        """
        try:
            # Fetch JWKS
            jwks = self._fetch_jwks()

            # Decode and verify token
            claims = jwt.decode(token, JsonWebKey.import_key_set(jwks))

            # Validate claims
            claims.validate()

            # Verify issuer
            if claims.get("iss") != self.issuer_url:
                raise TokenValidationError(f"Invalid issuer: {claims.get('iss')}")

            # Verify audience (client_id)
            aud = claims.get("aud")
            if isinstance(aud, list):
                if self.client_id not in aud:
                    raise TokenValidationError(f"Invalid audience: {aud}")
            elif aud != self.client_id:
                raise TokenValidationError(f"Invalid audience: {aud}")

            logger.debug("Token validated successfully")
            return claims

        except JoseError as e:
            logger.error("Token validation failed", error=str(e))
            raise TokenValidationError(f"Token validation failed: {e}")
