"""Unit tests for OAuth2Flow."""

import time
from unittest.mock import Mock, patch, MagicMock

import pytest

from prometheus_mcp_server.auth.oauth_flow import OAuth2Flow
from prometheus_mcp_server.auth.token_manager import TokenData
from prometheus_mcp_server.auth.exceptions import (
    OAuth2ConfigurationError,
    OAuth2AuthenticationError,
)


@pytest.fixture
def mock_discovery():
    """Mock OIDC discovery document."""
    return {
        "authorization_endpoint": "https://test.okta.com/oauth2/default/v1/authorize",
        "token_endpoint": "https://test.okta.com/oauth2/default/v1/token",
        "jwks_uri": "https://test.okta.com/oauth2/default/v1/keys",
    }


@pytest.fixture
def oauth_flow(mock_discovery):
    """Create an OAuth2Flow instance with mocked discovery."""
    with patch("prometheus_mcp_server.auth.oauth_flow.requests.get") as mock_get:
        mock_response = Mock()
        mock_response.json.return_value = mock_discovery
        mock_get.return_value = mock_response

        flow = OAuth2Flow(
            issuer_url="https://test.okta.com/oauth2/default",
            client_id="test-client-id",
            client_secret="test-client-secret",
            redirect_uri="http://localhost:8765/callback",
            scopes=["openid", "profile", "email"],
        )
        return flow


class TestOAuth2Flow:
    """Test OAuth2Flow class."""

    def test_init_success(self, oauth_flow):
        """Test OAuth2Flow initialization."""
        assert oauth_flow.issuer_url == "https://test.okta.com/oauth2/default"
        assert oauth_flow.client_id == "test-client-id"
        assert oauth_flow.client_secret == "test-client-secret"
        assert oauth_flow.redirect_uri == "http://localhost:8765/callback"
        assert oauth_flow.scopes == ["openid", "profile", "email"]

    def test_init_missing_issuer_url(self):
        """Test initialization with missing issuer URL."""
        with pytest.raises(OAuth2ConfigurationError, match="issuer_url is required"):
            OAuth2Flow(
                issuer_url="",
                client_id="test-client-id",
            )

    def test_init_missing_client_id(self):
        """Test initialization with missing client ID."""
        with patch("prometheus_mcp_server.auth.oauth_flow.requests.get"):
            with pytest.raises(OAuth2ConfigurationError, match="client_id is required"):
                OAuth2Flow(
                    issuer_url="https://test.okta.com/oauth2/default",
                    client_id="",
                )

    @patch("prometheus_mcp_server.auth.oauth_flow.requests.get")
    def test_init_discovery_failure(self, mock_get):
        """Test initialization with discovery failure."""
        mock_get.side_effect = Exception("Network error")

        with pytest.raises(OAuth2ConfigurationError, match="Failed to fetch OIDC discovery"):
            OAuth2Flow(
                issuer_url="https://test.okta.com/oauth2/default",
                client_id="test-client-id",
            )

    def test_generate_pkce_pair(self, oauth_flow):
        """Test PKCE pair generation."""
        code_verifier, code_challenge = oauth_flow.generate_pkce_pair()

        # Verify code_verifier is base64url encoded
        assert len(code_verifier) >= 43
        assert len(code_verifier) <= 128
        assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in code_verifier)

        # Verify code_challenge is base64url encoded
        assert len(code_challenge) == 43  # SHA256 hash is 32 bytes, base64url is 43 chars
        assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in code_challenge)

    def test_build_authorization_url(self, oauth_flow):
        """Test building authorization URL."""
        auth_url, state, code_verifier = oauth_flow.build_authorization_url()

        # Verify URL components
        assert auth_url.startswith("https://test.okta.com/oauth2/default/v1/authorize?")
        assert f"client_id={oauth_flow.client_id}" in auth_url
        assert "response_type=code" in auth_url
        # redirect_uri is URL-encoded, so check for encoded version
        assert "redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcallback" in auth_url
        assert "scope=openid+profile+email" in auth_url
        assert f"state={state}" in auth_url
        assert "code_challenge=" in auth_url
        assert "code_challenge_method=S256" in auth_url

        # Verify state is base64url encoded
        assert len(state) >= 43

        # Verify code_verifier
        assert len(code_verifier) >= 43

    @patch("prometheus_mcp_server.auth.oauth_flow.requests.post")
    def test_exchange_code_for_tokens_success(self, mock_post, oauth_flow):
        """Test successful authorization code exchange."""
        # Mock token response
        mock_response = Mock()
        mock_response.json.return_value = {
            "access_token": "test-access-token",
            "refresh_token": "test-refresh-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "id_token": "test-id-token",
            "scope": "openid profile email",
        }
        mock_post.return_value = mock_response

        # Exchange code
        token_data = oauth_flow.exchange_code_for_tokens("test-auth-code", "test-code-verifier")

        # Verify token data
        assert token_data.access_token == "test-access-token"
        assert token_data.refresh_token == "test-refresh-token"
        assert token_data.token_type == "Bearer"
        assert token_data.id_token == "test-id-token"
        assert token_data.scope == "openid profile email"

        # Verify expiry is in the future
        assert token_data.expires_at > time.time()

        # Verify request was made correctly
        mock_post.assert_called_once()
        call_kwargs = mock_post.call_args[1]
        assert call_kwargs["data"]["grant_type"] == "authorization_code"
        assert call_kwargs["data"]["code"] == "test-auth-code"
        assert call_kwargs["data"]["code_verifier"] == "test-code-verifier"

    @patch("prometheus_mcp_server.auth.oauth_flow.requests.post")
    def test_exchange_code_for_tokens_failure(self, mock_post, oauth_flow):
        """Test failed authorization code exchange."""
        import requests
        mock_post.side_effect = requests.exceptions.RequestException("Network error")

        with pytest.raises(OAuth2AuthenticationError, match="Token exchange failed"):
            oauth_flow.exchange_code_for_tokens("test-auth-code", "test-code-verifier")

    @patch("prometheus_mcp_server.auth.oauth_flow.webbrowser.open")
    @patch.object(OAuth2Flow, "exchange_code_for_tokens")
    def test_authenticate_success(self, mock_exchange, mock_browser, oauth_flow, tmp_path):
        """Test successful authentication flow."""
        # Setup token manager with temp file
        from prometheus_mcp_server.auth.token_manager import TokenManager

        token_file = str(tmp_path / "tokens.json")
        oauth_flow.token_manager = TokenManager(
            token_file_path=token_file,
            issuer_url=oauth_flow.issuer_url,
            client_id=oauth_flow.client_id,
            client_secret=oauth_flow.client_secret,
        )

        # Mock callback server
        with patch("prometheus_mcp_server.auth.oauth_flow.CallbackServer") as mock_callback_class:
            mock_callback = Mock()
            mock_callback.start_and_wait_for_callback.return_value = ("test-auth-code", "test-state")
            mock_callback_class.return_value = mock_callback

            # Mock token exchange
            token_data = TokenData(
                access_token="test-access-token",
                refresh_token="test-refresh-token",
                expires_at=time.time() + 3600,
                token_type="Bearer",
            )
            mock_exchange.return_value = token_data

            # Authenticate
            with patch.object(oauth_flow, "build_authorization_url") as mock_build_url:
                mock_build_url.return_value = (
                    "https://test.okta.com/authorize",
                    "test-state",
                    "test-code-verifier"
                )
                result = oauth_flow.authenticate()

            # Verify browser was opened
            mock_browser.assert_called_once()

            # Verify token data was returned
            assert result.access_token == "test-access-token"

    @patch("prometheus_mcp_server.auth.oauth_flow.webbrowser.open")
    def test_authenticate_state_mismatch(self, mock_browser, oauth_flow):
        """Test authentication with state parameter mismatch."""
        with patch("prometheus_mcp_server.auth.oauth_flow.CallbackServer") as mock_callback_class:
            mock_callback = Mock()
            # Return different state than expected
            mock_callback.start_and_wait_for_callback.return_value = ("test-auth-code", "wrong-state")
            mock_callback_class.return_value = mock_callback

            with patch.object(oauth_flow, "build_authorization_url") as mock_build_url:
                mock_build_url.return_value = (
                    "https://test.okta.com/authorize",
                    "expected-state",
                    "test-code-verifier"
                )

                with pytest.raises(OAuth2AuthenticationError, match="State parameter mismatch"):
                    oauth_flow.authenticate()

    def test_get_valid_token_cached(self, oauth_flow, tmp_path):
        """Test getting valid token from cache."""
        # Setup token manager with valid token
        from prometheus_mcp_server.auth.token_manager import TokenManager

        token_file = str(tmp_path / "tokens.json")
        token_manager = TokenManager(
            token_file_path=token_file,
            issuer_url=oauth_flow.issuer_url,
            client_id=oauth_flow.client_id,
        )
        oauth_flow.token_manager = token_manager

        # Save valid token
        token_data = TokenData(
            access_token="cached-access-token",
            refresh_token="cached-refresh-token",
            expires_at=time.time() + 3600,  # Valid for 1 hour
        )
        token_manager.save_tokens(token_data)

        # Get valid token
        access_token = oauth_flow.get_valid_token()
        assert access_token == "cached-access-token"

    def test_get_valid_token_no_token_manager(self, oauth_flow):
        """Test getting valid token without token manager."""
        oauth_flow.token_manager = None

        with pytest.raises(OAuth2ConfigurationError, match="TokenManager not configured"):
            oauth_flow.get_valid_token()
