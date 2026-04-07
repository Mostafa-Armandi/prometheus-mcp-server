"""Unit tests for TokenManager."""

import json
import os
import tempfile
import time
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock

import pytest

from prometheus_mcp_server.auth.token_manager import TokenManager, TokenData
from prometheus_mcp_server.auth.exceptions import TokenRefreshError, TokenValidationError


@pytest.fixture
def temp_token_file(tmp_path):
    """Create a temporary token file path."""
    return str(tmp_path / "tokens.json")


@pytest.fixture
def token_manager(temp_token_file):
    """Create a TokenManager instance with temporary file."""
    return TokenManager(
        token_file_path=temp_token_file,
        issuer_url="https://test.okta.com/oauth2/default",
        client_id="test-client-id",
        client_secret="test-client-secret",
    )


@pytest.fixture
def sample_token_data():
    """Create sample token data."""
    return TokenData(
        access_token="test-access-token",
        refresh_token="test-refresh-token",
        expires_at=time.time() + 3600,  # Expires in 1 hour
        token_type="Bearer",
        id_token="test-id-token",
        scope="openid profile email",
    )


class TestTokenData:
    """Test TokenData dataclass."""

    def test_to_dict(self, sample_token_data):
        """Test converting TokenData to dictionary."""
        data_dict = sample_token_data.to_dict()
        assert data_dict["access_token"] == "test-access-token"
        assert data_dict["refresh_token"] == "test-refresh-token"
        assert data_dict["token_type"] == "Bearer"

    def test_from_dict(self, sample_token_data):
        """Test creating TokenData from dictionary."""
        data_dict = sample_token_data.to_dict()
        token_data = TokenData.from_dict(data_dict)
        assert token_data.access_token == sample_token_data.access_token
        assert token_data.refresh_token == sample_token_data.refresh_token
        assert token_data.expires_at == sample_token_data.expires_at


class TestTokenManager:
    """Test TokenManager class."""

    def test_init(self, token_manager, temp_token_file):
        """Test TokenManager initialization."""
        assert token_manager.token_file_path == Path(temp_token_file)
        assert token_manager.issuer_url == "https://test.okta.com/oauth2/default"
        assert token_manager.client_id == "test-client-id"
        assert token_manager.client_secret == "test-client-secret"

    def test_init_creates_parent_directory(self, tmp_path):
        """Test that TokenManager creates parent directory if it doesn't exist."""
        token_file = str(tmp_path / "subdir" / "tokens.json")
        manager = TokenManager(
            token_file_path=token_file,
            issuer_url="https://test.okta.com/oauth2/default",
            client_id="test-client-id",
        )
        assert manager.token_file_path.parent.exists()

    def test_save_tokens(self, token_manager, sample_token_data):
        """Test saving tokens to file."""
        token_manager.save_tokens(sample_token_data)

        # Check file exists
        assert token_manager.token_file_path.exists()

        # Check file permissions (0600)
        file_stat = os.stat(token_manager.token_file_path)
        file_mode = oct(file_stat.st_mode)[-3:]
        assert file_mode == "600", f"Expected file mode 600, got {file_mode}"

        # Check file content
        with open(token_manager.token_file_path, "r") as f:
            saved_data = json.load(f)
        assert saved_data["access_token"] == sample_token_data.access_token
        assert saved_data["refresh_token"] == sample_token_data.refresh_token

    def test_load_tokens(self, token_manager, sample_token_data):
        """Test loading tokens from file."""
        # Save tokens first
        token_manager.save_tokens(sample_token_data)

        # Load tokens
        loaded_tokens = token_manager.load_tokens()
        assert loaded_tokens is not None
        assert loaded_tokens.access_token == sample_token_data.access_token
        assert loaded_tokens.refresh_token == sample_token_data.refresh_token

    def test_load_tokens_nonexistent_file(self, token_manager):
        """Test loading tokens when file doesn't exist."""
        tokens = token_manager.load_tokens()
        assert tokens is None

    def test_load_tokens_invalid_json(self, token_manager):
        """Test loading tokens with invalid JSON."""
        # Write invalid JSON
        token_manager.token_file_path.parent.mkdir(parents=True, exist_ok=True)
        with open(token_manager.token_file_path, "w") as f:
            f.write("invalid json")

        tokens = token_manager.load_tokens()
        assert tokens is None

    def test_is_token_valid(self, token_manager, sample_token_data):
        """Test checking if token is valid."""
        # Save tokens with future expiry
        token_manager.save_tokens(sample_token_data)
        assert token_manager.is_token_valid()

    def test_is_token_valid_expired(self, token_manager, sample_token_data):
        """Test checking if token is expired."""
        # Save tokens with past expiry
        sample_token_data.expires_at = time.time() - 3600  # Expired 1 hour ago
        token_manager.save_tokens(sample_token_data)
        assert not token_manager.is_token_valid()

    def test_is_token_valid_buffer(self, token_manager, sample_token_data):
        """Test token validity with expiry buffer."""
        # Token expires in 30 seconds (within 60s buffer)
        sample_token_data.expires_at = time.time() + 30
        token_manager.save_tokens(sample_token_data)
        assert not token_manager.is_token_valid(buffer_seconds=60)

    def test_is_token_valid_no_tokens(self, token_manager):
        """Test is_token_valid when no tokens exist."""
        assert not token_manager.is_token_valid()

    def test_needs_refresh(self, token_manager, sample_token_data):
        """Test checking if token needs refresh."""
        # Token expires in 4 minutes (within 5 minute threshold)
        sample_token_data.expires_at = time.time() + 240
        token_manager.save_tokens(sample_token_data)
        assert token_manager.needs_refresh(threshold_seconds=300)

    def test_needs_refresh_not_needed(self, token_manager, sample_token_data):
        """Test needs_refresh when refresh is not needed."""
        # Token expires in 1 hour (outside 5 minute threshold)
        token_manager.save_tokens(sample_token_data)
        assert not token_manager.needs_refresh(threshold_seconds=300)

    def test_needs_refresh_no_tokens(self, token_manager):
        """Test needs_refresh when no tokens exist."""
        assert not token_manager.needs_refresh()

    def test_needs_refresh_no_refresh_token(self, token_manager, sample_token_data):
        """Test needs_refresh when no refresh token exists."""
        sample_token_data.refresh_token = None
        sample_token_data.expires_at = time.time() + 240
        token_manager.save_tokens(sample_token_data)
        assert not token_manager.needs_refresh()

    @patch("prometheus_mcp_server.auth.token_manager.requests.post")
    def test_refresh_access_token_success(self, mock_post, token_manager, sample_token_data):
        """Test successful token refresh."""
        # Save initial tokens
        token_manager.save_tokens(sample_token_data)

        # Mock token endpoint
        token_manager._token_endpoint = "https://test.okta.com/oauth2/default/v1/token"

        # Mock refresh response
        mock_response = Mock()
        mock_response.json.return_value = {
            "access_token": "new-access-token",
            "refresh_token": "new-refresh-token",
            "expires_in": 3600,
            "token_type": "Bearer",
        }
        mock_post.return_value = mock_response

        # Refresh tokens
        new_tokens = token_manager.refresh_access_token()

        assert new_tokens.access_token == "new-access-token"
        assert new_tokens.refresh_token == "new-refresh-token"

        # Verify tokens were saved
        loaded_tokens = token_manager.load_tokens()
        assert loaded_tokens.access_token == "new-access-token"

    def test_refresh_access_token_no_tokens(self, token_manager):
        """Test refresh when no tokens exist."""
        with pytest.raises(TokenRefreshError, match="No refresh token available"):
            token_manager.refresh_access_token()

    def test_refresh_access_token_no_refresh_token(self, token_manager, sample_token_data):
        """Test refresh when no refresh token exists."""
        sample_token_data.refresh_token = None
        token_manager.save_tokens(sample_token_data)

        with pytest.raises(TokenRefreshError, match="No refresh token available"):
            token_manager.refresh_access_token()

    @patch("prometheus_mcp_server.auth.token_manager.requests.post")
    def test_refresh_access_token_request_failure(self, mock_post, token_manager, sample_token_data):
        """Test token refresh with request failure."""
        import requests
        token_manager.save_tokens(sample_token_data)
        token_manager._token_endpoint = "https://test.okta.com/oauth2/default/v1/token"

        # Mock request failure with requests exception
        mock_post.side_effect = requests.exceptions.RequestException("Network error")

        with pytest.raises(TokenRefreshError, match="Token refresh failed"):
            token_manager.refresh_access_token()

    @patch("prometheus_mcp_server.auth.token_manager.requests.get")
    def test_fetch_oidc_discovery(self, mock_get, token_manager):
        """Test fetching OIDC discovery document."""
        mock_response = Mock()
        mock_response.json.return_value = {
            "authorization_endpoint": "https://test.okta.com/oauth2/default/v1/authorize",
            "token_endpoint": "https://test.okta.com/oauth2/default/v1/token",
            "jwks_uri": "https://test.okta.com/oauth2/default/v1/keys",
        }
        mock_get.return_value = mock_response

        discovery = token_manager._fetch_oidc_discovery()
        assert "authorization_endpoint" in discovery
        assert "token_endpoint" in discovery

    @patch("prometheus_mcp_server.auth.token_manager.requests.get")
    def test_fetch_oidc_discovery_failure(self, mock_get, token_manager):
        """Test OIDC discovery fetch failure."""
        mock_get.side_effect = Exception("Network error")

        with pytest.raises(TokenValidationError, match="Failed to fetch OIDC discovery"):
            token_manager._fetch_oidc_discovery()

    @patch("prometheus_mcp_server.auth.token_manager.requests.get")
    def test_token_endpoint_property(self, mock_get, token_manager):
        """Test token_endpoint property with lazy loading."""
        mock_response = Mock()
        mock_response.json.return_value = {
            "token_endpoint": "https://test.okta.com/oauth2/default/v1/token",
        }
        mock_get.return_value = mock_response

        endpoint = token_manager.token_endpoint
        assert endpoint == "https://test.okta.com/oauth2/default/v1/token"

    @patch("prometheus_mcp_server.auth.token_manager.requests.get")
    def test_jwks_uri_property(self, mock_get, token_manager):
        """Test jwks_uri property with lazy loading."""
        mock_response = Mock()
        mock_response.json.return_value = {
            "jwks_uri": "https://test.okta.com/oauth2/default/v1/keys",
        }
        mock_get.return_value = mock_response

        jwks_uri = token_manager.jwks_uri
        assert jwks_uri == "https://test.okta.com/oauth2/default/v1/keys"
