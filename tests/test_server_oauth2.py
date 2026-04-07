"""Unit tests for OAuth2 integration in server.py."""

import os
from unittest.mock import Mock, patch, MagicMock

import pytest

from prometheus_mcp_server.auth.exceptions import OAuth2AuthenticationError


@pytest.fixture
def mock_env_oauth2(monkeypatch):
    """Set OAuth2 environment variables."""
    monkeypatch.setenv("PROMETHEUS_URL", "https://prometheus.example.com")
    monkeypatch.setenv("OAUTH2_ENABLED", "true")
    monkeypatch.setenv("OAUTH2_ISSUER_URL", "https://test.okta.com/oauth2/default")
    monkeypatch.setenv("OAUTH2_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("OAUTH2_CLIENT_SECRET", "test-client-secret")
    monkeypatch.setenv("OAUTH2_REDIRECT_URI", "http://localhost:8765/callback")
    monkeypatch.setenv("OAUTH2_SCOPES", "openid,profile,email")


@pytest.fixture(autouse=True)
def reset_oauth2_global():
    """Reset _oauth2_flow global before and after each test."""
    import prometheus_mcp_server.server as server_module
    server_module._oauth2_flow = None
    yield
    server_module._oauth2_flow = None


@pytest.fixture
def reload_server():
    """Reload server module to pick up environment changes."""
    import importlib
    import prometheus_mcp_server.server as server_module

    yield

    # Reload to reset global state
    importlib.reload(server_module)


class TestOAuth2Configuration:
    """Test OAuth2 configuration in server.py."""

    def test_config_oauth2_disabled_by_default(self):
        """Test that OAuth2 is disabled by default."""
        import importlib
        import prometheus_mcp_server.server as server_module

        # Reload with clean environment
        importlib.reload(server_module)

        assert server_module.config.oauth2_enabled is False

    def test_config_oauth2_enabled(self, mock_env_oauth2, reload_server):
        """Test OAuth2 configuration when enabled."""
        import importlib
        import prometheus_mcp_server.server as server_module

        with patch("prometheus_mcp_server.auth.oauth_flow.requests.get"):
            importlib.reload(server_module)

            assert server_module.config.oauth2_enabled is True
            assert server_module.config.oauth2_issuer_url == "https://test.okta.com/oauth2/default"
            assert server_module.config.oauth2_client_id == "test-client-id"
            assert server_module.config.oauth2_client_secret == "test-client-secret"
            assert server_module.config.oauth2_redirect_uri == "http://localhost:8765/callback"
            assert server_module.config.oauth2_scopes == ["openid", "profile", "email"]


class TestGetOAuth2Flow:
    """Test get_oauth2_flow function."""

    @patch("prometheus_mcp_server.server.config")
    def test_get_oauth2_flow_disabled(self, mock_config):
        """Test get_oauth2_flow when OAuth2 is disabled."""
        from prometheus_mcp_server.server import get_oauth2_flow

        mock_config.oauth2_enabled = False

        result = get_oauth2_flow()
        assert result is None

    @patch("prometheus_mcp_server.server.config")
    @patch("prometheus_mcp_server.auth.OAuth2Flow")
    @patch("prometheus_mcp_server.auth.TokenManager")
    def test_get_oauth2_flow_enabled(self, mock_token_manager_class, mock_oauth2_flow_class, mock_config):
        """Test get_oauth2_flow when OAuth2 is enabled."""
        from prometheus_mcp_server.server import get_oauth2_flow, _oauth2_flow

        # Reset global
        import prometheus_mcp_server.server as server_module
        server_module._oauth2_flow = None

        mock_config.oauth2_enabled = True
        mock_config.oauth2_issuer_url = "https://test.okta.com/oauth2/default"
        mock_config.oauth2_client_id = "test-client-id"
        mock_config.oauth2_client_secret = "test-client-secret"
        mock_config.oauth2_redirect_uri = "http://localhost:8765/callback"
        mock_config.oauth2_scopes = ["openid", "profile"]
        mock_config.oauth2_token_file = "~/.prometheus-mcp/tokens.json"

        result = get_oauth2_flow()

        # Verify TokenManager was created
        mock_token_manager_class.assert_called_once()

        # Verify OAuth2Flow was created
        mock_oauth2_flow_class.assert_called_once()
        assert result is not None


class TestGetPrometheusAuth:
    """Test get_prometheus_auth function with OAuth2."""

    @patch("prometheus_mcp_server.server.config")
    def test_get_prometheus_auth_no_auth(self, mock_config):
        """Test get_prometheus_auth with no authentication."""
        from prometheus_mcp_server.server import get_prometheus_auth

        # Reset global
        import prometheus_mcp_server.server as server_module
        server_module._oauth2_flow = None

        mock_config.oauth2_enabled = False
        mock_config.token = ""
        mock_config.username = ""
        mock_config.password = ""

        result = get_prometheus_auth()
        assert result is None

    @patch("prometheus_mcp_server.server.config")
    @patch("prometheus_mcp_server.server.get_oauth2_flow")
    def test_get_prometheus_auth_oauth2(self, mock_get_flow, mock_config):
        """Test get_prometheus_auth with OAuth2."""
        from prometheus_mcp_server.server import get_prometheus_auth

        mock_config.oauth2_enabled = True
        mock_config.token = ""
        mock_config.username = ""

        # Mock OAuth2 flow
        mock_flow = Mock()
        mock_flow.get_valid_token.return_value = "oauth2-access-token"
        mock_get_flow.return_value = mock_flow

        result = get_prometheus_auth()

        assert result == {"Authorization": "Bearer oauth2-access-token"}
        mock_flow.get_valid_token.assert_called_once()

    @patch("prometheus_mcp_server.server.config")
    @patch("prometheus_mcp_server.server.get_oauth2_flow")
    def test_get_prometheus_auth_oauth2_fallback_to_token(self, mock_get_flow, mock_config):
        """Test fallback to bearer token when OAuth2 fails."""
        from prometheus_mcp_server.server import get_prometheus_auth

        mock_config.oauth2_enabled = True
        mock_config.token = "fallback-token"
        mock_config.username = ""

        # Mock OAuth2 flow failure
        mock_flow = Mock()
        mock_flow.get_valid_token.side_effect = Exception("OAuth2 failed")
        mock_get_flow.return_value = mock_flow

        result = get_prometheus_auth()

        assert result == {"Authorization": "Bearer fallback-token"}

    @patch("prometheus_mcp_server.server.config")
    def test_get_prometheus_auth_bearer_token(self, mock_config):
        """Test get_prometheus_auth with bearer token."""
        from prometheus_mcp_server.server import get_prometheus_auth

        # Reset global
        import prometheus_mcp_server.server as server_module
        server_module._oauth2_flow = None

        mock_config.oauth2_enabled = False
        mock_config.token = "static-bearer-token"
        mock_config.username = ""

        result = get_prometheus_auth()

        assert result == {"Authorization": "Bearer static-bearer-token"}

    @patch("prometheus_mcp_server.server.config")
    @patch("prometheus_mcp_server.server.requests.auth.HTTPBasicAuth")
    def test_get_prometheus_auth_basic_auth(self, mock_basic_auth, mock_config):
        """Test get_prometheus_auth with basic authentication."""
        from prometheus_mcp_server.server import get_prometheus_auth

        # Reset global
        import prometheus_mcp_server.server as server_module
        server_module._oauth2_flow = None

        mock_config.oauth2_enabled = False
        mock_config.token = ""
        mock_config.username = "test-user"
        mock_config.password = "test-pass"

        result = get_prometheus_auth()

        mock_basic_auth.assert_called_once_with("test-user", "test-pass")


class TestMakePrometheusRequest:
    """Test make_prometheus_request with OAuth2 token refresh."""

    @patch("prometheus_mcp_server.server.config")
    @patch("prometheus_mcp_server.server.get_prometheus_auth")
    @patch("prometheus_mcp_server.server.requests.get")
    def test_make_request_success(self, mock_get, mock_get_auth, mock_config):
        """Test successful Prometheus request."""
        from prometheus_mcp_server.server import make_prometheus_request

        mock_config.url = "https://prometheus.example.com"
        mock_config.url_ssl_verify = True
        mock_config.org_id = ""
        mock_config.custom_headers = None
        mock_config.request_timeout = 30
        mock_config.oauth2_enabled = False

        mock_get_auth.return_value = None

        # Mock successful response
        mock_response = Mock()
        mock_response.json.return_value = {"status": "success", "data": {"result": []}}
        mock_get.return_value = mock_response

        result = make_prometheus_request("query", params={"query": "up"})

        assert result == {"result": []}

    @patch("prometheus_mcp_server.server.config")
    @patch("prometheus_mcp_server.server.get_prometheus_auth")
    @patch("prometheus_mcp_server.server.get_oauth2_flow")
    @patch("prometheus_mcp_server.server.requests.get")
    def test_make_request_401_with_oauth2_refresh(
        self, mock_get, mock_get_flow, mock_get_auth, mock_config
    ):
        """Test 401 response triggers OAuth2 token refresh and retry."""
        from prometheus_mcp_server.server import make_prometheus_request

        mock_config.url = "https://prometheus.example.com"
        mock_config.url_ssl_verify = True
        mock_config.org_id = ""
        mock_config.custom_headers = None
        mock_config.request_timeout = 30
        mock_config.oauth2_enabled = True

        # First call returns 401, second call succeeds
        mock_response_401 = Mock()
        mock_response_401.status_code = 401

        mock_response_success = Mock()
        mock_response_success.status_code = 200
        mock_response_success.json.return_value = {"status": "success", "data": {"result": []}}

        mock_get.side_effect = [mock_response_401, mock_response_success]

        # Mock OAuth2 flow
        mock_flow = Mock()
        mock_token_manager = Mock()
        mock_flow.token_manager = mock_token_manager
        mock_get_flow.return_value = mock_flow

        # Mock auth returning new token after refresh
        mock_get_auth.side_effect = [
            {"Authorization": "Bearer old-token"},
            {"Authorization": "Bearer new-token"},
        ]

        result = make_prometheus_request("query", params={"query": "up"})

        # Verify token was refreshed
        mock_token_manager.refresh_access_token.assert_called_once()

        # Verify request was retried
        assert mock_get.call_count == 2

        # Verify result
        assert result == {"result": []}
