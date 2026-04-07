"""Integration tests for OAuth2 authentication end-to-end flow."""

import json
import time
from unittest.mock import Mock, patch, MagicMock
import responses

import pytest

from prometheus_mcp_server.auth import OAuth2Flow, TokenManager, TokenData
from prometheus_mcp_server.auth.exceptions import OAuth2AuthenticationError


@pytest.fixture
def mock_okta_endpoints():
    """Mock Okta OAuth2 endpoints."""
    issuer_url = "https://test.okta.com/oauth2/default"

    discovery_doc = {
        "issuer": issuer_url,
        "authorization_endpoint": f"{issuer_url}/v1/authorize",
        "token_endpoint": f"{issuer_url}/v1/token",
        "jwks_uri": f"{issuer_url}/v1/keys",
        "userinfo_endpoint": f"{issuer_url}/v1/userinfo",
    }

    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "alg": "RS256",
                "kid": "test-key-id",
                "use": "sig",
                "n": "test-n-value",
                "e": "AQAB",
            }
        ]
    }

    return {
        "issuer_url": issuer_url,
        "discovery_url": f"{issuer_url}/.well-known/openid-configuration",
        "discovery_doc": discovery_doc,
        "jwks_uri": f"{issuer_url}/v1/keys",
        "jwks": jwks,
    }


@pytest.fixture
def oauth2_flow_with_token_manager(tmp_path, mock_okta_endpoints):
    """Create OAuth2Flow with TokenManager."""
    token_file = str(tmp_path / "tokens.json")

    with responses.RequestsMock() as rsps:
        # Mock OIDC discovery
        rsps.add(
            responses.GET,
            mock_okta_endpoints["discovery_url"],
            json=mock_okta_endpoints["discovery_doc"],
            status=200,
        )

        token_manager = TokenManager(
            token_file_path=token_file,
            issuer_url=mock_okta_endpoints["issuer_url"],
            client_id="test-client-id",
            client_secret="test-client-secret",
        )

        flow = OAuth2Flow(
            issuer_url=mock_okta_endpoints["issuer_url"],
            client_id="test-client-id",
            client_secret="test-client-secret",
            redirect_uri="http://localhost:8765/callback",
            scopes=["openid", "profile", "email"],
            token_manager=token_manager,
        )

        return flow, token_manager


class TestOAuth2IntegrationFlow:
    """Test complete OAuth2 authentication flow integration."""

    @responses.activate
    def test_full_authentication_flow(self, oauth2_flow_with_token_manager, mock_okta_endpoints):
        """Test complete OAuth2 flow from start to token storage."""
        flow, token_manager = oauth2_flow_with_token_manager

        # Mock token endpoint response
        responses.add(
            responses.POST,
            f"{mock_okta_endpoints['issuer_url']}/v1/token",
            json={
                "access_token": "integration-test-access-token",
                "refresh_token": "integration-test-refresh-token",
                "expires_in": 3600,
                "token_type": "Bearer",
                "id_token": "integration-test-id-token",
                "scope": "openid profile email",
            },
            status=200,
        )

        # Mock callback server and browser
        with patch("prometheus_mcp_server.auth.oauth_flow.CallbackServer") as mock_callback_class:
            with patch("prometheus_mcp_server.auth.oauth_flow.webbrowser.open"):
                # Setup callback mock
                mock_callback = Mock()
                mock_callback.start_and_wait_for_callback.return_value = (
                    "test-auth-code",
                    None,  # State will be validated
                )
                mock_callback_class.return_value = mock_callback

                # Patch state validation to pass
                with patch.object(flow, "build_authorization_url") as mock_build_url:
                    mock_build_url.return_value = (
                        f"{mock_okta_endpoints['issuer_url']}/v1/authorize?...",
                        "test-state",
                        "test-code-verifier",
                    )

                    # Mock callback to return matching state
                    mock_callback.start_and_wait_for_callback.return_value = (
                        "test-auth-code",
                        "test-state",
                    )

                    # Execute authentication
                    token_data = flow.authenticate()

        # Verify token data
        assert token_data.access_token == "integration-test-access-token"
        assert token_data.refresh_token == "integration-test-refresh-token"
        assert token_data.token_type == "Bearer"

        # Verify tokens were saved
        loaded_tokens = token_manager.load_tokens()
        assert loaded_tokens is not None
        assert loaded_tokens.access_token == "integration-test-access-token"

    @responses.activate
    def test_token_refresh_flow(self, oauth2_flow_with_token_manager, mock_okta_endpoints):
        """Test automatic token refresh flow."""
        flow, token_manager = oauth2_flow_with_token_manager

        # Save expired token
        expired_token = TokenData(
            access_token="old-access-token",
            refresh_token="valid-refresh-token",
            expires_at=time.time() - 3600,  # Expired 1 hour ago
            token_type="Bearer",
        )
        token_manager.save_tokens(expired_token)

        # Mock OIDC discovery (needed for token_endpoint resolution)
        responses.add(
            responses.GET,
            mock_okta_endpoints["discovery_url"],
            json=mock_okta_endpoints["discovery_doc"],
            status=200,
        )

        # Mock token refresh endpoint
        responses.add(
            responses.POST,
            f"{mock_okta_endpoints['issuer_url']}/v1/token",
            json={
                "access_token": "refreshed-access-token",
                "refresh_token": "new-refresh-token",
                "expires_in": 3600,
                "token_type": "Bearer",
            },
            status=200,
        )

        # Refresh token
        new_tokens = token_manager.refresh_access_token()

        # Verify new tokens
        assert new_tokens.access_token == "refreshed-access-token"
        assert new_tokens.refresh_token == "new-refresh-token"

        # Verify tokens were saved
        loaded_tokens = token_manager.load_tokens()
        assert loaded_tokens.access_token == "refreshed-access-token"

    @responses.activate
    def test_get_valid_token_with_refresh(self, oauth2_flow_with_token_manager, mock_okta_endpoints):
        """Test get_valid_token triggers refresh for expired tokens."""
        flow, token_manager = oauth2_flow_with_token_manager

        # Save token that needs refresh (expires in 30 seconds, within the
        # 60-second buffer so is_token_valid() returns False, but still > 0
        # so needs_refresh() returns True)
        expiring_token = TokenData(
            access_token="expiring-access-token",
            refresh_token="valid-refresh-token",
            expires_at=time.time() + 30,  # Expires in 30 seconds
            token_type="Bearer",
        )
        token_manager.save_tokens(expiring_token)

        # Mock OIDC discovery (needed for token_endpoint resolution)
        responses.add(
            responses.GET,
            mock_okta_endpoints["discovery_url"],
            json=mock_okta_endpoints["discovery_doc"],
            status=200,
        )

        # Mock token refresh endpoint
        responses.add(
            responses.POST,
            f"{mock_okta_endpoints['issuer_url']}/v1/token",
            json={
                "access_token": "auto-refreshed-access-token",
                "refresh_token": "new-refresh-token",
                "expires_in": 3600,
                "token_type": "Bearer",
            },
            status=200,
        )

        # Get valid token (should trigger refresh)
        access_token = flow.get_valid_token()

        # Verify refreshed token was returned
        assert access_token == "auto-refreshed-access-token"

        # Verify tokens were updated
        loaded_tokens = token_manager.load_tokens()
        assert loaded_tokens.access_token == "auto-refreshed-access-token"

    @responses.activate
    def test_multiple_requests_with_cached_token(self, oauth2_flow_with_token_manager, mock_okta_endpoints):
        """Test multiple requests use cached token without refresh."""
        flow, token_manager = oauth2_flow_with_token_manager

        # Save valid token (expires in 1 hour)
        valid_token = TokenData(
            access_token="cached-valid-token",
            refresh_token="valid-refresh-token",
            expires_at=time.time() + 3600,
            token_type="Bearer",
        )
        token_manager.save_tokens(valid_token)

        # Get valid token multiple times
        token1 = flow.get_valid_token()
        token2 = flow.get_valid_token()
        token3 = flow.get_valid_token()

        # Verify same token is returned (no refresh)
        assert token1 == "cached-valid-token"
        assert token2 == "cached-valid-token"
        assert token3 == "cached-valid-token"

        # Verify no token endpoint was called
        assert len(responses.calls) == 0

    @responses.activate
    def test_401_retry_with_token_refresh(self, mock_okta_endpoints, tmp_path):
        """Test 401 response triggers token refresh and retry in make_prometheus_request."""
        import importlib
        import prometheus_mcp_server.server as server_module

        # Setup environment
        with patch.dict(
            "os.environ",
            {
                "PROMETHEUS_URL": "https://prometheus.example.com",
                "OAUTH2_ENABLED": "true",
                "OAUTH2_ISSUER_URL": mock_okta_endpoints["issuer_url"],
                "OAUTH2_CLIENT_ID": "test-client-id",
                "OAUTH2_CLIENT_SECRET": "test-client-secret",
                "OAUTH2_TOKEN_FILE": str(tmp_path / "tokens.json"),
            },
        ):
            # Mock OIDC discovery
            responses.add(
                responses.GET,
                mock_okta_endpoints["discovery_url"],
                json=mock_okta_endpoints["discovery_doc"],
                status=200,
            )

            # Reload server module
            importlib.reload(server_module)

            # Save expired token
            token_file = tmp_path / "tokens.json"
            token_data = TokenData(
                access_token="expired-token",
                refresh_token="valid-refresh-token",
                expires_at=time.time() + 3600,  # Valid but will return 401
                token_type="Bearer",
            )
            with open(token_file, "w") as f:
                json.dump(token_data.to_dict(), f)

            # Mock Prometheus endpoint (first 401, then success after refresh)
            responses.add(
                responses.GET,
                "https://prometheus.example.com/api/v1/query",
                json={"error": "unauthorized"},
                status=401,
            )

            # Mock token refresh
            responses.add(
                responses.POST,
                f"{mock_okta_endpoints['issuer_url']}/v1/token",
                json={
                    "access_token": "refreshed-token",
                    "refresh_token": "new-refresh-token",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                },
                status=200,
            )

            # Mock second Prometheus request (after refresh)
            responses.add(
                responses.GET,
                "https://prometheus.example.com/api/v1/query",
                json={"status": "success", "data": {"result": []}},
                status=200,
            )

            # Make request (should trigger 401 retry)
            result = server_module.make_prometheus_request("query", params={"query": "up"})

            # Verify successful result after retry
            assert result == {"result": []}

            # Verify token refresh was called
            token_refresh_calls = [
                call for call in responses.calls if "/v1/token" in call.request.url
            ]
            assert len(token_refresh_calls) == 1


class TestOAuth2ErrorHandling:
    """Test OAuth2 error handling and edge cases."""

    @responses.activate
    def test_token_refresh_failure(self, oauth2_flow_with_token_manager, mock_okta_endpoints):
        """Test handling of token refresh failure."""
        flow, token_manager = oauth2_flow_with_token_manager

        # Save valid token with refresh token
        token_data = TokenData(
            access_token="old-token",
            refresh_token="invalid-refresh-token",
            expires_at=time.time() + 3600,
            token_type="Bearer",
        )
        token_manager.save_tokens(token_data)

        # Mock OIDC discovery (needed for token_endpoint resolution)
        responses.add(
            responses.GET,
            mock_okta_endpoints["discovery_url"],
            json=mock_okta_endpoints["discovery_doc"],
            status=200,
        )

        # Mock token refresh failure
        responses.add(
            responses.POST,
            f"{mock_okta_endpoints['issuer_url']}/v1/token",
            json={"error": "invalid_grant", "error_description": "Invalid refresh token"},
            status=400,
        )

        # Attempt refresh (should fail)
        from prometheus_mcp_server.auth.exceptions import TokenRefreshError

        with pytest.raises(TokenRefreshError):
            token_manager.refresh_access_token()

    @responses.activate
    def test_configuration_validation(self, mock_okta_endpoints):
        """Test OAuth2 configuration validation."""
        from prometheus_mcp_server.auth.exceptions import OAuth2ConfigurationError

        # Mock discovery endpoint
        responses.add(
            responses.GET,
            f"{mock_okta_endpoints['issuer_url']}/.well-known/openid-configuration",
            json=mock_okta_endpoints["discovery_doc"],
            status=200,
        )

        # Test missing issuer URL
        with pytest.raises(OAuth2ConfigurationError, match="issuer_url is required"):
            OAuth2Flow(issuer_url="", client_id="test-client-id")

        # Test missing client ID
        with pytest.raises(OAuth2ConfigurationError, match="client_id is required"):
            OAuth2Flow(issuer_url=mock_okta_endpoints["issuer_url"], client_id="")

    def test_token_file_permissions(self, oauth2_flow_with_token_manager):
        """Test that token file has secure permissions (0600)."""
        import os
        flow, token_manager = oauth2_flow_with_token_manager

        # Save token
        token_data = TokenData(
            access_token="test-token",
            refresh_token="test-refresh",
            expires_at=time.time() + 3600,
        )
        token_manager.save_tokens(token_data)

        # Check file permissions
        file_stat = os.stat(token_manager.token_file_path)
        file_mode = oct(file_stat.st_mode)[-3:]
        assert file_mode == "600", f"Expected file mode 600, got {file_mode}"
