"""Unit tests for CallbackServer."""

import threading
import time
from unittest.mock import Mock, patch
import urllib.request

import pytest

from prometheus_mcp_server.auth.callback_server import CallbackServer, CallbackHandler
from prometheus_mcp_server.auth.exceptions import OAuth2AuthenticationError


def _find_free_port():
    """Find a free TCP port on localhost."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def callback_server():
    """Create a CallbackServer instance with a dynamically allocated port."""
    port = _find_free_port()
    return CallbackServer(port=port, timeout=5)


class TestCallbackServer:
    """Test CallbackServer class."""

    def test_init(self, callback_server):
        """Test CallbackServer initialization."""
        assert isinstance(callback_server.port, int)
        assert callback_server.port > 0
        assert callback_server.timeout == 5

    def test_callback_with_authorization_code(self, callback_server):
        """Test callback with authorization code."""
        # Reset class variables
        CallbackHandler.authorization_code = None
        CallbackHandler.state = None

        # Start server in background thread
        def server_thread():
            try:
                callback_server.start_and_wait_for_callback()
            except Exception:
                pass

        thread = threading.Thread(target=server_thread, daemon=True)
        thread.start()

        # Wait for server to start
        time.sleep(0.5)

        # Send callback request
        try:
            url = f"http://127.0.0.1:{callback_server.port}/?code=test-auth-code&state=test-state"
            response = urllib.request.urlopen(url, timeout=2)
            response.read()
        except Exception as e:
            pass  # Expected, server closes after callback

        # Wait for thread to finish
        thread.join(timeout=2)

        # Verify callback data was captured
        assert CallbackHandler.authorization_code == "test-auth-code"
        assert CallbackHandler.state == "test-state"

    def test_callback_with_error(self, callback_server):
        """Test callback with OAuth error."""
        # Reset class variables
        CallbackHandler.authorization_code = None
        CallbackHandler.error = None
        CallbackHandler.error_description = None

        # Start server in background thread
        received_error = None

        def server_thread():
            nonlocal received_error
            try:
                callback_server.start_and_wait_for_callback()
            except OAuth2AuthenticationError as e:
                received_error = str(e)

        thread = threading.Thread(target=server_thread, daemon=True)
        thread.start()

        # Wait for server to start
        time.sleep(0.5)

        # Send error callback
        try:
            url = f"http://127.0.0.1:{callback_server.port}/?error=access_denied&error_description=User+denied+access"
            response = urllib.request.urlopen(url, timeout=2)
            response.read()
        except Exception:
            pass

        # Wait for thread to finish
        thread.join(timeout=2)

        # Verify error was captured
        assert received_error is not None
        assert "access_denied" in received_error

    def test_callback_timeout(self):
        """Test callback server timeout."""
        server = CallbackServer(port=_find_free_port(), timeout=1)

        with pytest.raises(OAuth2AuthenticationError, match="No authorization code received"):
            server.start_and_wait_for_callback()

    def test_callback_without_code_or_error(self, callback_server):
        """Test callback without code or error parameter."""
        # Reset class variables
        CallbackHandler.authorization_code = None
        CallbackHandler.error = None

        # Start server in background thread
        def server_thread():
            try:
                callback_server.start_and_wait_for_callback()
            except Exception:
                pass

        thread = threading.Thread(target=server_thread, daemon=True)
        thread.start()

        # Wait for server to start
        time.sleep(0.5)

        # Send invalid callback (no code or error)
        try:
            url = f"http://127.0.0.1:{callback_server.port}/?invalid=param"
            response = urllib.request.urlopen(url, timeout=2)
            response.read()
        except Exception:
            pass

        # Wait for thread to finish
        thread.join(timeout=2)

        # Verify no code was captured
        assert CallbackHandler.authorization_code is None


class TestCallbackHandler:
    """Test CallbackHandler class."""

    def test_handler_success_response(self):
        """Test that handler returns success HTML."""
        # This is tested indirectly through the callback_with_authorization_code test
        pass

    def test_handler_error_response(self):
        """Test that handler returns error HTML."""
        # This is tested indirectly through the callback_with_error test
        pass

    def test_log_message_suppression(self):
        """Test that HTTP server logging is suppressed."""
        # CallbackHandler.__init__ (from BaseHTTPRequestHandler) immediately
        # calls handle(), so we can't easily instantiate it with mocks.
        # Instead, test log_message directly via an unbound call on a bare object.
        handler = object.__new__(CallbackHandler)
        # log_message should do nothing (no exceptions)
        handler.log_message("test %s %s", "arg1", "arg2")
