"""Local HTTP server for OAuth2 callback handling."""

import http.server
import socketserver
import threading
import urllib.parse
from typing import Tuple, Optional

from prometheus_mcp_server.logging_config import get_logger
from .exceptions import OAuth2AuthenticationError

logger = get_logger()


class CallbackHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler for OAuth2 callback."""

    # Class variables to store callback data
    authorization_code: Optional[str] = None
    state: Optional[str] = None
    error: Optional[str] = None
    error_description: Optional[str] = None

    def do_GET(self):
        """Handle GET request for OAuth2 callback."""
        try:
            # Parse query parameters
            parsed_path = urllib.parse.urlparse(self.path)
            query_params = urllib.parse.parse_qs(parsed_path.query)

            # Extract authorization code and state
            if "code" in query_params:
                CallbackHandler.authorization_code = query_params["code"][0]
                CallbackHandler.state = query_params.get("state", [None])[0]

                # Send success response
                self.send_response(200)
                self.send_header("Content-type", "text/html")
                self.end_headers()
                success_html = """
                <!DOCTYPE html>
                <html>
                <head>
                    <title>Authentication Successful</title>
                    <style>
                        body {
                            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                            display: flex;
                            justify-content: center;
                            align-items: center;
                            height: 100vh;
                            margin: 0;
                            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        }
                        .container {
                            background: white;
                            padding: 40px;
                            border-radius: 10px;
                            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                            text-align: center;
                            max-width: 500px;
                        }
                        .checkmark {
                            font-size: 64px;
                            color: #4CAF50;
                            margin-bottom: 20px;
                        }
                        h1 {
                            color: #333;
                            margin-bottom: 10px;
                        }
                        p {
                            color: #666;
                            line-height: 1.6;
                        }
                        .close-instruction {
                            margin-top: 20px;
                            padding: 15px;
                            background: #f5f5f5;
                            border-radius: 5px;
                            font-size: 14px;
                        }
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="checkmark">✓</div>
                        <h1>Authentication Successful!</h1>
                        <p>You have successfully authenticated with Okta.</p>
                        <p>The Prometheus MCP Server can now access your Prometheus instance.</p>
                        <div class="close-instruction">
                            <strong>You can close this window now.</strong><br>
                            Return to your terminal to continue.
                        </div>
                    </div>
                </body>
                </html>
                """
                self.wfile.write(success_html.encode())
                logger.info("OAuth2 callback received successfully")

            elif "error" in query_params:
                # Extract error information
                CallbackHandler.error = query_params["error"][0]
                CallbackHandler.error_description = query_params.get("error_description", [None])[0]

                # Send error response
                self.send_response(400)
                self.send_header("Content-type", "text/html")
                self.end_headers()
                error_html = f"""
                <!DOCTYPE html>
                <html>
                <head>
                    <title>Authentication Failed</title>
                    <style>
                        body {{
                            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                            display: flex;
                            justify-content: center;
                            align-items: center;
                            height: 100vh;
                            margin: 0;
                            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
                        }}
                        .container {{
                            background: white;
                            padding: 40px;
                            border-radius: 10px;
                            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                            text-align: center;
                            max-width: 500px;
                        }}
                        .error-icon {{
                            font-size: 64px;
                            color: #f44336;
                            margin-bottom: 20px;
                        }}
                        h1 {{
                            color: #333;
                            margin-bottom: 10px;
                        }}
                        p {{
                            color: #666;
                            line-height: 1.6;
                        }}
                        .error-details {{
                            margin-top: 20px;
                            padding: 15px;
                            background: #fff3cd;
                            border-radius: 5px;
                            font-size: 14px;
                            text-align: left;
                        }}
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="error-icon">✗</div>
                        <h1>Authentication Failed</h1>
                        <p>There was a problem during authentication.</p>
                        <div class="error-details">
                            <strong>Error:</strong> {CallbackHandler.error}<br>
                            {f'<strong>Description:</strong> {CallbackHandler.error_description}' if CallbackHandler.error_description else ''}
                        </div>
                        <p style="margin-top: 20px;">You can close this window and try again.</p>
                    </div>
                </body>
                </html>
                """
                self.wfile.write(error_html.encode())
                logger.error("OAuth2 callback error", error=CallbackHandler.error, description=CallbackHandler.error_description)

            else:
                # Invalid callback
                self.send_response(400)
                self.send_header("Content-type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Invalid OAuth2 callback: missing code or error parameter")
                logger.error("Invalid OAuth2 callback: missing code or error parameter")

        except Exception as e:
            logger.error("Error handling OAuth2 callback", error=str(e))
            self.send_response(500)
            self.send_header("Content-type", "text/plain")
            self.end_headers()
            self.wfile.write(f"Internal server error: {str(e)}".encode())

    def log_message(self, format, *args):
        """Suppress default HTTP server logging."""
        pass  # We use our own logger


class CallbackServer:
    """Temporary HTTP server to receive OAuth2 authorization code."""

    def __init__(self, port: int = 8765, timeout: int = 300):
        """Initialize callback server.

        Args:
            port: Port to listen on (default: 8765)
            timeout: Maximum time to wait for callback in seconds (default: 300 = 5 minutes)
        """
        self.port = port
        self.timeout = timeout
        self.server: Optional[socketserver.TCPServer] = None

    def start_and_wait_for_callback(self) -> Tuple[str, str]:
        """Start server and wait for OAuth2 callback.

        Returns:
            Tuple of (authorization_code, state)

        Raises:
            OAuth2AuthenticationError: If callback fails or times out
        """
        # Reset class variables
        CallbackHandler.authorization_code = None
        CallbackHandler.state = None
        CallbackHandler.error = None
        CallbackHandler.error_description = None

        try:
            # Create server bound to localhost only (security)
            self.server = socketserver.TCPServer(("127.0.0.1", self.port), CallbackHandler)
            self.server.timeout = self.timeout

            logger.info("OAuth2 callback server started", host="127.0.0.1", port=self.port, timeout=self.timeout)

            # Wait for single request (blocking with timeout)
            self.server.handle_request()

            # Check if we received an error
            if CallbackHandler.error:
                error_msg = f"OAuth2 error: {CallbackHandler.error}"
                if CallbackHandler.error_description:
                    error_msg += f" - {CallbackHandler.error_description}"
                raise OAuth2AuthenticationError(error_msg)

            # Check if we received the authorization code
            if not CallbackHandler.authorization_code:
                raise OAuth2AuthenticationError("No authorization code received (timeout or invalid callback)")

            logger.info("Authorization code received successfully")
            return CallbackHandler.authorization_code, CallbackHandler.state

        except OAuth2AuthenticationError:
            raise
        except Exception as e:
            logger.error("Failed to start callback server", error=str(e))
            raise OAuth2AuthenticationError(f"Callback server failed: {e}")
        finally:
            if self.server:
                self.server.server_close()
                logger.debug("Callback server closed")
