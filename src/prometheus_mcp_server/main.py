#!/usr/bin/env python
import sys
import dotenv
from prometheus_mcp_server.server import mcp, config, TransportType
from prometheus_mcp_server.logging_config import setup_logging

# Initialize structured logging
logger = setup_logging()

def setup_environment():
    if dotenv.load_dotenv():
        logger.info("Environment configuration loaded", source=".env file")
    else:
        logger.info("Environment configuration loaded", source="environment variables", note="No .env file found")

    if not config.url:
        logger.error(
            "Missing required configuration",
            error="PROMETHEUS_URL environment variable is not set",
            suggestion="Please set it to your Prometheus server URL",
            example="http://your-prometheus-server:9090"
        )
        return False
    
    # MCP Server configuration validation
    mcp_config = config.mcp_server_config
    if mcp_config:
        if str(mcp_config.mcp_server_transport).lower() not in TransportType.values():
            logger.error(
                "Invalid mcp transport",
                error="PROMETHEUS_MCP_SERVER_TRANSPORT environment variable is invalid",
                suggestion="Please define one of these acceptable transports (http/sse/stdio)",
                example="http"
            )
            return False

        try:
            if mcp_config.mcp_bind_port:
                int(mcp_config.mcp_bind_port)
        except (TypeError, ValueError):
            logger.error(
                "Invalid mcp port",
                error="PROMETHEUS_MCP_BIND_PORT environment variable is invalid",
                suggestion="Please define an integer",
                example="8080"
            )
            return False
    
    # OAuth2 configuration validation
    if config.oauth2_enabled:
        if not config.oauth2_issuer_url:
            logger.error(
                "Missing OAuth2 configuration",
                error="OAUTH2_ISSUER_URL required when OAUTH2_ENABLED=true",
                suggestion="Please set OAUTH2_ISSUER_URL to your Okta issuer URL",
                example="https://your-domain.okta.com/oauth2/default"
            )
            return False
        if not config.oauth2_client_id:
            logger.error(
                "Missing OAuth2 configuration",
                error="OAUTH2_CLIENT_ID required when OAUTH2_ENABLED=true",
                suggestion="Please set OAUTH2_CLIENT_ID to your Okta application client ID"
            )
            return False
        logger.info(
            "OAuth2 authentication configured",
            issuer=config.oauth2_issuer_url,
            client_id=config.oauth2_client_id,
            redirect_uri=config.oauth2_redirect_uri
        )

    # Determine authentication method
    auth_method = "none"
    if config.oauth2_enabled:
        auth_method = "oauth2"
    elif config.username and config.password:
        auth_method = "basic_auth"
    elif config.token:
        auth_method = "bearer_token"

    logger.info(
        "Prometheus configuration validated",
        server_url=config.url,
        authentication=auth_method,
        org_id=config.org_id if config.org_id else None
    )
    
    return True

def run_server():
    """Main entry point for the Prometheus MCP Server"""
    # Setup environment
    if not setup_environment():
        logger.error("Environment setup failed, exiting")
        sys.exit(1)
    
    mcp_config = config.mcp_server_config
    transport = mcp_config.mcp_server_transport

    http_transports = [TransportType.HTTP.value, TransportType.SSE.value]
    if transport in http_transports:
        mcp.run(transport=transport, host=mcp_config.mcp_bind_host, port=mcp_config.mcp_bind_port)
        logger.info("Starting Prometheus MCP Server", 
                transport=transport, 
                host=mcp_config.mcp_bind_host,
                port=mcp_config.mcp_bind_port)
    else:
        mcp.run(transport=transport)
        logger.info("Starting Prometheus MCP Server", transport=transport)

if __name__ == "__main__":
    run_server()
