# Prometheus MCP Server

[![GitHub Container Registry](https://img.shields.io/badge/ghcr.io-pab1it0%2Fprometheus--mcp--server-blue?logo=docker)](https://github.com/users/pab1it0/packages/container/package/prometheus-mcp-server)
[![Helm Chart](https://img.shields.io/badge/helm%20chart-ghcr.io-blue?logo=helm)](https://github.com/pab1it0/prometheus-mcp-server/pkgs/container/charts%2Fprometheus-mcp-server)
[![GitHub Release](https://img.shields.io/github/v/release/pab1it0/prometheus-mcp-server)](https://github.com/pab1it0/prometheus-mcp-server/releases)
[![Codecov](https://codecov.io/gh/pab1it0/prometheus-mcp-server/branch/main/graph/badge.svg)](https://codecov.io/gh/pab1it0/prometheus-mcp-server)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
[![License](https://img.shields.io/github/license/pab1it0/prometheus-mcp-server)](https://github.com/pab1it0/prometheus-mcp-server/blob/main/LICENSE)

Give AI assistants the power to query your Prometheus metrics.

A [Model Context Protocol][mcp] (MCP) server that provides access to your Prometheus metrics and queries through standardized MCP interfaces, allowing AI assistants to execute PromQL queries and analyze your metrics data.

[mcp]: https://modelcontextprotocol.io

## Getting Started

### Prerequisites

- Prometheus server accessible from your environment
- MCP-compatible client (Claude Desktop, VS Code, Cursor, Windsurf, etc.)

### Installation Methods

<details>
<summary><b>Claude Desktop</b></summary>

Add to your Claude Desktop configuration:

```json
{
  "mcpServers": {
    "prometheus": {
      "command": "docker",
      "args": [
        "run",
        "-i",
        "--rm",
        "-e",
        "PROMETHEUS_URL",
        "ghcr.io/pab1it0/prometheus-mcp-server:latest"
      ],
      "env": {
        "PROMETHEUS_URL": "<your-prometheus-url>"
      }
    }
  }
}
```
</details>

<details>
<summary><b>Claude Code</b></summary>

Install via the Claude Code CLI:

```bash
claude mcp add prometheus --env PROMETHEUS_URL=http://your-prometheus:9090 -- docker run -i --rm -e PROMETHEUS_URL ghcr.io/pab1it0/prometheus-mcp-server:latest
```
</details>

<details>
<summary><b>VS Code / Cursor / Windsurf</b></summary>

Add to your MCP settings in the respective IDE:

```json
{
  "prometheus": {
    "command": "docker",
    "args": [
      "run",
      "-i",
      "--rm",
      "-e",
      "PROMETHEUS_URL",
      "ghcr.io/pab1it0/prometheus-mcp-server:latest"
    ],
    "env": {
      "PROMETHEUS_URL": "<your-prometheus-url>"
    }
  }
}
```
</details>

<details>
<summary><b>Docker Desktop</b></summary>

The easiest way to run the Prometheus MCP server is through Docker Desktop:

<a href="https://hub.docker.com/open-desktop?url=https://open.docker.com/dashboard/mcp/servers/id/prometheus/config?enable=true">
  <img src="https://img.shields.io/badge/+%20Add%20to-Docker%20Desktop-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Add to Docker Desktop" />
</a>

1. **Via MCP Catalog**: Visit the [Prometheus MCP Server on Docker Hub](https://hub.docker.com/mcp/server/prometheus/overview) and click the button above

2. **Via MCP Toolkit**: Use Docker Desktop's MCP Toolkit extension to discover and install the server

3. Configure your connection using environment variables (see Configuration Options below)

</details>

<details>
<summary><b>Manual Docker Setup</b></summary>

Run directly with Docker:

```bash
# With environment variables
docker run -i --rm \
  -e PROMETHEUS_URL="http://your-prometheus:9090" \
  ghcr.io/pab1it0/prometheus-mcp-server:latest

# With authentication
docker run -i --rm \
  -e PROMETHEUS_URL="http://your-prometheus:9090" \
  -e PROMETHEUS_USERNAME="admin" \
  -e PROMETHEUS_PASSWORD="password" \
  ghcr.io/pab1it0/prometheus-mcp-server:latest
```
</details>

<details>
<summary><b>Helm Chart (Kubernetes)</b></summary>

Deploy to Kubernetes using the Helm chart from the OCI registry:

```bash
helm install prometheus-mcp-server \
  oci://ghcr.io/pab1it0/charts/prometheus-mcp-server \
  --version 1.0.0 \
  --set prometheus.url="http://prometheus:9090"
```

With authentication:

```bash
helm install prometheus-mcp-server \
  oci://ghcr.io/pab1it0/charts/prometheus-mcp-server \
  --version 1.0.0 \
  --set prometheus.url="http://prometheus:9090" \
  --set auth.username="admin" \
  --set auth.password="secret"
```

With a custom values file:

```bash
helm install prometheus-mcp-server \
  oci://ghcr.io/pab1it0/charts/prometheus-mcp-server \
  --version 1.0.0 \
  -f values.yaml
```

See the [chart values](charts/prometheus-mcp-server/values.yaml) for all available configuration options.
</details>

### Configuration Options

| Variable | Description | Required |
|----------|-------------|----------|
| `PROMETHEUS_URL` | URL of your Prometheus server | Yes |
| `PROMETHEUS_URL_SSL_VERIFY` | Set to False to disable SSL verification | No |
| `PROMETHEUS_DISABLE_LINKS` | Set to True to disable Prometheus UI links in query results (saves context tokens) | No |
| `PROMETHEUS_REQUEST_TIMEOUT` | Request timeout in seconds to prevent hanging requests (DDoS protection) | No (default: 30) |
| `PROMETHEUS_USERNAME` | Username for basic authentication | No |
| `PROMETHEUS_PASSWORD` | Password for basic authentication | No |
| `PROMETHEUS_TOKEN` | Bearer token for authentication | No |
| `PROMETHEUS_CLIENT_CERT` | Path to client certificate file for mutual TLS authentication | No |
| `PROMETHEUS_CLIENT_KEY` | Path to client private key file for mutual TLS authentication | No |
| `REQUESTS_CA_BUNDLE` | Path to CA bundle file for verifying the server's TLS certificate (standard `requests` library env var) | No |
| **OAuth2/Okta SSO** | | |
| `OAUTH2_ENABLED` | Enable OAuth2 authentication (true/false) | No (default: false) |
| `OAUTH2_ISSUER_URL` | OAuth2 issuer URL (e.g., https://your-domain.okta.com/oauth2/default) | Required if OAuth2 enabled |
| `OAUTH2_CLIENT_ID` | OAuth2 client ID from your Okta application | Required if OAuth2 enabled |
| `OAUTH2_CLIENT_SECRET` | OAuth2 client secret (optional for public clients) | No |
| `OAUTH2_REDIRECT_URI` | OAuth2 redirect URI | No (default: http://localhost:8765/callback) |
| `OAUTH2_SCOPES` | OAuth2 scopes (comma-separated) | No (default: openid,profile,email) |
| `OAUTH2_TOKEN_FILE` | Path to store OAuth2 tokens | No (default: ~/.prometheus-mcp/tokens.json) |
| **Other** | | |
| `ORG_ID` | Organization ID for multi-tenant setups | No |
| `PROMETHEUS_MCP_SERVER_TRANSPORT` | Transport mode (stdio, http, sse) | No (default: stdio) |
| `PROMETHEUS_MCP_BIND_HOST` | Host for HTTP transport | No (default: 127.0.0.1) |
| `PROMETHEUS_MCP_BIND_PORT` | Port for HTTP transport | No (default: 8080) |
| `PROMETHEUS_CUSTOM_HEADERS` | Custom headers as JSON string | No |
| `TOOL_PREFIX` | Prefix for all tool names (e.g., `staging` results in `staging_execute_query`). Useful for running multiple instances targeting different environments in Cursor | No |

## Authentication

### OAuth2/Okta SSO (Recommended for Enterprise)

The Prometheus MCP Server supports OAuth2 Authorization Code Flow with automatic token refresh, making it ideal for enterprise environments using Okta or other OAuth2 providers.

#### Setup

1. **Configure Okta Application** (see [docs/OKTA_SETUP.md](docs/OKTA_SETUP.md) for detailed instructions):
   - Create a new Web application in your Okta admin console
   - Add redirect URI: `http://localhost:8765/callback`
   - Note your Client ID and Client Secret
   - Note your Issuer URL (e.g., `https://your-domain.okta.com/oauth2/default`)

2. **Configure Environment Variables**:
   ```bash
   OAUTH2_ENABLED=true
   OAUTH2_ISSUER_URL=https://your-domain.okta.com/oauth2/default
   OAUTH2_CLIENT_ID=your-client-id
   OAUTH2_CLIENT_SECRET=your-client-secret  # Optional for public clients
   OAUTH2_REDIRECT_URI=http://localhost:8765/callback
   OAUTH2_SCOPES=openid,profile,email
   OAUTH2_TOKEN_FILE=~/.prometheus-mcp/tokens.json
   ```

3. **First-time Authentication**:
   - When the server makes its first Prometheus request, it will automatically open your browser
   - Authenticate with Okta in the browser
   - The server will receive the authorization code and save tokens locally
   - Subsequent requests will use the stored tokens automatically

#### Features

- **Automatic Token Refresh**: Tokens are automatically refreshed before expiry
- **Secure Token Storage**: Tokens stored with 0600 file permissions
- **PKCE Support**: Authorization Code Flow with PKCE for enhanced security
- **Manual Authentication**: Use the `oauth2_authenticate` tool to re-authenticate at any time
- **Status Checking**: Use the `oauth2_status` tool to check authentication status

#### Manual Authentication Control

```bash
# Check OAuth2 status
curl -X POST http://localhost:8080/oauth2_status

# Manually trigger authentication
curl -X POST http://localhost:8080/oauth2_authenticate
```

#### Token Storage

Tokens are stored in `~/.prometheus-mcp/tokens.json` by default with secure file permissions (0600). The file contains:
- Access token
- Refresh token
- Token expiration time
- Token type and scopes

#### Troubleshooting

See [docs/OKTA_SETUP.md](docs/OKTA_SETUP.md) for detailed troubleshooting information, including:
- Common error messages and solutions
- Redirect URI configuration issues
- Client authentication problems
- Token refresh failures

### Basic Authentication

For simpler setups, you can use basic authentication or bearer tokens:

```bash
# Basic auth
PROMETHEUS_USERNAME=admin
PROMETHEUS_PASSWORD=password

# Bearer token
PROMETHEUS_TOKEN=your-bearer-token
```

**Authentication Priority**: OAuth2 → Bearer token → Basic auth → None

## Available Tools

| Tool | Category | Description |
| --- | --- | --- |
| `health_check` | System | Health check endpoint for container monitoring and status verification |
| `execute_query` | Query | Execute a PromQL instant query against Prometheus |
| `execute_range_query` | Query | Execute a PromQL range query with start time, end time, and step interval |
| `list_metrics` | Discovery | List all available metrics in Prometheus with pagination and filtering support |
| `get_metric_metadata` | Discovery | Get metadata for one metric or bulk metadata with optional filtering |
| `get_targets` | Discovery | Get information about all scrape targets |
| `oauth2_authenticate` | Authentication | Manually trigger OAuth2 authentication flow (opens browser) |
| `oauth2_status` | Authentication | Check OAuth2 authentication status and token validity |

The list of tools is configurable, so you can choose which tools you want to make available to the MCP client. This is useful if you don't use certain functionality or if you don't want to take up too much of the context window.

## Features

- Execute PromQL queries against Prometheus
- Discover and explore metrics
  - List available metrics
  - Get metadata for specific metrics
  - Search metric metadata by name or description in a single call
  - View instant query results
  - View range query results with different step intervals
- Authentication support
  - OAuth2/Okta SSO with automatic token refresh (recommended for enterprise)
  - Basic auth from environment variables
  - Bearer token auth from environment variables
- Docker containerization support
- Provide interactive tools for AI assistants

## Development

Contributions are welcome! Please see our [Contributing Guide](CONTRIBUTING.md) for detailed information on how to get started, coding standards, and the pull request process.

This project uses [`uv`](https://github.com/astral-sh/uv) to manage dependencies. Install `uv` following the instructions for your platform:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

You can then create a virtual environment and install the dependencies with:

```bash
uv venv
source .venv/bin/activate  # On Unix/macOS
.venv\Scripts\activate     # On Windows
uv pip install -e .
```

### Testing

The project includes a comprehensive test suite that ensures functionality and helps prevent regressions.

Run the tests with pytest:

```bash
# Install development dependencies
uv pip install -e ".[dev]"

# Run the tests
pytest

# Run with coverage report
pytest --cov=src --cov-report=term-missing
```

When adding new features, please also add corresponding tests.

## License

MIT

---
