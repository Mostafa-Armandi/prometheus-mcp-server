# Okta OAuth2 Setup Guide

This guide provides step-by-step instructions for configuring Okta OAuth2 authentication with the Prometheus MCP Server.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Step 1: Create Okta Application](#step-1-create-okta-application)
- [Step 2: Configure Application Settings](#step-2-configure-application-settings)
- [Step 3: Obtain Credentials](#step-3-obtain-credentials)
- [Step 4: Configure Prometheus MCP Server](#step-4-configure-prometheus-mcp-server)
- [Step 5: Test Authentication](#step-5-test-authentication)
- [Troubleshooting](#troubleshooting)
- [Security Considerations](#security-considerations)

## Prerequisites

- Okta account with admin access
- Prometheus MCP Server installed
- Access to configure environment variables

## Step 1: Create Okta Application

1. **Log in to Okta Admin Console**
   - Navigate to https://your-domain.okta.com/admin
   - Use your admin credentials to log in

2. **Navigate to Applications**
   - In the left sidebar, click **Applications** → **Applications**
   - Click the **Create App Integration** button

3. **Select Application Type**
   - Choose **OIDC - OpenID Connect**
   - Choose **Web Application**
   - Click **Next**

## Step 2: Configure Application Settings

### General Settings

1. **App Integration Name**
   - Enter a descriptive name: `Prometheus MCP Server`

2. **Grant Types**
   - Ensure **Authorization Code** is checked (required)
   - **Refresh Token** should be checked (for automatic token refresh)

3. **Sign-in Redirect URIs**
   - Add: `http://localhost:8765/callback`
   - Note: This must exactly match the `OAUTH2_REDIRECT_URI` environment variable
   - If using a different port, adjust accordingly

4. **Sign-out Redirect URIs** (optional)
   - Leave blank or add your application's logout URL

5. **Controlled Access**
   - Choose who can access this application:
     - **Allow everyone in your organization to access** (recommended for testing)
     - Or select specific groups/users

6. **Click Save**

## Step 3: Obtain Credentials

After creating the application, you'll be shown the application details page.

### Client Credentials

1. **Client ID**
   - Copy the **Client ID** (e.g., `0oa1a2b3c4d5e6f7g8h9`)
   - Save this for the `OAUTH2_CLIENT_ID` environment variable

2. **Client Secret**
   - Copy the **Client secret** (visible immediately after creation)
   - **Important**: Save this immediately as it won't be shown again
   - Save this for the `OAUTH2_CLIENT_SECRET` environment variable
   - Note: For public clients, you may skip this

### Issuer URL

1. **Navigate to Security → API**
   - In the Okta Admin Console, click **Security** → **API**

2. **Select Authorization Server**
   - For most cases, use the **default** authorization server
   - Click on **default** to view details

3. **Copy Issuer URI**
   - The Issuer URI will be displayed at the top of the page
   - Format: `https://your-domain.okta.com/oauth2/default`
   - Save this for the `OAUTH2_ISSUER_URL` environment variable

## Step 4: Configure Prometheus MCP Server

### Environment Variables

Create or update your `.env` file:

```bash
# Prometheus configuration
PROMETHEUS_URL=https://your-prometheus-server.com

# OAuth2 configuration
OAUTH2_ENABLED=true
OAUTH2_ISSUER_URL=https://your-domain.okta.com/oauth2/default
OAUTH2_CLIENT_ID=0oa1a2b3c4d5e6f7g8h9
OAUTH2_CLIENT_SECRET=your-client-secret-here
OAUTH2_REDIRECT_URI=http://localhost:8765/callback
OAUTH2_SCOPES=openid,profile,email
OAUTH2_TOKEN_FILE=~/.prometheus-mcp/tokens.json
```

### Docker Configuration

If running with Docker, pass environment variables:

```bash
docker run -i --rm \
  -e PROMETHEUS_URL="https://your-prometheus-server.com" \
  -e OAUTH2_ENABLED=true \
  -e OAUTH2_ISSUER_URL="https://your-domain.okta.com/oauth2/default" \
  -e OAUTH2_CLIENT_ID="0oa1a2b3c4d5e6f7g8h9" \
  -e OAUTH2_CLIENT_SECRET="your-client-secret-here" \
  -e OAUTH2_REDIRECT_URI="http://localhost:8765/callback" \
  -e OAUTH2_SCOPES="openid,profile,email" \
  -v ~/.prometheus-mcp:/root/.prometheus-mcp \
  ghcr.io/pab1it0/prometheus-mcp-server:latest
```

**Note**: The `-v` flag mounts the token directory to persist tokens between container restarts.

## Step 5: Test Authentication

### First-time Authentication

1. **Start the Prometheus MCP Server**
   ```bash
   prometheus-mcp-server
   # or with Docker
   docker run -i --rm -e PROMETHEUS_URL=... ghcr.io/pab1it0/prometheus-mcp-server:latest
   ```

2. **Trigger Authentication**
   - The server will automatically trigger authentication on the first API request
   - Or manually trigger with the `oauth2_authenticate` tool

3. **Browser Authentication**
   - A browser window will automatically open
   - You'll be redirected to Okta's login page
   - Enter your Okta credentials
   - You may be prompted to authorize the application

4. **Success**
   - After successful authentication, you'll see a success page in the browser
   - The server will display: `✓ Authentication successful! Tokens have been saved.`
   - You can close the browser window

5. **Verify Tokens**
   ```bash
   # Check that tokens were saved
   cat ~/.prometheus-mcp/tokens.json

   # Check file permissions (should be 0600)
   ls -la ~/.prometheus-mcp/tokens.json
   ```

### Subsequent Requests

- The server will automatically use stored tokens
- Tokens are automatically refreshed before expiry
- No browser interaction needed for subsequent requests

### Manual Testing

Use the OAuth2 tools to verify authentication:

```bash
# Check OAuth2 status
curl -X POST http://localhost:8080/oauth2_status

# Manually trigger re-authentication
curl -X POST http://localhost:8080/oauth2_authenticate
```

## Troubleshooting

### Common Error Messages

#### `redirect_uri_mismatch`

**Error Message:**
```
OAuth2 error: redirect_uri_mismatch
```

**Cause:** The redirect URI in the request doesn't match the one configured in Okta.

**Solution:**
1. Verify `OAUTH2_REDIRECT_URI` exactly matches the URI in Okta
2. Check for trailing slashes, http vs https, port numbers
3. In Okta: Applications → Your App → General Settings → Sign-in redirect URIs
4. Common correct values:
   - `http://localhost:8765/callback` (most common)
   - `http://127.0.0.1:8765/callback` (if using 127.0.0.1)

#### `invalid_client`

**Error Message:**
```
OAuth2 error: invalid_client
```

**Cause:** Client ID or Client Secret is incorrect or the client doesn't exist.

**Solution:**
1. Verify `OAUTH2_CLIENT_ID` is correct
2. Verify `OAUTH2_CLIENT_SECRET` is correct (if using confidential client)
3. Check that the application is active in Okta
4. Ensure the application type is "Web Application"

#### `access_denied`

**Error Message:**
```
OAuth2 error: access_denied
```

**Cause:** User denied authorization or doesn't have access to the application.

**Solution:**
1. Check application assignments in Okta
2. Ensure your user/group is assigned to the application
3. In Okta: Applications → Your App → Assignments

#### `Token refresh failed`

**Error Message:**
```
Token refresh failed: 401 Unauthorized
```

**Cause:** Refresh token has expired or been revoked.

**Solution:**
1. Delete the token file: `rm ~/.prometheus-mcp/tokens.json`
2. Re-authenticate using `oauth2_authenticate` tool
3. Check Okta token lifetimes: Security → API → Your Authorization Server → Access Policies

#### `Failed to fetch OIDC discovery`

**Error Message:**
```
Failed to fetch OIDC discovery: 404 Not Found
```

**Cause:** Issuer URL is incorrect or authorization server doesn't exist.

**Solution:**
1. Verify `OAUTH2_ISSUER_URL` format: `https://your-domain.okta.com/oauth2/default`
2. Check that the authorization server exists: Security → API
3. Ensure you're using the correct authorization server name (usually "default")
4. Verify the URL is accessible: `curl https://your-domain.okta.com/oauth2/default/.well-known/openid-configuration`

### Browser Issues

#### Browser doesn't open automatically

**Solution:**
1. Check the server logs for the authorization URL
2. Manually copy and open the URL in your browser
3. Complete the authentication flow

#### "This site can't be reached" after authentication

**Cause:** The callback server failed to start or is on a different port.

**Solution:**
1. Verify no other application is using port 8765
2. Check firewall settings allow localhost connections
3. Try a different port by changing `OAUTH2_REDIRECT_URI`

### Token Storage Issues

#### Tokens file has wrong permissions

**Error Message:**
```
Permission denied: ~/.prometheus-mcp/tokens.json
```

**Solution:**
```bash
# Fix permissions
chmod 600 ~/.prometheus-mcp/tokens.json

# Fix directory permissions
chmod 700 ~/.prometheus-mcp
```

#### Tokens not persisting with Docker

**Solution:**
1. Mount the tokens directory: `-v ~/.prometheus-mcp:/root/.prometheus-mcp`
2. Ensure the directory exists on the host: `mkdir -p ~/.prometheus-mcp`

### Debugging

Enable debug logging to troubleshoot issues:

```bash
# Set log level to DEBUG
export LOG_LEVEL=DEBUG

# Run the server
prometheus-mcp-server
```

Check the server logs for detailed information about:
- OAuth2 discovery document fetching
- Authorization URL generation
- Token exchange requests
- Token refresh attempts

## Security Considerations

### Token Storage

- **File Permissions**: Tokens are stored with 0600 permissions (owner read/write only)
- **Location**: Default location `~/.prometheus-mcp/tokens.json` is user-specific
- **Encryption**: Consider encrypting the filesystem for additional security
- **Docker Volumes**: Mount tokens directory with appropriate permissions

### Network Security

- **HTTPS**: Always use HTTPS for production Prometheus URLs
- **Localhost Only**: Callback server binds to 127.0.0.1 only (localhost)
- **No Remote Access**: Callback server is not accessible from other machines

### Client Configuration

- **Client Type**: Use "Web Application" type (confidential client)
- **Client Secret**: Keep client secret secure, never commit to version control
- **Grant Types**: Only enable required grant types (Authorization Code, Refresh Token)

### PKCE (Proof Key for Code Exchange)

- **Automatic**: PKCE is automatically used for all authorization flows
- **Protection**: Prevents authorization code interception attacks
- **Code Challenge**: Uses SHA256 for code challenge generation

### State Parameter

- **CSRF Protection**: State parameter prevents cross-site request forgery
- **Validation**: Server validates state parameter on callback
- **Unique per Request**: Each authorization request uses a unique state

### Token Lifetime

Configure appropriate token lifetimes in Okta:

1. **Navigate to**: Security → API → Your Authorization Server → Access Policies
2. **Edit Policy Rule**
3. **Configure Lifetimes**:
   - Access token lifetime: 1 hour (recommended)
   - Refresh token lifetime: 90 days (recommended)
   - Refresh token rotation: Enabled (recommended)

### Best Practices

1. **Principle of Least Privilege**: Only request necessary scopes
2. **Regular Rotation**: Periodically rotate client secrets
3. **Audit Logging**: Enable Okta audit logging for authentication events
4. **Monitor Token Usage**: Review Okta system logs for unusual activity
5. **Secure Environment Variables**: Use secure methods to store credentials
6. **Access Control**: Limit application access to authorized users only

### Production Deployment

For production deployments:

1. **Use HTTPS**: Ensure all URLs use HTTPS
2. **Secure Secrets Management**: Use AWS Secrets Manager, HashiCorp Vault, etc.
3. **Network Segmentation**: Isolate the server in a secure network segment
4. **Regular Updates**: Keep the server and dependencies up to date
5. **Monitoring**: Monitor authentication failures and token usage
6. **Backup Tokens**: Consider backup strategies for token storage

## Additional Resources

- [Okta Developer Documentation](https://developer.okta.com/docs/)
- [OAuth 2.0 Authorization Code Flow](https://oauth.net/2/grant-types/authorization-code/)
- [PKCE (RFC 7636)](https://tools.ietf.org/html/rfc7636)
- [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)

## Support

For issues and questions:

- [GitHub Issues](https://github.com/pab1it0/prometheus-mcp-server/issues)
- Check server logs for detailed error messages
- Verify Okta configuration matches this guide
- Review Okta system logs for authentication events
