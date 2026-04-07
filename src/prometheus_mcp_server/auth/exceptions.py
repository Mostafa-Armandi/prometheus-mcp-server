"""Custom exceptions for OAuth2 authentication."""


class OAuth2Error(Exception):
    """Base exception for OAuth2-related errors."""
    pass


class OAuth2ConfigurationError(OAuth2Error):
    """Raised when OAuth2 configuration is missing or invalid."""
    pass


class OAuth2AuthenticationError(OAuth2Error):
    """Raised when OAuth2 authentication flow fails."""
    pass


class TokenRefreshError(OAuth2Error):
    """Raised when token refresh fails."""
    pass


class TokenValidationError(OAuth2Error):
    """Raised when token validation fails."""
    pass
