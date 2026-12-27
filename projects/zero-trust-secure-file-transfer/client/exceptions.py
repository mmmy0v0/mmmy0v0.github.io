# -*- coding: utf-8 -*-
"""Shared exception types for the command-line client."""


class ClientError(Exception):
    """Base class for expected client-side failures."""


class ConfigError(ClientError):
    """Raised when local configuration is invalid."""


class NotLoggedInError(ClientError):
    """Raised when an operation requires a saved JWT token."""


class NetworkError(ClientError):
    """Raised when the server cannot be reached reliably."""


class ApiError(ClientError):
    """Raised for non-successful HTTP/API responses."""

    def __init__(self, message, status_code=None, payload=None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload or {}


class TwoFactorRequired(ApiError):
    """Raised when the login API requires a 2FA code."""


class CryptoError(ClientError):
    """Raised when local encryption/decryption fails."""
