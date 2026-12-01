"""Shared error vocabulary and exception hierarchy for key management."""

from enum import Enum


class ErrorCode(str, Enum):
    """Frozen cross-team error codes shared across P1-P4."""

    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    LOCKED = "LOCKED"
    INVALID_INPUT = "INVALID_INPUT"
    KEY_NOT_FOUND = "KEY_NOT_FOUND"
    KEY_MISMATCH = "KEY_MISMATCH"
    INTEGRITY_FAILED = "INTEGRITY_FAILED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    CONFLICT = "CONFLICT"
    UNSUPPORTED_PDF = "UNSUPPORTED_PDF"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"


class CryptoError(Exception):
    """Base exception carrying a standardized ErrorCode and safe message."""

    default_code = ErrorCode.INVALID_INPUT
    default_message = "Cryptographic operation failed"

    def __init__(self, message: str | None = None, *, code: ErrorCode | None = None):
        self.code = code if code is not None else self.default_code
        self.message = message if message is not None else self.default_message
        super().__init__(f"{self.code.value}: {self.message}")


class ForbiddenError(CryptoError):
    default_code = ErrorCode.FORBIDDEN
    default_message = "Operation is not permitted for this actor"


class NotFoundError(CryptoError):
    default_code = ErrorCode.NOT_FOUND
    default_message = "Requested resource was not found"


class LockedError(CryptoError):
    default_code = ErrorCode.LOCKED
    default_message = "Vault or key unlock context is locked"


class InvalidInputError(CryptoError):
    default_code = ErrorCode.INVALID_INPUT
    default_message = "Invalid input provided"


class KeyNotFoundError(CryptoError):
    default_code = ErrorCode.KEY_NOT_FOUND
    default_message = "No matching key was found"


class KeyMismatchError(CryptoError):
    default_code = ErrorCode.KEY_MISMATCH
    default_message = "Key identity, purpose, or metadata mismatch"


class IntegrityFailedError(CryptoError):
    default_code = ErrorCode.INTEGRITY_FAILED
    default_message = "Cryptographic integrity check failed"


class ExpiredError(CryptoError):
    default_code = ErrorCode.EXPIRED
    default_message = "Grant or key material has expired"


class RevokedError(CryptoError):
    default_code = ErrorCode.REVOKED
    default_message = "Grant or key has been revoked or retired"


class ConflictError(CryptoError):
    default_code = ErrorCode.CONFLICT
    default_message = "Conflicting key or resource state"


class UnsupportedPdfError(CryptoError):
    default_code = ErrorCode.UNSUPPORTED_PDF
    default_message = "Unsupported PDF structure"


class SignatureInvalidError(CryptoError):
    default_code = ErrorCode.SIGNATURE_INVALID
    default_message = "Signature verification failed"


InvalidInput = InvalidInputError
IntegrityFailed = IntegrityFailedError

__all__ = [
    "ErrorCode",
    "CryptoError",
    "ForbiddenError",
    "NotFoundError",
    "LockedError",
    "InvalidInputError",
    "KeyNotFoundError",
    "KeyMismatchError",
    "IntegrityFailedError",
    "ExpiredError",
    "RevokedError",
    "ConflictError",
    "UnsupportedPdfError",
    "SignatureInvalidError",
    "InvalidInput",
    "IntegrityFailed",
]
