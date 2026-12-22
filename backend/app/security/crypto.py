"""Symmetric encryption at rest and credential redaction utilities."""

import base64
import hashlib
import json
import re
from typing import Any, Dict

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
}

SENSITIVE_FIELD_PATTERNS = re.compile(
    r"(password|passwd|secret|token|api_key|apikey|private_key|authorization|cookie|credential)",
    re.IGNORECASE,
)


def _get_fernet() -> Fernet:
    settings = get_settings()
    if settings.encryption_key:
        raw_key = settings.encryption_key.encode("utf-8")
        try:
            return Fernet(raw_key)
        except Exception:
            digest = hashlib.sha256(raw_key).digest()
            return Fernet(base64.urlsafe_b64encode(digest))
    digest = hashlib.sha256(settings.secret_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plaintext: str) -> str:
    """Encrypt sensitive credentials before persisting in database."""
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt sensitive credentials stored in database."""
    if not ciphertext:
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def encrypt_json_payload(data: Dict[str, Any]) -> str:
    """Serialize and encrypt a dictionary of test credentials or secrets."""
    if not data:
        return ""
    return encrypt_secret(json.dumps(data, ensure_ascii=False))


def decrypt_json_payload(ciphertext: str) -> Dict[str, Any]:
    """Decrypt and deserialize a stored JSON credential dictionary."""
    if not ciphertext:
        return {}
    raw = decrypt_secret(ciphertext)
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Mask authorization, cookie, and API key headers before storage or AI sharing."""
    redacted: Dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in SENSITIVE_HEADER_KEYS:
            redacted[key] = "[REDACTED]"
        else:
            redacted[key] = value
    return redacted


def redact_json_or_text(value: Any, max_len: int = 1200) -> str:
    """Redact sensitive JSON values or bearer strings and bound length."""
    if value is None:
        return ""
    parsed_obj = value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed_obj = json.loads(stripped)
            except Exception:
                parsed_obj = value

    if isinstance(parsed_obj, (dict, list)):
        def _scrub(obj: Any) -> Any:
            if isinstance(obj, dict):
                return {
                    k: ("[REDACTED]" if SENSITIVE_FIELD_PATTERNS.search(str(k)) else _scrub(v))
                    for k, v in obj.items()
                }
            if isinstance(obj, list):
                return [_scrub(item) for item in obj[:25]]
            return obj

        text = json.dumps(_scrub(parsed_obj), ensure_ascii=False)
    else:
        text = str(parsed_obj)

    text = re.sub(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[REDACTED]", text, flags=re.IGNORECASE)
    text = re.sub(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "[REDACTED_JWT]", text)
    text = re.sub(
        r'("(?:password|password_hash|secret|api_key|token|private_key)"\s*:\s*")[^"]+(")',
        r"\1[REDACTED]\2",
        text,
        flags=re.IGNORECASE,
    )
    if len(text) > max_len:
        return text[:max_len] + "...[truncated]"
    return text
