from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from http.cookies import SimpleCookie

from fastapi import HTTPException, Request
from starlette.responses import Response

from app.config import AppConfig


def auth_enabled(config: AppConfig) -> bool:
    return config.auth.enabled


def auth_configured(config: AppConfig) -> bool:
    return bool(config.auth.admin_token)


def request_is_authenticated(
    request: Request,
    config: AppConfig,
    *,
    x_admin_token: str | None = None,
    authorization: str | None = None,
) -> bool:
    if not auth_enabled(config):
        return True
    if not auth_configured(config):
        return False

    token = _extract_header_token(x_admin_token, authorization)
    if token and admin_token_matches(config, token):
        return True

    cookie = request.cookies.get(config.auth.session_cookie_name)
    return verify_session_cookie(config, cookie)


def admin_token_matches(config: AppConfig, token: str) -> bool:
    return bool(config.auth.admin_token) and hmac.compare_digest(token, config.auth.admin_token)


def require_authenticated(
    request: Request,
    config: AppConfig,
    *,
    x_admin_token: str | None = None,
    authorization: str | None = None,
) -> None:
    if not auth_enabled(config):
        return
    if not auth_configured(config):
        raise HTTPException(
            status_code=503,
            detail="authentication is enabled but auth.admin_token is empty",
        )
    if not request_is_authenticated(
        request,
        config,
        x_admin_token=x_admin_token,
        authorization=authorization,
    ):
        raise HTTPException(status_code=401, detail="authentication required")


def create_session_cookie(config: AppConfig) -> str:
    now = int(time.time())
    payload = {
        "sub": "admin",
        "iat": now,
        "exp": now + config.auth.session_max_age_seconds,
    }
    payload_b64 = _b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = _sign(config, payload_b64)
    return f"{payload_b64}.{signature}"


def verify_session_cookie(config: AppConfig, value: str | None) -> bool:
    if not value or "." not in value:
        return False

    payload_b64, signature = value.rsplit(".", 1)
    expected = _sign(config, payload_b64)
    if not hmac.compare_digest(signature, expected):
        return False

    try:
        payload = json.loads(_b64decode(payload_b64).decode("utf-8"))
    except (ValueError, json.JSONDecodeError):
        return False

    if payload.get("sub") != "admin":
        return False
    return int(payload.get("exp", 0)) >= int(time.time())


def set_session_cookie(response: Response, config: AppConfig) -> None:
    response.set_cookie(
        key=config.auth.session_cookie_name,
        value=create_session_cookie(config),
        max_age=config.auth.session_max_age_seconds,
        httponly=True,
        secure=config.auth.secure_cookie,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, config: AppConfig) -> None:
    response.delete_cookie(
        key=config.auth.session_cookie_name,
        httponly=True,
        secure=config.auth.secure_cookie,
        samesite="lax",
        path="/",
    )


def parse_cookie_header(value: str) -> dict[str, str]:
    cookie = SimpleCookie()
    cookie.load(value)
    return {key: morsel.value for key, morsel in cookie.items()}


def _extract_header_token(x_admin_token: str | None, authorization: str | None) -> str:
    if x_admin_token:
        return x_admin_token
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer":
            return value
    return ""


def _sign(config: AppConfig, payload_b64: str) -> str:
    digest = hmac.new(
        config.auth.admin_token.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return _b64encode(digest)


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)
