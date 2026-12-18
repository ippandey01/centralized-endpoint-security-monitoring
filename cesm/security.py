"""PBKDF2 password hashing, signed session tokens, HMAC-SHA256 agent auth, and RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any, Dict, Iterable, Optional

from fastapi import Depends, Header, HTTPException, Request, status

from .database import Database


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + ("=" * (-len(data) % 4)))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${_b64url_encode(salt)}${_b64url_encode(digest)}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_str, salt_b64, digest_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            _b64url_decode(salt_b64),
            int(iter_str),
        )
        return hmac.compare_digest(actual, _b64url_decode(digest_b64))
    except Exception:
        return False


def create_access_token(
    username: str,
    role: str,
    signing_secret: str,
    ttl_seconds: int = 86400,
) -> str:
    now = int(time.time())
    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(signing_secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_access_token(token: str, signing_secret: str) -> Dict[str, Any]:
    try:
        payload_b64, sig_b64 = token.split(".", 1)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed bearer token") from exc

    expected_sig = hmac.new(
        signing_secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token encoding") from exc

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload") from exc

    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    return payload


def compute_agent_signature(
    agent_secret: str,
    method: str,
    path: str,
    timestamp: str,
    body_bytes: bytes,
) -> str:
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{body_hash}".encode("utf-8")
    return hmac.new(agent_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


class ReplayGuard:
    """Sliding-window replay detector for signed agent telemetry and command polling."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: Dict[str, float] = {}

    def check_and_record(self, key: str, ttl_seconds: int) -> bool:
        now = time.time()
        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp < now]
            for k in expired:
                self._seen.pop(k, None)
            if key in self._seen:
                return False
            self._seen[key] = now + ttl_seconds
            return True


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1].strip()
    payload = verify_access_token(token, request.app.state.settings.signing_secret)
    return {"username": payload["sub"], "role": payload["role"]}


def require_roles(allowed_roles: Iterable[str]):
    allowed = set(allowed_roles)

    def _dep(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if user["role"] not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user['role']}' lacks permission",
            )
        return user

    return _dep


async def verify_agent_request(
    request: Request,
    x_agent_id: Optional[str] = Header(default=None),
    x_timestamp: Optional[str] = Header(default=None),
    x_signature: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    if not x_agent_id or not x_timestamp or not x_signature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing HMAC headers (X-Agent-Id, X-Timestamp, X-Signature)",
        )
    try:
        req_ts = int(x_timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid X-Timestamp") from exc

    settings = request.app.state.settings
    if abs(int(time.time()) - req_ts) > settings.max_signature_age_seconds:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Signature timestamp expired")

    db: Database = request.app.state.db
    endpoint = db.fetch_one("SELECT * FROM endpoints WHERE agent_id = ?", (x_agent_id,))
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown agent_id")

    body = await request.body()
    expected = compute_agent_signature(
        endpoint["agent_secret"],
        request.method,
        request.url.path,
        x_timestamp,
        body,
    )
    if not hmac.compare_digest(expected, x_signature.lower()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid HMAC-SHA256 signature")

    replay_key = f"{x_agent_id}:{request.method}:{request.url.path}:{x_timestamp}:{x_signature.lower()}"
    if not request.app.state.replay_guard.check_and_record(replay_key, settings.max_signature_age_seconds):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Replayed signed request rejected")

    return endpoint
