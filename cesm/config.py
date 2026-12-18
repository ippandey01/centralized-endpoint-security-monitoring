"""Configuration loader and local runtime key bootstrap for NetWatch-CESM."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict


BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env_file = BASE_DIR / ".env"
    if not env_file.is_file():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _load_or_create_runtime_keys(path: Path) -> Dict[str, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict) and parsed.get("signing_secret") and parsed.get("enrollment_token"):
                return {str(k): str(v) for k, v in parsed.items()}
        except (json.JSONDecodeError, OSError):
            pass

    generated = {
        "signing_secret": secrets.token_urlsafe(48),
        "enrollment_token": f"enroll-{secrets.token_urlsafe(24)}",
        "admin_password": secrets.token_urlsafe(14),
        "analyst_password": secrets.token_urlsafe(14),
        "viewer_password": secrets.token_urlsafe(14),
    }
    path.write_text(json.dumps(generated, indent=2), encoding="utf-8")
    return generated


@dataclass
class Settings:
    host: str
    port: int
    db_path: Path
    signing_secret: str
    enrollment_token: str
    max_signature_age_seconds: int
    enable_attack_lab: bool
    bootstrap_users: Dict[str, Dict[str, str]] = field(default_factory=dict)
    runtime_keys_path: Path | None = None


def load_settings(db_override: Path | None = None) -> Settings:
    _load_dotenv()

    if db_override is not None:
        db_path = Path(db_override)
    else:
        raw_db = os.getenv("CESM_DB_PATH", "data/cesm.db")
        db_path = Path(raw_db)
        if not db_path.is_absolute():
            db_path = BASE_DIR / db_path

    db_path.parent.mkdir(parents=True, exist_ok=True)
    runtime_keys_path = db_path.parent / ".runtime_keys.json"
    keys = _load_or_create_runtime_keys(runtime_keys_path)

    return Settings(
        host=os.getenv("CESM_HOST", "127.0.0.1"),
        port=int(os.getenv("CESM_PORT", "8000")),
        db_path=db_path,
        signing_secret=os.getenv("CESM_SIGNING_SECRET") or keys["signing_secret"],
        enrollment_token=os.getenv("CESM_ENROLLMENT_TOKEN") or keys["enrollment_token"],
        max_signature_age_seconds=int(os.getenv("CESM_MAX_SIGNATURE_AGE_SECONDS", "300")),
        enable_attack_lab=os.getenv("CESM_ENABLE_ATTACK_LAB", "true").lower() in {"1", "true", "yes"},
        bootstrap_users={
            os.getenv("CESM_ADMIN_USER", "soc_admin"): {
                "password": os.getenv("CESM_ADMIN_PASSWORD") or keys["admin_password"],
                "role": "admin",
            },
            os.getenv("CESM_ANALYST_USER", "soc_analyst"): {
                "password": os.getenv("CESM_ANALYST_PASSWORD") or keys["analyst_password"],
                "role": "analyst",
            },
            os.getenv("CESM_VIEWER_USER", "soc_viewer"): {
                "password": os.getenv("CESM_VIEWER_PASSWORD") or keys["viewer_password"],
                "role": "viewer",
            },
        },
        runtime_keys_path=runtime_keys_path,
    )
