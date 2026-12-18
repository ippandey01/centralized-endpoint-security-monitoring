"""Shared pytest fixtures for NetWatch-CESM."""

from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from cesm.config import Settings
from cesm.server.app import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8000,
        db_path=tmp_path / "test_cesm.db",
        signing_secret="test-signing-secret-0123456789abcdef",
        enrollment_token="test-enroll-token-123456",
        max_signature_age_seconds=300,
        enable_attack_lab=True,
        bootstrap_users={
            "soc_admin": {"password": "AdminTestPassword!", "role": "admin"},
            "soc_analyst": {"password": "AnalystTestPassword!", "role": "analyst"},
            "soc_viewer": {"password": "ViewerTestPassword!", "role": "viewer"},
        },
        runtime_keys_path=tmp_path / ".runtime_keys.json",
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    app = create_app(settings_override=test_settings)
    with TestClient(app) as tc:
        yield tc
