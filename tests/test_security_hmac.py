"""Security unit & integration tests: PBKDF2, Bearer tokens, HMAC-SHA256 signing & replay guard."""

from __future__ import annotations

import json
import time

from cesm.security import compute_agent_signature, create_access_token, hash_password, verify_access_token, verify_password


def test_password_hash_and_verify() -> None:
    hashed = hash_password("S3cur3-P@ssphrase!")
    assert hashed.startswith("pbkdf2_sha256$200000$")
    assert verify_password("S3cur3-P@ssphrase!", hashed) is True
    assert verify_password("wrong-password", hashed) is False


def test_access_token_roundtrip_and_tamper() -> None:
    secret = "unit-test-hmac-secret"
    token = create_access_token("soc_admin", "admin", secret, ttl_seconds=60)
    payload = verify_access_token(token, secret)
    assert payload["sub"] == "soc_admin"
    assert payload["role"] == "admin"

    tampered = token[:-4] + "AAAA"
    try:
        verify_access_token(tampered, secret)
        raise AssertionError("Tampered token should fail")
    except Exception as exc:
        assert "Invalid token signature" in str(exc)


def test_agent_hmac_rejects_tamper_stale_and_replay(client, test_settings) -> None:
    enroll = client.post(
        "/api/v1/agents/enroll",
        json={
            "enrollment_token": test_settings.enrollment_token,
            "hostname": "sec-test-host",
            "os_name": "Linux",
            "ip_address": "10.0.0.5",
        },
    )
    assert enroll.status_code == 200
    creds = enroll.json()

    body = json.dumps(
        {
            "hostname": "sec-test-host",
            "os_name": "Linux",
            "ip_address": "10.0.0.5",
            "cpu_percent": 10.0,
            "memory_percent": 20.0,
        }
    ).encode("utf-8")

    # 1. Valid request succeeds
    ts = str(int(time.time()))
    sig = compute_agent_signature(creds["agent_secret"], "POST", "/api/v1/agents/telemetry", ts, body)
    headers = {"X-Agent-Id": creds["agent_id"], "X-Timestamp": ts, "X-Signature": sig, "Content-Type": "application/json"}
    ok = client.post("/api/v1/agents/telemetry", content=body, headers=headers)
    assert ok.status_code == 200

    # 2. Exact replay rejected with 409
    replay = client.post("/api/v1/agents/telemetry", content=body, headers=headers)
    assert replay.status_code == 409

    # 3. Tampered payload with old signature rejected with 401
    tampered_body = body.replace(b"10.0", b"99.0")
    ts2 = str(int(time.time()) + 1)
    bad_sig_headers = {"X-Agent-Id": creds["agent_id"], "X-Timestamp": ts2, "X-Signature": sig, "Content-Type": "application/json"}
    tampered_resp = client.post("/api/v1/agents/telemetry", content=tampered_body, headers=bad_sig_headers)
    assert tampered_resp.status_code == 401

    # 4. Stale timestamp rejected with 401
    stale_ts = str(int(time.time()) - 900)
    stale_sig = compute_agent_signature(creds["agent_secret"], "POST", "/api/v1/agents/telemetry", stale_ts, body)
    stale_resp = client.post(
        "/api/v1/agents/telemetry",
        content=body,
        headers={"X-Agent-Id": creds["agent_id"], "X-Timestamp": stale_ts, "X-Signature": stale_sig, "Content-Type": "application/json"},
    )
    assert stale_resp.status_code == 401
