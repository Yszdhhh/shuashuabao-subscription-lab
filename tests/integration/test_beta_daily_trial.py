"""
Tests for the internal-beta daily 1-hour trial feature.

Covered scenarios
-----------------
1. Normal 24h trial flow: existing test_trial_claim.py still passes (zero-regression guard).
2. Daily beta claim — same-day valid: idempotent, returns same key/expires_at.
3. Daily beta claim — same-day expired: TrialClaimError TRIAL_ALREADY_USED.
4. Daily beta claim — cross UTC+8 day: second claim on next day succeeds.
5. Daily beta claim — ACTIVE card present: TrialClaimError TRIAL_NOT_ELIGIBLE.
6. Daily beta claim — grace_days == 0 on the issued card.
7. HTTP endpoint /v1/trials/claim with claim_kind=daily_beta: response has extra fields.
"""
from __future__ import annotations

import asyncio
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

from bridge.app.main import app
from bridge.app.providers.keygen_provider import InMemoryKeygenProvider
from bridge.app.services.event_processor import SqliteEventStore
from bridge.app.services.trial_claim import (
    DAILY_BETA_TRIAL_PLAN,
    TrialClaimError,
    daily_beta_trial_hours,
    shanghai_claim_day,
)
from bridge.app.services.trial_claim import TrialRateLimits
from contracts.entitlement import HardwareFingerprint, LicenseStatus
from bridge.app import main as _main


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fp() -> str:
    return secrets.token_hex(32)


def _hw(fp: str) -> HardwareFingerprint:
    return HardwareFingerprint(fingerprint=fp, hostname="test-host", platform="linux", components={})


def _engine():
    """In-memory SQLite engine (same pattern as test_trial_claim.py)."""
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool
    return create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )


@pytest.fixture()
def ctx(monkeypatch):
    store = SqliteEventStore(":memory:")
    provider = InMemoryKeygenProvider(_engine(), store)
    monkeypatch.setattr(_main, "keygen_provider", provider)
    monkeypatch.setattr(_main, "_TRIAL_RATE_LIMITS", TrialRateLimits({}))
    # permit_issuer from conftest is not needed here — we bypass HTTP for unit tests
    client = TestClient(app, base_url="http://testserver", raise_server_exceptions=True)
    client.__enter__()
    yield provider, store, client
    client.__exit__(None, None, None)


def _claim(provider, hw, **kw):
    return asyncio.run(provider.claim_device_trial(hw, **kw))


def _mark_beta_fp(store: SqliteEventStore, fp: str) -> None:
    """Directly insert fp into beta_users table so is_beta_fp() returns True."""
    from bridge.app.services import referral as _ref
    _ref.mark_beta(store._conn, fp, "lic_test", "unit_test")


# ---------------------------------------------------------------------------
# Unit-level tests (InMemoryKeygenProvider directly)
# ---------------------------------------------------------------------------

def test_daily_beta_first_claim(ctx):
    provider, store, _client = ctx
    fp = _fp()
    _mark_beta_fp(store, fp)
    hw = _hw(fp)
    t0 = datetime(2026, 11, 6, 2, 0, 0, tzinfo=timezone.utc)

    dto = _claim(provider, hw, claim_kind="daily_beta", now=t0)
    assert dto.plan == DAILY_BETA_TRIAL_PLAN
    assert dto.tier == "beta"
    assert dto.expires_at is not None
    # expires_at should be ~1h after t0
    delta = (dto.expires_at - t0).total_seconds()
    assert 3590 <= delta <= 3610, f"unexpected delta {delta}"


def test_daily_beta_same_day_idempotent(ctx):
    provider, store, _client = ctx
    fp = _fp()
    _mark_beta_fp(store, fp)
    hw = _hw(fp)
    t0 = datetime(2026, 11, 6, 2, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=10)  # still within the 1h window

    dto1 = _claim(provider, hw, claim_kind="daily_beta", now=t0)
    dto2 = _claim(provider, hw, claim_kind="daily_beta", now=t1)

    assert dto1.license_key == dto2.license_key, "idempotent: same key"
    assert dto1.expires_at == dto2.expires_at, "idempotent: same expires_at (never extended)"


def test_daily_beta_same_day_expired_refused(ctx):
    provider, store, _client = ctx
    fp = _fp()
    _mark_beta_fp(store, fp)
    hw = _hw(fp)
    t0 = datetime(2026, 11, 6, 2, 0, 0, tzinfo=timezone.utc)
    t_expired = t0 + timedelta(hours=daily_beta_trial_hours(), seconds=1)

    _claim(provider, hw, claim_kind="daily_beta", now=t0)

    with pytest.raises(TrialClaimError) as exc_info:
        _claim(provider, hw, claim_kind="daily_beta", now=t_expired)
    assert exc_info.value.code == "TRIAL_ALREADY_USED"


def test_daily_beta_cross_day_reclaim(ctx):
    provider, store, _client = ctx
    fp = _fp()
    _mark_beta_fp(store, fp)
    hw = _hw(fp)
    # Day 1: 2026-11-06 02:00 UTC = 10:00 UTC+8
    t0 = datetime(2026, 11, 6, 2, 0, 0, tzinfo=timezone.utc)
    # Day 2: 2026-11-07 02:00 UTC = 10:00 UTC+8 (fully expired and next UTC+8 day)
    t1 = datetime(2026, 11, 7, 2, 0, 0, tzinfo=timezone.utc)

    dto1 = _claim(provider, hw, claim_kind="daily_beta", now=t0)
    dto2 = _claim(provider, hw, claim_kind="daily_beta", now=t1)

    assert dto1.license_key != dto2.license_key, "new key on new day"
    claim_day1 = shanghai_claim_day(t0)
    claim_day2 = shanghai_claim_day(t1)
    assert claim_day1 != claim_day2


def test_daily_beta_active_card_refused(ctx):
    provider, store, _client = ctx
    fp = _fp()
    _mark_beta_fp(store, fp)
    hw = _hw(fp)
    t0 = datetime(2026, 11, 6, 2, 0, 0, tzinfo=timezone.utc)

    # First create an ACTIVE card via normal trial
    from bridge.app.services.trial_claim import TRIAL_PLAN
    lic_id = "lic_activetest001"
    lic_key = "SSB-ACTI-VETE-ST00"
    record = {
        "id": lic_id, "key": lic_key,
        "status": LicenseStatus.ACTIVE,
        "plan": TRIAL_PLAN, "tier": "trial",
        "tier_name": "Trial",
        "customer_id": "cust_test",
        "customer_email": None,
        "created_at": t0, "expires_at": t0 + timedelta(hours=24),
        "device_limit": 1, "features": [],
        "metadata": {"grace_days": 0}, "suspended": False,
    }
    act_record = {
        "id": "act_act001", "fingerprint": fp, "name": "test-host",
        "activated_at": t0, "last_heartbeat_at": t0, "components": {},
    }
    provider.licenses[lic_id] = record
    provider.activations.setdefault(lic_id, []).append(act_record)

    with pytest.raises(TrialClaimError) as exc_info:
        _claim(provider, hw, claim_kind="daily_beta", now=t0)
    assert exc_info.value.code == "TRIAL_NOT_ELIGIBLE"


def test_daily_beta_grace_days_zero(ctx):
    provider, store, _client = ctx
    fp = _fp()
    _mark_beta_fp(store, fp)
    hw = _hw(fp)
    t0 = datetime(2026, 11, 6, 2, 0, 0, tzinfo=timezone.utc)

    dto = _claim(provider, hw, claim_kind="daily_beta", now=t0)
    # Load the record and check grace_days == 0
    rec = provider.licenses.get(dto.license_id or "")
    if rec is None:
        for r in provider.licenses.values():
            if r["key"] == dto.license_key:
                rec = r
                break
    assert rec is not None
    assert rec.get("metadata", {}).get("grace_days") == 0


def test_daily_beta_non_beta_fp_refused(ctx):
    provider, store, _client = ctx
    fp = _fp()
    # NOT marking as beta
    hw = _hw(fp)
    t0 = datetime(2026, 11, 6, 2, 0, 0, tzinfo=timezone.utc)

    with pytest.raises(TrialClaimError) as exc_info:
        _claim(provider, hw, claim_kind="daily_beta", now=t0)
    assert exc_info.value.code == "TRIAL_NOT_ELIGIBLE"


# ---------------------------------------------------------------------------
# HTTP-level test
# ---------------------------------------------------------------------------

def test_daily_beta_http_endpoint(ctx):
    """POST /v1/trials/claim with claim_kind=daily_beta returns extra fields."""
    provider, store, client = ctx
    fp = _fp()
    _mark_beta_fp(store, fp)

    resp = client.post(
        "/v1/trials/claim",
        json={"hardware": {"fingerprint": fp, "hostname": "h", "platform": "linux", "components": {}},
              "claim_kind": "daily_beta"},
        headers={"CF-Connecting-IP": "1.2.3.4"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is True
    assert data["claim_kind"] == "daily_beta"
    assert "claim_day" in data
    assert data["duration_hours"] == 1
    assert data["daily_trial_eligible"] is True
    assert data["plan"] == DAILY_BETA_TRIAL_PLAN

    # Idempotent second call
    resp2 = client.post(
        "/v1/trials/claim",
        json={"hardware": {"fingerprint": fp, "hostname": "h", "platform": "linux", "components": {}},
              "claim_kind": "daily_beta"},
        headers={"CF-Connecting-IP": "1.2.3.4"},
    )
    assert resp2.status_code == 200
    assert resp2.json()["license_key"] == data["license_key"]
    assert resp2.json()["expires_at"] == data["expires_at"]
