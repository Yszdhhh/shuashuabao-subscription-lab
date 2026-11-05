"""Beta feedback: POST /v1/feedback/submit, /v1/feedback/status and the /admin review flow."""
from __future__ import annotations

import asyncio
import base64
import json
import secrets
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from bridge.app.main import app, keygen_provider
from contracts.entitlement import HardwareFingerprint

ADMIN_PW = "feedback-test-admin-pw"
client = TestClient(app, client=("127.0.0.1", 50000))
PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 32


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    monkeypatch.setenv("SUBSCRIPTION_ADMIN_PASSWORD", ADMIN_PW)
    monkeypatch.setenv("SUBSCRIPTION_ADMIN_USER", "admin")
    monkeypatch.delenv("SUBSCRIPTION_ADMIN_TOKEN", raising=False)
    monkeypatch.setenv("SUBSCRIPTION_ADMIN_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("FEEDBACK_MAX_PER_DAY", raising=False)


def _admin() -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"admin:{ADMIN_PW}".encode()).decode()}


def _hw(fp: str) -> HardwareFingerprint:
    return HardwareFingerprint(fingerprint=fp, platform="windows", components={})


def _card(fp: str, beta: bool = True) -> str:
    kw = (dict(plan="trial_1d", tier="beta", metadata={"tier": "beta", "is_beta_user": True}) if beta
          else dict(plan="go_daily", tier="go", metadata={"tier": "go"}))
    dto = asyncio.run(keygen_provider.create_license("fbtest", "fb@test.local", duration_days=1, device_limit=1, **kw))
    asyncio.run(keygen_provider.activate_device(dto.license_key, _hw(fp)))
    return dto.license_key


def _body(fp: str, key: str = "", **over) -> dict:
    body = {"request_id": secrets.token_hex(16), "category": "体验建议", "content": "这是一条至少二十个字的测试反馈内容，用于验证接口。",
            "screenshots": [], "license_key": key, "hardware": {"fingerprint": fp, "components": {}, "platform": "windows"}}
    body.update(over)
    return body


def _submit(body: dict):
    return client.post("/v1/feedback/submit", json=body)


def _status(fp: str, fid: str, token: str):
    return client.post("/v1/feedback/status", json={"feedback_id": fid, "receipt_token": token,
                                                    "hardware": {"fingerprint": fp, "components": {}, "platform": "windows"}})


def _new(fp=None, **over):
    fp = fp or secrets.token_hex(32)
    r = _submit(_body(fp, _card(fp), **over))
    assert r.status_code == 200, r.text
    return fp, r.json()


def test_submit_ok_shape_and_no_card_leak():
    shot = {"name": "shot_1.png", "mime": "image/png", "data_b64": base64.b64encode(PNG).decode()}
    fp, data = _new(screenshots=[shot], diagnostics_b64=base64.b64encode(b"PK\x03\x04zip").decode())
    assert data["ok"] is True and data["status"] == "pending"
    assert data["feedback_id"] and data["receipt_token"] and data["created_at"].endswith("Z")
    assert not {"granted_card", "grant_id"} & set(data)
    # only the hash is persisted
    store = keygen_provider.event_store
    dump = json.dumps(store._conn.execute("SELECT * FROM feedback WHERE feedback_id = ?", (data["feedback_id"],)).fetchall(), default=str)
    assert data["receipt_token"] not in dump


@pytest.mark.parametrize("mutate,code,http", [
    (dict(content="太短"), "FEEDBACK_INVALID", 400),
    (dict(content="长" * 501), "FEEDBACK_INVALID", 400),
    (dict(category="x" * 33), "FEEDBACK_INVALID", 400),
    (dict(request_id="short"), "FEEDBACK_INVALID", 400),
    (dict(screenshots=[{"name": "a.png", "mime": "image/png", "data_b64": base64.b64encode(b"not an image").decode()}]), "FEEDBACK_INVALID", 400),
    (dict(screenshots=[{"name": "a.png", "mime": "image/jpeg", "data_b64": base64.b64encode(PNG).decode()}]), "FEEDBACK_INVALID", 400),
    (dict(screenshots=[{"name": "a.png", "mime": "image/png", "data_b64": base64.b64encode(PNG).decode()}] * 4), "FEEDBACK_INVALID", 400),
    (dict(screenshots=[{"name": "a.png", "mime": "image/png", "data_b64": base64.b64encode(PNG + b"0" * (2 * 1024 * 1024)).decode()}]), "FEEDBACK_TOO_LARGE", 413),
    (dict(diagnostics_b64=base64.b64encode(b"notazip").decode()), "FEEDBACK_INVALID", 400),
    (dict(diagnostics_b64=base64.b64encode(b"PK\x03\x04" + b"0" * (4 * 1024 * 1024)).decode()), "FEEDBACK_TOO_LARGE", 413),
])
def test_submit_validation(mutate, code, http):
    fp = secrets.token_hex(32)
    r = _submit(_body(fp, _card(fp), **mutate))
    assert r.status_code == http and r.json() == {"ok": False, "code": code, "message": r.json()["message"]}


def test_submit_bad_fingerprint_and_non_json():
    r = _submit(_body("zz"))
    assert r.status_code == 400 and r.json()["code"] == "FEEDBACK_INVALID"
    r = client.post("/v1/feedback/submit", content=b"nope", headers={"content-type": "application/json"})
    assert r.status_code == 400 and r.json()["code"] == "FEEDBACK_INVALID"


def test_submit_not_eligible_cases():
    fp = secrets.token_hex(32)
    # no key and not a known beta fingerprint
    assert _submit(_body(fp)).json()["code"] == "FEEDBACK_NOT_ELIGIBLE"
    # key bound to a different fingerprint
    other = secrets.token_hex(32)
    key = _card(other)
    r = _submit(_body(fp, key))
    assert r.status_code == 403 and r.json()["code"] == "FEEDBACK_NOT_ELIGIBLE"
    # paid (non-beta) card on a non-beta fingerprint
    fp2 = secrets.token_hex(32)
    r = _submit(_body(fp2, _card(fp2, beta=False)))
    assert r.status_code == 403 and r.json()["code"] == "FEEDBACK_NOT_ELIGIBLE"
    # unknown key
    assert _submit(_body(fp, "SSB-0000-0000-0000")).status_code == 403


def test_submit_rate_limited(monkeypatch):
    monkeypatch.setenv("FEEDBACK_MAX_PER_DAY", "2")
    fp = secrets.token_hex(32)
    key = _card(fp)
    assert _submit(_body(fp, key)).status_code == 200
    assert _submit(_body(fp, key)).status_code == 200
    r = _submit(_body(fp, key))
    assert r.status_code == 429 and r.json()["code"] == "FEEDBACK_RATE_LIMITED"


def test_submit_replay_is_idempotent_and_rotates_receipt():
    fp = secrets.token_hex(32)
    key = _card(fp)
    body = _body(fp, key)
    first = _submit(body).json()
    again = _submit(body).json()
    assert again["feedback_id"] == first["feedback_id"] and again["receipt_token"] != first["receipt_token"]
    assert _status(fp, first["feedback_id"], first["receipt_token"]).json()["code"] == "RECEIPT_INVALID"
    assert _status(fp, again["feedback_id"], again["receipt_token"]).json()["status"] == "pending"


def test_status_requires_full_triple():
    fp, data = _new()
    ok = _status(fp, data["feedback_id"], data["receipt_token"])
    assert ok.status_code == 200 and ok.json()["ok"] is True and ok.json()["status"] == "pending"
    assert "granted_card" not in ok.json()
    bad_tok = _status(fp, data["feedback_id"], "x" * 40)
    assert bad_tok.status_code == 401 and bad_tok.json()["code"] == "RECEIPT_INVALID"
    bad_fp = _status(secrets.token_hex(32), data["feedback_id"], data["receipt_token"])
    assert bad_fp.status_code == 401 and bad_fp.json()["code"] == "RECEIPT_INVALID"
    missing = _status(fp, "fb_doesnotexist", data["receipt_token"])
    assert missing.status_code == 404 and missing.json()["code"] == "FEEDBACK_NOT_FOUND"
    empty = _status(fp, "", "")
    assert empty.status_code == 400 and empty.json()["code"] == "FEEDBACK_INVALID"


def test_admin_requires_auth_and_lists_masked():
    fp, data = _new()
    assert client.get("/admin/feedback").status_code == 401
    assert client.post("/admin/feedback/decide", json={"feedback_id": data["feedback_id"], "decision": "plus"}).status_code == 401
    r = client.get("/admin/feedback?status=pending", headers=_admin())
    assert r.status_code == 200
    item = next(i for i in r.json()["items"] if i["feedback_id"] == data["feedback_id"])
    assert fp not in r.text and item["fingerprint_masked"] == f"{fp[:6]}…{fp[-4:]}"
    assert item["has_diagnostics"] is False and item["status"] == "pending" and "receipt_hash" not in r.text


def test_admin_page_shows_pending_card_with_thumbnail():
    shot = {"name": "shot_1.png", "mime": "image/png", "data_b64": base64.b64encode(PNG).decode()}
    fp, data = _new(screenshots=[shot])
    page = client.get("/admin", headers=_admin())
    assert page.status_code == 200 and data["feedback_id"] in page.text
    assert "data:image/png;base64," in page.text and "name='decision' value='pro'" in page.text
    raw = client.get(f"/admin/feedback/{data['feedback_id']}/screenshots/0", headers=_admin())
    assert raw.status_code == 200 and raw.content == PNG and raw.headers["content-type"] == "image/png"
    assert client.get(f"/admin/feedback/{data['feedback_id']}/screenshots/0").status_code == 401


def _decide(fid, decision, **extra):
    return client.post("/admin/feedback/decide", json={"feedback_id": fid, "decision": decision, **extra}, headers=_admin())


def test_decide_pro_grants_card_once_and_status_returns_it(tmp_path):
    fp, data = _new()
    before = len(keygen_provider.licenses)
    d1 = _decide(data["feedback_id"], "pro", review_note="好建议")
    assert d1.status_code == 200 and d1.json()["status"] == "approved_granted" and d1.json()["idempotent"] is False
    assert len(keygen_provider.licenses) == before + 1
    d2 = _decide(data["feedback_id"], "pro")
    assert d2.status_code == 200 and d2.json()["idempotent"] is True
    assert d2.json()["grant"] == d1.json()["grant"] and len(keygen_provider.licenses) == before + 1
    d3 = _decide(data["feedback_id"], "max")        # conflicting later decision: first one wins
    assert d3.status_code == 409 and d3.json()["code"] == "FEEDBACK_ALREADY_DECIDED" and len(keygen_provider.licenses) == before + 1
    st = _status(fp, data["feedback_id"], data["receipt_token"]).json()
    assert st["status"] == "approved_granted" and st["reward_tier"] == "pro" and st["review_note"] == "好建议"
    assert st["grant_id"] == f"fbk-{data['feedback_id']}" and st["granted_card"].startswith("SSB-")
    # the card works as a normal Pro license
    dto = asyncio.run(keygen_provider.get_license(st["granted_card"]))
    assert dto.tier == "pro" and dto.plan == "pro_weekly"
    asyncio.run(keygen_provider.activate_device(st["granted_card"], _hw(fp)))
    # audit: decision recorded, never the full card
    audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "feedback_decide" in audit and st["granted_card"] not in audit and fp not in audit


@pytest.mark.parametrize("decision,tier,plan,days", [("plus", "plus", "plus_daily", 1), ("max", "max", "max_monthly", 30)])
def test_decide_paid_tiers(decision, tier, plan, days):
    fp, data = _new()
    assert _decide(data["feedback_id"], decision).status_code == 200
    st = _status(fp, data["feedback_id"], data["receipt_token"]).json()
    dto = asyncio.run(keygen_provider.get_license(st["granted_card"]))
    assert (dto.tier, dto.plan) == (tier, plan) and st["reward_tier"] == decision
    assert dto.metadata["activation_ttl_days"] == days


def test_decide_trial_1h_is_beta_card_without_grace():
    fp, data = _new()
    assert _decide(data["feedback_id"], "trial_1h").status_code == 200
    st = _status(fp, data["feedback_id"], data["receipt_token"]).json()
    dto = asyncio.run(keygen_provider.get_license(st["granted_card"]))
    assert dto.tier == "beta" and dto.plan == "beta_daily_1h" and dto.metadata["grace_days"] == 0
    left = (dto.expires_at - datetime.now(timezone.utc)).total_seconds()
    assert 3500 < left <= 3600 and st["reward_tier"] == "trial_1h" and st["expires_at"].endswith("Z")


def test_decide_reject_and_validation():
    fp, data = _new()
    r = _decide(data["feedback_id"], "reject", review_note="信息不足")
    assert r.status_code == 200 and r.json()["status"] == "rejected" and "grant" not in r.json()
    st = _status(fp, data["feedback_id"], data["receipt_token"]).json()
    assert st["status"] == "rejected" and st["review_note"] == "信息不足" and "granted_card" not in st
    assert _decide(data["feedback_id"], "plus").status_code == 409
    assert _decide(data["feedback_id"], "ultra").status_code == 400
    assert _decide("fb_missing", "plus").status_code == 404


def test_form_decide_redirects_and_grants():
    fp, data = _new()
    r = client.post("/admin/feedback/decide", data={"feedback_id": data["feedback_id"], "decision": "plus", "review_note": ""},
                    headers=_admin(), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/admin?message=")
    assert _status(fp, data["feedback_id"], data["receipt_token"]).json()["status"] == "approved_granted"


def test_triage_never_grants_or_leaks_note_to_client():
    fp, data = _new()
    r = client.post("/admin/feedback/triage", headers=_admin(), json={
        "feedback_id": data["feedback_id"], "label": "UX", "summary": "按钮位置建议", "suggested_tier": "pro", "review_note": "内部备注"})
    assert r.status_code == 200 and r.json()["feedback"]["agent"] == {"label": "UX", "summary": "按钮位置建议", "suggested_tier": "pro"}
    assert r.json()["feedback"]["status"] == "pending"
    st = _status(fp, data["feedback_id"], data["receipt_token"]).json()
    assert st["status"] == "pending" and st["review_note"] == "" and "granted_card" not in st
    assert client.post("/admin/feedback/triage", headers=_admin(), json={"feedback_id": data["feedback_id"], "suggested_tier": "ultra"}).status_code == 400
