"""Beta-user feedback: request validation + SQLite store (submit / receipt status / admin review).

The store shares the SqliteEventStore connection and lock (see SqliteEventStore.feedback).
Receipt tokens are never stored: only sha256(token). A reward card (granted_card) is written to the
feedback row by the admin decision and only ever returned to the submitter through the receipt-gated
status endpoint.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

CATEGORY_MAX = 32
CONTENT_MIN, CONTENT_MAX = 20, 500
MAX_SHOTS = 3
MAX_SHOT_BYTES = 2 * 1024 * 1024
MAX_DIAG_BYTES = 4 * 1024 * 1024
MAX_BODY_BYTES = 16 * 1024 * 1024
DECISIONS = ("plus", "pro", "max", "trial_1h", "reject")
STALE_GRANTING_SECONDS = 120

_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{8,64}")
_MIME_BY_MAGIC = (
    (lambda d: d.startswith(b"\x89PNG\r\n\x1a\n"), "image/png"),
    (lambda d: d.startswith(b"\xff\xd8\xff"), "image/jpeg"),
    (lambda d: d[:4] == b"RIFF" and d[8:12] == b"WEBP", "image/webp"),
)

# error code -> HTTP status (the client whitelists exactly these codes)
HTTP_STATUS = {
    "FEEDBACK_INVALID": 400,
    "FEEDBACK_TOO_LARGE": 413,
    "FEEDBACK_RATE_LIMITED": 429,
    "FEEDBACK_NOT_ELIGIBLE": 403,
    "FEEDBACK_NOT_FOUND": 404,
    "RECEIPT_INVALID": 401,
}


class FeedbackError(Exception):
    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message or code


def max_per_day() -> int:
    try:
        return max(1, int(os.environ.get("FEEDBACK_MAX_PER_DAY") or 5))
    except ValueError:
        return 5


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64(value: Any, limit: int, what: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise FeedbackError("FEEDBACK_INVALID", f"{what} data missing")
    if len(value) > limit * 4 // 3 + 8:
        raise FeedbackError("FEEDBACK_TOO_LARGE", f"{what} too large")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise FeedbackError("FEEDBACK_INVALID", f"{what} is not valid base64")
    if not data:
        raise FeedbackError("FEEDBACK_INVALID", f"{what} is empty")
    if len(data) > limit:
        raise FeedbackError("FEEDBACK_TOO_LARGE", f"{what} too large")
    return data


def parse_submit(raw: Any) -> dict:
    """Validate the client body (hardware is handled by the route). Raises FeedbackError."""
    if not isinstance(raw, dict):
        raise FeedbackError("FEEDBACK_INVALID", "JSON object required")
    request_id = raw.get("request_id")
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise FeedbackError("FEEDBACK_INVALID", "request_id must be 8-64 chars [A-Za-z0-9_-]")
    category = raw.get("category")
    category = category.strip() if isinstance(category, str) else ""
    if not category or len(category) > CATEGORY_MAX:
        raise FeedbackError("FEEDBACK_INVALID", f"category must be 1-{CATEGORY_MAX} chars")
    content = raw.get("content")
    content = content.strip() if isinstance(content, str) else ""
    if not CONTENT_MIN <= len(content) <= CONTENT_MAX:
        raise FeedbackError("FEEDBACK_INVALID", f"content must be {CONTENT_MIN}-{CONTENT_MAX} chars")
    license_key = raw.get("license_key") or ""
    if not isinstance(license_key, str) or len(license_key) > 128:
        raise FeedbackError("FEEDBACK_INVALID", "license_key invalid")

    shots_raw = raw.get("screenshots") or []
    if not isinstance(shots_raw, list) or len(shots_raw) > MAX_SHOTS:
        raise FeedbackError("FEEDBACK_INVALID", f"at most {MAX_SHOTS} screenshots")
    shots = []
    for i, item in enumerate(shots_raw, 1):
        if not isinstance(item, dict):
            raise FeedbackError("FEEDBACK_INVALID", f"screenshot {i} invalid")
        data = _b64(item.get("data_b64"), MAX_SHOT_BYTES, f"screenshot {i}")
        mime = next((m for check, m in _MIME_BY_MAGIC if check(data)), None)
        if mime is None or item.get("mime") != mime:
            raise FeedbackError("FEEDBACK_INVALID", f"screenshot {i} must be PNG/JPEG/WEBP and mime must match")
        name = re.sub(r"[^A-Za-z0-9._-]", "_", str(item.get("name") or f"shot_{i}"))[:64] or f"shot_{i}"
        shots.append({"name": name, "mime": mime, "data": data})

    diag = None
    if raw.get("diagnostics_b64"):
        diag = _b64(raw["diagnostics_b64"], MAX_DIAG_BYTES, "diagnostics")
        if not diag.startswith(b"PK\x03\x04"):
            raise FeedbackError("FEEDBACK_INVALID", "diagnostics must be a zip file")
    return {"request_id": request_id, "category": category, "content": content,
            "license_key": license_key.strip(), "shots": shots, "diag": diag}


def mask_fp(fp: str) -> str:
    return fp if len(fp) <= 12 else f"{fp[:6]}…{fp[-4:]}"


def mask_card(card: str) -> str:
    return card if len(card) <= 8 else f"{card[:4]}…{card[-4:]}"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


_COLUMNS = ("feedback_id", "request_id", "fingerprint", "license_id", "category", "content", "shots_json",
            "has_diagnostics", "receipt_hash", "status", "decision", "review_note", "agent_label",
            "agent_summary", "agent_tier", "grant_id", "granted_card", "reward_tier", "reward_expires_at",
            "reward_license_id", "created_at", "updated_at", "decided_at", "client_ip")


class FeedbackStore:
    def __init__(self, conn, lock):
        self._conn, self._lock = conn, lock
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS feedback (
                feedback_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                license_id TEXT, category TEXT NOT NULL, content TEXT NOT NULL,
                shots_json TEXT NOT NULL DEFAULT '[]', has_diagnostics INTEGER NOT NULL DEFAULT 0,
                receipt_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                decision TEXT, review_note TEXT, agent_label TEXT, agent_summary TEXT, agent_tier TEXT,
                grant_id TEXT, granted_card TEXT, reward_tier TEXT, reward_expires_at TEXT,
                reward_license_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                decided_at TEXT, client_ip TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS feedback_fp_request ON feedback (fingerprint, request_id);
            CREATE INDEX IF NOT EXISTS feedback_status_created ON feedback (status, created_at);
            CREATE TABLE IF NOT EXISTS feedback_blobs (
                feedback_id TEXT NOT NULL, kind TEXT NOT NULL, idx INTEGER NOT NULL,
                mime TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY (feedback_id, kind, idx)
            );
        """)

    def _row(self, where: str, args: tuple) -> Optional[dict]:
        r = self._conn.execute(f"SELECT {','.join(_COLUMNS)} FROM feedback WHERE {where}", args).fetchone()
        return dict(zip(_COLUMNS, r)) if r else None

    def get(self, feedback_id: str) -> Optional[dict]:
        with self._lock:
            return self._row("feedback_id = ?", (feedback_id,))

    # -- submit / status -----------------------------------------------------------------------
    def submit(self, fp: str, parsed: dict, license_id: Optional[str], client_ip: str) -> tuple[dict, str]:
        """Idempotent per (fingerprint, request_id). A replay rotates the receipt token (only the
        hash is stored, so the original cannot be re-sent); the previous token stops working."""
        token = secrets.token_urlsafe(32)
        now = _now()
        with self._lock:
            row = self._row("fingerprint = ? AND request_id = ?", (fp, parsed["request_id"]))
            if row:
                self._conn.execute("UPDATE feedback SET receipt_hash = ? WHERE feedback_id = ?",
                                   (_hash(token), row["feedback_id"]))
                return row, token
            since = _iso(now - timedelta(days=1))
            n = self._conn.execute("SELECT COUNT(*) FROM feedback WHERE fingerprint = ? AND created_at >= ?",
                                   (fp, since)).fetchone()[0]
            if n >= max_per_day():
                raise FeedbackError("FEEDBACK_RATE_LIMITED", "too many feedback submissions today")
            fid = f"fb_{secrets.token_hex(8)}"
            shots_meta = [{"name": s["name"], "mime": s["mime"], "size": len(s["data"])} for s in parsed["shots"]]
            try:
                self._conn.execute(
                    "INSERT INTO feedback (feedback_id, request_id, fingerprint, license_id, category, content, "
                    "shots_json, has_diagnostics, receipt_hash, status, created_at, updated_at, client_ip) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fid, parsed["request_id"], fp, license_id, parsed["category"], parsed["content"],
                     json.dumps(shots_meta, ensure_ascii=False), 1 if parsed["diag"] else 0, _hash(token),
                     "pending", _iso(now), _iso(now), client_ip))
                for i, s in enumerate(parsed["shots"]):
                    self._conn.execute("INSERT INTO feedback_blobs VALUES (?,?,?,?,?)",
                                       (fid, "shot", i, s["mime"], s["data"]))
                if parsed["diag"]:
                    self._conn.execute("INSERT INTO feedback_blobs VALUES (?,?,?,?,?)",
                                       (fid, "diag", 0, "application/zip", parsed["diag"]))
            except Exception:
                self._conn.execute("DELETE FROM feedback_blobs WHERE feedback_id = ?", (fid,))
                self._conn.execute("DELETE FROM feedback WHERE feedback_id = ?", (fid,))
                raise
            return self._row("feedback_id = ?", (fid,)), token

    def verify_receipt(self, feedback_id: str, token: str, fp: str) -> dict:
        row = self.get(feedback_id)
        if row is None:
            raise FeedbackError("FEEDBACK_NOT_FOUND", "feedback not found")
        if not (secrets.compare_digest(row["receipt_hash"], _hash(token))
                and secrets.compare_digest(row["fingerprint"], fp)):
            raise FeedbackError("RECEIPT_INVALID", "receipt does not match")
        return row

    # -- admin ---------------------------------------------------------------------------------
    def list(self, status: str = "", limit: int = 100) -> list[dict]:
        with self._lock:
            where, args = ("status = ?", (status,)) if status else ("1=1", ())
            r = self._conn.execute(
                f"SELECT {','.join(_COLUMNS)} FROM feedback WHERE {where} ORDER BY created_at DESC, rowid DESC LIMIT ?",
                args + (max(1, min(int(limit), 500)),)).fetchall()
        return [dict(zip(_COLUMNS, x)) for x in r]

    def counts(self) -> dict:
        with self._lock:
            return dict(self._conn.execute("SELECT status, COUNT(*) FROM feedback GROUP BY status").fetchall())

    def blob(self, feedback_id: str, kind: str, idx: int = 0) -> Optional[tuple[str, bytes]]:
        with self._lock:
            r = self._conn.execute("SELECT mime, data FROM feedback_blobs WHERE feedback_id = ? AND kind = ? AND idx = ?",
                                   (feedback_id, kind, idx)).fetchone()
        return (r[0], bytes(r[1])) if r else None

    def triage(self, feedback_id: str, label: str, summary: str, tier: str, note: str) -> dict:
        """Agent pre-screening: writes suggestions only; never changes status or grants anything."""
        with self._lock:
            if self._row("feedback_id = ?", (feedback_id,)) is None:
                raise FeedbackError("FEEDBACK_NOT_FOUND", "feedback not found")
            self._conn.execute(
                "UPDATE feedback SET agent_label = ?, agent_summary = ?, agent_tier = ?, "
                "review_note = CASE WHEN ? = '' THEN review_note ELSE ? END, updated_at = ? WHERE feedback_id = ?",
                (label, summary, tier, note, note, _iso(_now()), feedback_id))
            return self._row("feedback_id = ?", (feedback_id,))

    def begin_decision(self, feedback_id: str, decision: str) -> tuple[str, dict]:
        """Atomic claim. -> ('claimed'|'done'|'busy', row). 'done' = already decided (first decision wins)."""
        with self._lock:
            row = self._row("feedback_id = ?", (feedback_id,))
            if row is None:
                raise FeedbackError("FEEDBACK_NOT_FOUND", "feedback not found")
            if row["status"] in ("approved_granted", "rejected"):
                return "done", row
            if row["status"] == "granting":
                return "busy", row
            self._conn.execute("UPDATE feedback SET status = 'granting', decision = ?, updated_at = ? WHERE feedback_id = ?",
                               (decision, _iso(_now()), feedback_id))
            return "claimed", self._row("feedback_id = ?", (feedback_id,))

    def finish_grant(self, feedback_id: str, decision: str, grant_id: str, card: str, license_id: str,
                     reward_tier: str, expires_at: str, note: str) -> dict:
        now = _iso(_now())
        with self._lock:
            self._conn.execute(
                "UPDATE feedback SET status = 'approved_granted', decision = ?, grant_id = ?, granted_card = ?, "
                "reward_license_id = ?, reward_tier = ?, reward_expires_at = ?, review_note = CASE WHEN ? = '' "
                "THEN review_note ELSE ? END, decided_at = ?, updated_at = ? WHERE feedback_id = ?",
                (decision, grant_id, card, license_id, reward_tier, expires_at, note, note, now, now, feedback_id))
            return self._row("feedback_id = ?", (feedback_id,))

    def finish_reject(self, feedback_id: str, note: str) -> dict:
        now = _iso(_now())
        with self._lock:
            self._conn.execute(
                "UPDATE feedback SET status = 'rejected', decision = 'reject', review_note = CASE WHEN ? = '' "
                "THEN review_note ELSE ? END, decided_at = ?, updated_at = ? WHERE feedback_id = ?",
                (note, note, now, now, feedback_id))
            return self._row("feedback_id = ?", (feedback_id,))

    def abort_decision(self, feedback_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE feedback SET status = 'pending', decision = NULL, updated_at = ? "
                               "WHERE feedback_id = ? AND status = 'granting'", (_iso(_now()), feedback_id))


def admin_view(row: dict) -> dict:
    """Admin JSON shape: masked fingerprint/card; no receipt hash, no full card."""
    out = {
        "feedback_id": row["feedback_id"], "request_id": row["request_id"],
        "fingerprint_masked": mask_fp(row["fingerprint"]), "category": row["category"], "content": row["content"],
        "screenshots": [dict(m, index=i) for i, m in enumerate(json.loads(row["shots_json"] or "[]"))],
        "has_diagnostics": bool(row["has_diagnostics"]), "status": row["status"], "decision": row["decision"],
        "review_note": row["review_note"] or "", "created_at": row["created_at"], "decided_at": row["decided_at"],
        "agent": {"label": row["agent_label"] or "", "summary": row["agent_summary"] or "",
                  "suggested_tier": row["agent_tier"] or ""},
    }
    if row["status"] == "approved_granted":
        out["grant"] = {"grant_id": row["grant_id"], "reward_tier": row["reward_tier"],
                        "license_key_masked": mask_card(row["granted_card"] or ""),
                        "expires_at": row["reward_expires_at"] or ""}
    return out
