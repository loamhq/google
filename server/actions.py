"""Held actions & Google confirmation prompts awaiting owner approval in Settings › Connections › Google.

Covers two kinds of owner decisions:
  1. Loam's speaking-for-owner rule: sending/replying/forwarding email,
     responding to a calendar invite, emailing external calendar invitations,
     or sharing a Google Drive file.
  2. Google's MCP form elicitation prompts (`google_confirmation`, MCP
     protocol 2026-07-28): whenever Google asks for user confirmation before
     an agent reads or changes Workspace data (holding Google's exact message,
     choices, and opaque `requestState` privately inside `payload`).

Storage lives strictly in `$LOAM_PLUGIN_PRIVATE/pending_actions.json` (0600),
never in the vault. Speaking-for-owner entries auto-expire after 7 days;
Google confirmations expire after 24 hours locally (and re-challenge Google if
Google's upstream `requestState` expired earlier).
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

MAX_PENDING_ACTIONS = 50
ACTION_TTL_S = 7 * 24 * 3600
CONFIRMATION_TTL_S = 24 * 3600

ALLOWED_ACTION_KINDS = frozenset(
    {
        "gmail_send",
        "gmail_reply",
        "gmail_forward",
        "calendar_rsvp",
        "calendar_invite",
        "drive_share",
        "google_confirmation",
    }
)


def _now_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class HeldActionStore:
    """Thread-safe 0600 queue of owner-approval-required Google actions & confirmations."""

    def __init__(
        self,
        private_dir: Path,
        *,
        clock: Callable[[], float] | None = None,
        notifier: Callable[[str, str], None] | None = None,
        on_expire: Callable[[list[dict[str, Any]]], None] | None = None,
    ) -> None:
        self.private_dir = Path(private_dir)
        self.private_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.private_dir, 0o700)
        self.path = self.private_dir / "pending_actions.json"
        self._clock = clock or time.time
        self._notifier = notifier
        self._on_expire = on_expire
        self._lock = threading.Lock()
        self._inflight: set[str] = set()
        self._actions: list[dict[str, Any]] = self._load()

    def set_on_expire(self, callback: Callable[[list[dict[str, Any]]], None] | None) -> None:
        with self._lock:
            self._on_expire = callback

    def _load(self) -> list[dict[str, Any]]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("actions"), list):
                return [a for a in raw["actions"] if isinstance(a, dict)]
        except (OSError, ValueError):
            pass
        return []

    def _prune_locked(self) -> list[dict[str, Any]]:
        now = self._clock()
        kept: list[dict[str, Any]] = []
        expired: list[dict[str, Any]] = []
        for a in self._actions:
            aid = str(a.get("id") or "")
            is_live = a.get("status") == "pending" and float(a.get("expires_ts") or 0) > now
            if is_live or (aid and aid in self._inflight):
                kept.append(a)
            else:
                expired.append(json.loads(json.dumps(a)))
        if len(kept) > MAX_PENDING_ACTIONS:
            overflow = len(kept) - MAX_PENDING_ACTIONS
            evicted = 0
            trimmed: list[dict[str, Any]] = []
            for a in kept:
                aid = str(a.get("id") or "")
                if evicted < overflow and not (aid and aid in self._inflight):
                    expired.append(json.loads(json.dumps(a)))
                    evicted += 1
                else:
                    trimmed.append(a)
            kept = trimmed
        self._actions = kept
        return expired

    def _write_locked(self) -> None:
        fd, tmp_name = tempfile.mkstemp(dir=self.private_dir, prefix=".actions.", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"version": 1, "actions": self._actions}, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        finally:
            tmp.unlink(missing_ok=True)

    def _save_locked(self) -> list[dict[str, Any]]:
        expired = self._prune_locked()
        self._write_locked()
        return expired

    def _dispatch_expired(self, expired: list[dict[str, Any]]) -> None:
        if not expired:
            return
        cb = self._on_expire
        if cb is not None:
            with contextlib.suppress(Exception):
                cb(expired)

    def prune_expired(self) -> int:
        """Prune expired actions, persist if anything changed, and notify expiry hooks."""
        with self._lock:
            expired = self._prune_locked()
            if expired:
                self._write_locked()
        self._dispatch_expired(expired)
        return len(expired)

    def create_with_meta(
        self,
        *,
        kind: str,
        requested_by: str,
        title: str,
        summary: str,
        details: dict[str, Any],
        payload: dict[str, Any],
        draft_id: str | None = None,
        account: str | None = None,
        account_key: str | None = None,
        notify: bool = True,
        notify_group_key: str | None = None,
        notify_summary: str | None = None,
        ttl_s: float | None = None,
        dedupe_key: str | None = None,
        thread_id: str | None = None,
        session_id: str | None = None,
        persona: str | None = None,
        defer_notify: bool = False,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        if kind not in ALLOWED_ACTION_KINDS:
            raise ValueError(f"Unsupported held action kind: {kind!r}")
        now = self._clock()
        effective_ttl = (
            float(ttl_s)
            if ttl_s is not None
            else (CONFIRMATION_TTL_S if kind == "google_confirmation" else ACTION_TTL_S)
        )
        acct_email = (account or "").strip() or None
        acct_key = (account_key or "").strip() or None
        clean_dedupe = (dedupe_key or "").strip() or None
        clean_notify_group = (notify_group_key or "").strip() or None
        clean_by = (requested_by or "agent").strip()[:48]
        clean_title = title.strip()[:160]
        clean_summary = summary.strip()[:300]
        clean_notify_text = (notify_summary or clean_summary).strip()[:200]
        clean_tid = (thread_id or "").strip()[:80] or None
        clean_sid = (session_id or "").strip()[:120] or None
        clean_persona = (persona or "").strip().lower()[:64] or None

        def _matches_notify_group(a: dict[str, Any]) -> bool:
            if not clean_notify_group or a.get("kind") != kind or a.get("status") != "pending":
                return False
            existing_group = str(a.get("notify_group_key") or "").strip()
            if existing_group:
                return existing_group == clean_notify_group
            # Legacy pre-1.2.1 cards persisted without `notify_group_key`:
            # treat any open non-setup confirmation for the same account+product as already notified.
            if kind == "google_confirmation":
                det = a.get("details") if isinstance(a.get("details"), dict) else {}
                if det.get("setup_step"):
                    return False
                prod = str(det.get("product") or "").strip()
                a_key = str(a.get("account_key") or "").strip()
                a_email = str(a.get("account") or "").strip().lower()
                if prod and a_key and f"{a_key}:{prod}" == clean_notify_group:
                    return True
                if prod and acct_email and a_email and a_email == acct_email.lower() and clean_notify_group.endswith(f":{prod}"):
                    return True
            return False

        want_notify = False
        deduped = False
        expired: list[dict[str, Any]] = []
        with self._lock:
            expired.extend(self._prune_locked())
            existing = None
            if clean_dedupe:
                for a in self._actions:
                    if a.get("kind") == kind and a.get("dedupe_key") == clean_dedupe and a.get("status") == "pending":
                        existing = a
                        break
            if existing is not None:
                deduped = True
                existing["requested_by"] = clean_by
                existing["account"] = acct_email
                existing["account_key"] = acct_key
                existing["title"] = clean_title
                existing["summary"] = clean_summary
                existing["details"] = details
                existing["payload"] = payload
                if clean_tid:
                    existing["thread_id"] = clean_tid
                if clean_sid:
                    existing["session_id"] = clean_sid
                if clean_persona:
                    existing["persona"] = clean_persona
                if clean_notify_group and not existing.get("notify_group_key"):
                    existing["notify_group_key"] = clean_notify_group
                existing["updated_at"] = _now_iso(now)
                existing["expires_at"] = _now_iso(now + effective_ttl)
                existing["expires_ts"] = now + effective_ttl
                expired.extend(self._save_locked())
                rec = existing
            else:
                group_already_open = bool(
                    clean_notify_group and any(_matches_notify_group(a) for a in self._actions)
                )
                want_notify = bool(notify and not group_already_open)
                action_id = f"ga_{secrets.token_urlsafe(12)}"
                rec = {
                    "id": action_id,
                    "kind": kind,
                    "status": "pending",
                    "requested_by": clean_by,
                    "account": acct_email,
                    "account_key": acct_key,
                    "title": clean_title,
                    "summary": clean_summary,
                    "details": details,
                    "payload": payload,
                    "draft_id": draft_id,
                    "dedupe_key": clean_dedupe,
                    "notify_group_key": clean_notify_group,
                    "notified": bool(want_notify and (defer_notify or self._notifier is not None)),
                    **({"thread_id": clean_tid} if clean_tid else {}),
                    **({"session_id": clean_sid} if clean_sid else {}),
                    **({"persona": clean_persona} if clean_persona else {}),
                    "created_at": _now_iso(now),
                    "expires_at": _now_iso(now + effective_ttl),
                    "expires_ts": now + effective_ttl,
                }
                self._actions.append(rec)
                expired.extend(self._save_locked())
            pub = self._public_view(rec)
            meta = {
                "deduped": deduped,
                "want_notify": want_notify,
                "notify_msg": f"{clean_notify_text} ({acct_email})" if acct_email else clean_notify_text,
                "requested_by": clean_by,
                "ttl_seconds": int(effective_ttl),
                "loam_card_id": rec.get("loam_card_id"),
                "thread_id": rec.get("thread_id"),
                "persona": rec.get("persona"),
            }

        self._dispatch_expired(expired)
        if want_notify and not defer_notify and self._notifier is not None:
            self.trigger_notify(meta["notify_msg"], clean_by)
        return pub, meta

    def create(
        self,
        *,
        kind: str,
        requested_by: str,
        title: str,
        summary: str,
        details: dict[str, Any],
        payload: dict[str, Any],
        draft_id: str | None = None,
        account: str | None = None,
        account_key: str | None = None,
        notify: bool = True,
        notify_group_key: str | None = None,
        notify_summary: str | None = None,
        ttl_s: float | None = None,
        dedupe_key: str | None = None,
        thread_id: str | None = None,
        session_id: str | None = None,
        persona: str | None = None,
        defer_notify: bool = False,
    ) -> dict[str, Any]:
        pub, _ = self.create_with_meta(
            kind=kind,
            requested_by=requested_by,
            title=title,
            summary=summary,
            details=details,
            payload=payload,
            draft_id=draft_id,
            account=account,
            account_key=account_key,
            notify=notify,
            notify_group_key=notify_group_key,
            notify_summary=notify_summary,
            ttl_s=ttl_s,
            dedupe_key=dedupe_key,
            thread_id=thread_id,
            session_id=session_id,
            persona=persona,
            defer_notify=defer_notify,
        )
        return pub

    def trigger_notify(self, summary: str, requested_by: str) -> None:
        """Fire the fallback local notifier in a daemon thread (used when cards gateway is unavailable)."""
        if self._notifier is None:
            return
        threading.Thread(
            target=self._safe_notify,
            args=(summary, requested_by),
            daemon=True,
        ).start()

    def set_loam_card_id(self, action_id: str, card_id: str | None) -> bool:
        """Persist the matching Loam pending card id on an open action."""
        clean_cid = (card_id or "").strip() or None
        expired: list[dict[str, Any]] = []
        updated = False
        with self._lock:
            for a in self._actions:
                if a.get("id") == action_id and a.get("status") == "pending":
                    if clean_cid:
                        a["loam_card_id"] = clean_cid
                    else:
                        a.pop("loam_card_id", None)
                    expired.extend(self._save_locked())
                    updated = True
                    break
        self._dispatch_expired(expired)
        return updated

    def update_pending(
        self,
        action_id: str,
        *,
        details: dict[str, Any],
        payload: dict[str, Any],
        title: str | None = None,
        summary: str | None = None,
        ttl_s: float | None = None,
    ) -> dict[str, Any] | None:
        """Update an existing pending action in place (e.g. fresh Google `requestState` after expiry)."""
        now = self._clock()
        expired: list[dict[str, Any]] = []
        result: dict[str, Any] | None = None
        with self._lock:
            expired.extend(self._prune_locked())
            for a in self._actions:
                if a.get("id") == action_id and a.get("status") == "pending":
                    if title is not None:
                        a["title"] = title.strip()[:160]
                    if summary is not None:
                        a["summary"] = summary.strip()[:300]
                    a["details"] = details
                    a["payload"] = payload
                    effective_ttl = (
                        float(ttl_s)
                        if ttl_s is not None
                        else (CONFIRMATION_TTL_S if a.get("kind") == "google_confirmation" else ACTION_TTL_S)
                    )
                    a["updated_at"] = _now_iso(now)
                    a["expires_at"] = _now_iso(now + effective_ttl)
                    a["expires_ts"] = now + effective_ttl
                    expired.extend(self._save_locked())
                    result = self._public_view(a)
                    break
            else:
                if expired:
                    self._write_locked()
        self._dispatch_expired(expired)
        return result

    def _safe_notify(self, summary: str, requested_by: str) -> None:
        with contextlib.suppress(Exception):
            if self._notifier is not None:
                self._notifier(summary, requested_by)

    @staticmethod
    def _public_view(rec: dict[str, Any]) -> dict[str, Any]:
        # NOTE: `payload` (which holds opaque `request_state` and execution args) is NEVER exposed here.
        return {
            "id": rec["id"],
            "kind": rec["kind"],
            "status": rec["status"],
            "requested_by": rec.get("requested_by") or "agent",
            "account": rec.get("account") or None,
            "title": rec.get("title") or "",
            "summary": rec.get("summary") or "",
            "details": rec.get("details") or {},
            "draft_id": rec.get("draft_id"),
            "created_at": rec.get("created_at"),
            "expires_at": rec.get("expires_at"),
        }

    def list_pending(self, *, account: str | None = None, account_key: str | None = None) -> list[dict[str, Any]]:
        needle_email = (account or "").strip().lower()
        needle_key = (account_key or "").strip()
        with self._lock:
            expired = self._prune_locked()
            if expired:
                self._write_locked()
            items = list(reversed(self._actions))
            if needle_email or needle_key:
                items = [
                    a
                    for a in items
                    if (needle_key and str(a.get("account_key") or "").strip() == needle_key)
                    or (needle_email and str(a.get("account") or "").strip().lower() == needle_email)
                ]
            out = [self._public_view(a) for a in items]
        self._dispatch_expired(expired)
        return out

    def get_for_execution(self, action_id: str) -> dict[str, Any] | None:
        found: dict[str, Any] | None = None
        with self._lock:
            expired = self._prune_locked()
            if expired:
                self._write_locked()
            for a in self._actions:
                if a.get("id") == action_id and a.get("status") == "pending":
                    found = json.loads(json.dumps(a))
                    break
        self._dispatch_expired(expired)
        return found

    def try_claim(self, action_id: str) -> tuple[dict[str, Any] | None, bool]:
        """Atomically claim an open action for execution/dismissal.

        Returns `(record_copy, already_inflight)`:
          - `(rec, False)` when claimed successfully (caller MUST call `release_claim(action_id)`).
          - `(None, True)` when another concurrent request already owns this `action_id`.
          - `(None, False)` when the action does not exist or is already finished.
        """
        result: tuple[dict[str, Any] | None, bool] = (None, False)
        with self._lock:
            expired = self._prune_locked()
            if expired:
                self._write_locked()
            if action_id in self._inflight:
                result = (None, True)
            else:
                for a in self._actions:
                    if a.get("id") == action_id and a.get("status") == "pending":
                        self._inflight.add(action_id)
                        result = (json.loads(json.dumps(a)), False)
                        break
        self._dispatch_expired(expired)
        return result

    def release_claim(self, action_id: str) -> None:
        with self._lock:
            self._inflight.discard(action_id)

    def list_internal_for_account(
        self,
        *,
        account: str | None = None,
        account_key: str | None = None,
    ) -> list[dict[str, Any]]:
        needle_email = (account or "").strip().lower()
        needle_key = (account_key or "").strip()
        if not needle_email and not needle_key:
            return []
        with self._lock:
            expired = self._prune_locked()
            if expired:
                self._write_locked()
            out: list[dict[str, Any]] = []
            for a in self._actions:
                a_key = str(a.get("account_key") or "").strip()
                a_email = str(a.get("account") or "").strip().lower()
                if (needle_key and a_key == needle_key) or (needle_email and a_email == needle_email):
                    out.append(json.loads(json.dumps(a)))
        self._dispatch_expired(expired)
        return out

    def list_internal_all(self) -> list[dict[str, Any]]:
        with self._lock:
            expired = self._prune_locked()
            if expired:
                self._write_locked()
            out = [json.loads(json.dumps(a)) for a in self._actions]
        self._dispatch_expired(expired)
        return out

    def find_matching_confirmations(
        self,
        *,
        account_key: str | None = None,
        account: str | None = None,
        product: str,
        upstream_tool: str,
        exclude_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return internal copies of open `google_confirmation` entries for one (account, product, upstream_tool)."""
        needle_key = (account_key or "").strip()
        needle_email = (account or "").strip().lower()
        target_prod = (product or "").strip()
        target_tool = (upstream_tool or "").strip()
        if not target_prod or not target_tool or (not needle_key and not needle_email):
            return []
        matches: list[dict[str, Any]] = []
        with self._lock:
            expired = self._prune_locked()
            if expired:
                self._write_locked()
            for a in self._actions:
                if a.get("kind") != "google_confirmation" or a.get("status") != "pending":
                    continue
                if exclude_id and a.get("id") == exclude_id:
                    continue
                a_key = str(a.get("account_key") or "").strip()
                a_email = str(a.get("account") or "").strip().lower()
                acct_match = (needle_key and a_key and a_key == needle_key) or (
                    needle_email and a_email and a_email == needle_email
                )
                if not acct_match:
                    continue
                pay = a.get("payload") if isinstance(a.get("payload"), dict) else {}
                det = a.get("details") if isinstance(a.get("details"), dict) else {}
                a_prod = str(pay.get("product") or det.get("product") or "").strip()
                a_tool = str(pay.get("upstream_tool") or det.get("upstream_tool") or "").strip()
                if a_prod == target_prod and a_tool == target_tool:
                    matches.append(json.loads(json.dumps(a)))
        self._dispatch_expired(expired)
        return matches

    def remove(self, action_id: str) -> bool:
        expired: list[dict[str, Any]] = []
        with self._lock:
            before = len(self._actions)
            self._actions = [a for a in self._actions if a.get("id") != action_id]
            changed = len(self._actions) != before
            if changed:
                expired.extend(self._save_locked())
        self._dispatch_expired(expired)
        return changed

    def remove_for_account(self, *, account: str | None = None, account_key: str | None = None) -> int:
        """Remove pending actions belonging only to a specific disconnected account."""
        needle_email = (account or "").strip().lower()
        needle_key = (account_key or "").strip()
        if not needle_email and not needle_key:
            return 0
        expired: list[dict[str, Any]] = []
        with self._lock:
            before = len(self._actions)
            kept: list[dict[str, Any]] = []
            for a in self._actions:
                a_key = str(a.get("account_key") or "").strip()
                a_email = str(a.get("account") or "").strip().lower()
                match = (needle_key and a_key == needle_key) or (needle_email and a_email == needle_email)
                if not match:
                    kept.append(a)
            removed = before - len(kept)
            if removed:
                self._actions = kept
                expired.extend(self._save_locked())
        self._dispatch_expired(expired)
        return removed

    def clear_all(self) -> None:
        with self._lock:
            self._actions = []
            self._write_locked()
