"""Per-box daily Google API quota tracking (`quota.json`, 0600) and relay reporting.

Tracks only numbers per `(day_utc, product)` for `gmail`, `calendar`, `drive`,
and `people`. Never records content, queries, emails, or tokens.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

PRODUCTS = ("gmail", "calendar", "drive", "people")
RETENTION_DAYS = 35
REPORT_DEBOUNCE_S = 30.0


def _today_utc(now_ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(now_ts if now_ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%d")


def _now_iso(now_ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(now_ts if now_ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class QuotaTracker:
    """Thread-safe local daily request counter with optional non-blocking relay push."""

    def __init__(
        self,
        private_dir: Path,
        *,
        reporter: Callable[[str, dict[str, dict[str, int]]], None] | None = None,
        clock: Callable[[], float] | None = None,
        debounce_s: float = REPORT_DEBOUNCE_S,
    ) -> None:
        self.private_dir = Path(private_dir)
        self.private_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.private_dir, 0o700)
        self.path = self.private_dir / "quota.json"
        self._reporter = reporter
        self._clock = clock or time.time
        self._debounce_s = debounce_s
        self._lock = threading.Lock()
        self._last_report_at = 0.0
        self._data = self._load()

    def set_reporter(self, reporter: Callable[[str, dict[str, dict[str, int]]], None] | None) -> None:
        self._reporter = reporter

    def _load(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("days"), dict):
                return raw
        except (OSError, ValueError):
            pass
        return {"version": 1, "days": {}}

    def _save(self) -> None:
        cutoff = (
            datetime.fromtimestamp(self._clock(), tz=timezone.utc) - timedelta(days=RETENTION_DAYS)
        ).strftime("%Y-%m-%d")
        days = self._data.get("days")
        if isinstance(days, dict):
            stale = [d for d in days if d < cutoff]
            for d in stale:
                days.pop(d, None)
        fd, tmp_name = tempfile.mkstemp(dir=self.private_dir, prefix=".quota.", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._data, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        finally:
            tmp.unlink(missing_ok=True)

    def record(self, product: str, *, units: int = 1, throttled: bool = False, error: bool = False) -> dict[str, Any]:
        prod = product if product in PRODUCTS else "gmail"
        now = self._clock()
        day = _today_utc(now)
        snapshot_for_report: dict[str, dict[str, int]] | None = None
        should_report = False

        with self._lock:
            days = self._data.setdefault("days", {})
            day_map = days.setdefault(day, {})
            entry = day_map.setdefault(prod, {"requests": 0, "throttled": 0, "errors": 0, "last_at": ""})
            entry["requests"] = int(entry.get("requests", 0)) + max(1, int(units))
            if throttled:
                entry["throttled"] = int(entry.get("throttled", 0)) + 1
            if error:
                entry["errors"] = int(entry.get("errors", 0)) + 1
            entry["last_at"] = _now_iso(now)
            self._save()

            if self._reporter is not None and (throttled or (now - self._last_report_at) >= self._debounce_s):
                self._last_report_at = now
                should_report = True
                snapshot_for_report = {
                    p: {
                        "requests": int((day_map.get(p) or {}).get("requests", 0)),
                        "throttled": int((day_map.get(p) or {}).get("throttled", 0)),
                    }
                    for p in PRODUCTS
                    if p in day_map
                }

        if should_report and snapshot_for_report and self._reporter is not None:
            self._dispatch_report(day, snapshot_for_report)

        return self.today()

    def _dispatch_report(self, day: str, products_payload: dict[str, dict[str, int]]) -> None:
        reporter = self._reporter
        if reporter is None:
            return

        def _bg() -> None:
            with contextlib.suppress(Exception):
                reporter(day, products_payload)

        threading.Thread(target=_bg, name="google-quota-report", daemon=True).start()

    def flush_to_relay(self) -> bool:
        """Synchronously report today's counts to the relay if any exist."""
        reporter = self._reporter
        if reporter is None:
            return False
        day = _today_utc(self._clock())
        with self._lock:
            day_map = (self._data.get("days") or {}).get(day) or {}
            payload = {
                p: {
                    "requests": int((day_map.get(p) or {}).get("requests", 0)),
                    "throttled": int((day_map.get(p) or {}).get("throttled", 0)),
                }
                for p in PRODUCTS
                if p in day_map
            }
        if not payload:
            return False
        try:
            reporter(day, payload)
            return True
        except Exception:  # noqa: BLE001
            return False

    def today(self) -> dict[str, Any]:
        day = _today_utc(self._clock())
        with self._lock:
            day_map = (self._data.get("days") or {}).get(day) or {}
            products = {
                p: {
                    "requests": int((day_map.get(p) or {}).get("requests", 0)),
                    "throttled": int((day_map.get(p) or {}).get("throttled", 0)),
                    "errors": int((day_map.get(p) or {}).get("errors", 0)),
                }
                for p in PRODUCTS
            }
        total = sum(v["requests"] for v in products.values())
        throttled = sum(v["throttled"] for v in products.values())
        return {
            "day_utc": day,
            "total_requests": total,
            "total_throttled": throttled,
            "products": products,
        }


def make_relay_quota_reporter(
    relay_url_fn: Callable[[], str | None],
    box_token_fn: Callable[[], str | None],
    *,
    timeout_s: float = 5.0,
) -> Callable[[str, dict[str, dict[str, int]]], None]:
    """Build a reporter callback posting numbers-only counts to `<relay_url>/google/quota`."""

    def _report(day: str, products: dict[str, dict[str, int]]) -> None:
        base = (relay_url_fn() or "").rstrip("/")
        tok = (box_token_fn() or "").strip()
        if not base or not tok:
            return
        body = json.dumps({"day": day, "products": products}).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/google/quota",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {tok}",
                "User-Agent": "loam-google-plugin/1.0",
            },
        )
        with contextlib.suppress(urllib.error.URLError, TimeoutError, OSError):
            with urllib.request.urlopen(req, timeout=timeout_s):
                pass

    return _report
