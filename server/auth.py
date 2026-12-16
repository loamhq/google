"""Private Google OAuth token management on a Loam box (`0600` in `$LOAM_PLUGIN_PRIVATE`).

Design:
  - Tokens live exclusively in `$LOAM_PLUGIN_PRIVATE/tokens.json` (`0600` in
    a `0700` folder) — never in the vault, never returned by status APIs, and
    never printed to agents or logs.
  - Multi-account storage (v2): one atomic `tokens.json` file holding an
    `accounts` map keyed by Google `sub` (with seamless legacy `email:<lower>`
    migration from v1 single-account files, upgraded in place to `sub` on next
    sign-in so duplicates never occur) plus `default_account`. Keeping accounts
    and `default_account` together in one atomically replaced `0600` file
    eliminates split-brain states when switching defaults or disconnecting.
  - Pluggable auth backends (`RelayAuthBackend` for hosted Loams configured with
    a relay box token; `DirectAuthBackend` for self-hosted Loams using their own
    Google Cloud OAuth Web client JSON).
  - PKCE S256 (`code_verifier` / `code_challenge`) + single-use CSRF `nonce`
    persisted atomically (`0600`, 10-minute TTL) so on-demand plugin restarts
    mid-consent do not break sign-in.
  - Revokes only the disconnected account's token directly at Google
    (`oauth2.googleapis.com/revoke`) and updates local storage atomically.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

DEFAULT_RELAY_URL = "https://join.myloam.space"
GOOGLE_AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_URI = "https://oauth2.googleapis.com/revoke"
GOOGLE_USERINFO_URI = "https://openidconnect.googleapis.com/v1/userinfo"

PENDING_TTL_S = 600
REFRESH_SKEW_S = 300

DEFAULT_SERVICES = ("gmail", "calendar", "drive", "contacts")
SERVICE_LABELS = {
    "gmail": "Gmail",
    "calendar": "Calendar",
    "drive": "Drive",
    "contacts": "Contacts",
}
SERVICE_SCOPE_HINTS: dict[str, tuple[str, ...]] = {
    "gmail": ("gmail.", "mail.google.com"),
    "calendar": ("/auth/calendar",),
    "drive": ("/auth/drive",),
    "contacts": ("/auth/contacts", "/auth/directory"),
}
DIRECT_SCOPES = (
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.settings.basic",
    "https://www.googleapis.com/auth/calendar",
    "https://www.googleapis.com/auth/drive",
    "https://www.googleapis.com/auth/contacts",
)
GMAIL_READ_SETUP_TOOLS = ("search_threads", "get_thread")
CALENDAR_READ_SETUP_TOOLS = ("list_events", "search_events")
READ_SETUP_TOOLS = (
    "gmail:search_threads",
    "gmail:get_thread",
    "calendar:list_events",
    "calendar:search_events",
)
# Empirically probed Workspace MCP tools that trigger form elicitation with
# `ALLOW_TOOL_ALWAYS` across Gmail, Calendar, and Drive (2026-12-04 live probe).
FULL_ACCESS_CORE_TOOLS = (
    "gmail:search_threads",
    "gmail:get_thread",
    "gmail:get_message",
    "calendar:list_calendars",
    "calendar:list_events",
    "calendar:search_events",
    "calendar:get_event",
    "calendar:create_event",
    "calendar:update_event",
    "drive:list_recent_files",
    "drive:search_files",
    "drive:get_file_metadata",
    "drive:get_file_permissions",
    "drive:read_file_content",
)
FULL_ACCESS_TOOL_KEY_RE = re.compile(r"^(gmail|calendar|drive|people):[a-z][a-z0-9_]{1,63}$")
MAX_GRANT_LOG_ENTRIES_PER_ACCOUNT = 50
EMAIL_RE = re.compile(r"^[^\s@<>\"']+@[^\s@<>\"']+\.[^\s@<>\"']+$")


def _normalize_read_setup_tools(acct: dict[str, Any] | None) -> list[str]:
    """Merge canonical `read_setup_tools` with legacy `gmail_read_tools` in fixed order."""
    if not isinstance(acct, dict):
        return []
    seen: set[str] = set()
    raw_all = acct.get("read_setup_tools")
    if isinstance(raw_all, list):
        for item in raw_all:
            if isinstance(item, str) and item in READ_SETUP_TOOLS:
                seen.add(item)
    raw_gmail = acct.get("gmail_read_tools")
    if isinstance(raw_gmail, list):
        for t in raw_gmail:
            if isinstance(t, str) and t in GMAIL_READ_SETUP_TOOLS:
                seen.add(f"gmail:{t}")
    return [step for step in READ_SETUP_TOOLS if step in seen]


def _normalize_tool_key_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        if isinstance(item, str):
            s = item.strip()
            if FULL_ACCESS_TOOL_KEY_RE.match(s) and s not in seen:
                seen.add(s)
                out.append(s)
    return out


def _normalize_full_access_tools(acct: dict[str, Any] | None) -> list[str]:
    """Return deduplicated `<product>:<upstream_tool>` entries verified/allowed for an account."""
    if not isinstance(acct, dict):
        return []
    seen: set[str] = set()
    for step in _normalize_read_setup_tools(acct):
        seen.add(step)
    for step in _normalize_tool_key_list(acct.get("full_access_tools")):
        seen.add(step)
    ordered = [s for s in FULL_ACCESS_CORE_TOOLS if s in seen]
    extras = sorted(s for s in seen if s not in FULL_ACCESS_CORE_TOOLS)
    return ordered + extras


class GoogleAuthError(Exception):
    """Auth or configuration error (safe to surface in plain words)."""

    def __init__(self, message: str, *, code: str = "auth_error", status: int = 400):
        super().__init__(message)
        self.code = code
        self.status = status


class GoogleReconnectRequired(GoogleAuthError):
    """Raised when Google revoked or expired a saved token and the owner must reconnect."""

    def __init__(
        self,
        message: str = (
            "Your Google connection expired or was revoked. "
            "Reconnect Google in Settings › Connections › Google."
        ),
    ):
        super().__init__(message, code="needs_reconnect", status=401)


def _now_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _pkce_pair() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _avatar_initial(name: str | None, email: str | None) -> str:
    for candidate in (name or "", email or ""):
        for ch in candidate.strip():
            if ch.isalnum():
                return ch.upper()
    return "G"


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def services_from_scope(scope_str: str) -> list[str]:
    low = (scope_str or "").lower()
    if not low.strip():
        return list(DEFAULT_SERVICES)
    granted: list[str] = []
    for svc in DEFAULT_SERVICES:
        hints = SERVICE_SCOPE_HINTS[svc]
        if any(h in low for h in hints):
            granted.append(svc)
    return granted


def _decode_jwt_claims(id_token: str) -> dict[str, Any]:
    """Decode unverified JWT payload claims as a fallback when userinfo is unavailable."""
    parts = (id_token or "").split(".")
    if len(parts) != 3:
        return {}
    try:
        raw = parts[1] + "=" * (-len(parts[1]) % 4)
        obj = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def default_http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    form_body: dict[str, str] | None = None,
    timeout_s: float = 20.0,
) -> tuple[int, dict[str, Any]]:
    hdrs = {"Accept": "application/json", "User-Agent": "loam-google-plugin/1.2"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif form_body is not None:
        data = urllib.parse.urlencode(form_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
            if not raw.strip():
                return resp.status, {}
            try:
                parsed = json.loads(raw)
                return resp.status, parsed if isinstance(parsed, dict) else {"raw": raw[:200]}
            except ValueError:
                return resp.status, {"raw": raw[:200]}
    except urllib.error.HTTPError as exc:
        raw = exc.read(64 * 1024).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
            if not isinstance(parsed, dict):
                parsed = {"error": raw[:200]}
        except ValueError:
            parsed = {"error": raw[:200]}
        return exc.code, parsed
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GoogleAuthError(
            "Could not reach the sign-in service right now. Please try again in a moment.",
            code="network_unreachable",
            status=502,
        ) from exc


# ---------------------------------------------------------------------------
# Auth backends: Hosted Relay (when configured) + Direct BYO Google OAuth app
# ---------------------------------------------------------------------------

ALLOWED_RELAY_HOSTS = frozenset({"join.myloam.space"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_DIRECT_CLIENT_BYTES = 64 * 1024


def _validate_relay_url(raw: str) -> str | None:
    """Allow only the declared hosted relay host (`https://join.myloam.space`) or loopback."""
    cleaned = (raw or "").strip().rstrip("/")
    if not cleaned:
        return None
    parsed = urllib.parse.urlsplit(cleaned)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host in ALLOWED_RELAY_HOSTS:
        return cleaned
    if parsed.scheme == "http" and host in LOOPBACK_HOSTS:
        return cleaned
    return None


def _mask_client_id(client_id: str) -> str:
    cid = (client_id or "").strip()
    if not cid:
        return ""
    if len(cid) <= 18:
        return cid[:4] + "…"
    return f"{cid[:8]}…{cid[-16:]}"


class RelayAuthBackend:
    """Hosted Loam sign-in via the stateless relay on `join.myloam.space`."""

    mode = "hosted_relay"

    def __init__(
        self,
        private_dir: Path,
        *,
        http_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.private_dir = Path(private_dir)
        self._http = http_fn or default_http_json

    def box_token(self) -> str | None:
        env_tok = (os.environ.get("LOAM_GOOGLE_BOX_TOKEN") or "").strip()
        if env_tok:
            return env_tok
        cand = self.private_dir / "box.token"
        try:
            val = cand.read_text(encoding="utf-8").strip()
            if val:
                return val
        except OSError:
            pass
        return None

    def relay_url(self) -> str | None:
        env_url = _validate_relay_url(os.environ.get("LOAM_GOOGLE_RELAY_URL") or "")
        if env_url:
            return env_url
        cand = self.private_dir / "relay.json"
        try:
            doc = json.loads(cand.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                u = _validate_relay_url(str(doc.get("google_relay_url") or doc.get("relay_url") or ""))
                if u:
                    return u
        except (OSError, ValueError):
            pass
        if self.box_token():
            return DEFAULT_RELAY_URL
        return None

    def is_configured(self) -> bool:
        return bool(self.box_token() and self.relay_url())

    def start(
        self,
        *,
        nonce: str,
        code_challenge: str,
        services: list[str],
        origin: str = "",
        select_account: bool = False,
        login_hint: str | None = None,
    ) -> dict[str, Any]:
        base = self.relay_url()
        tok = self.box_token()
        if not base or not tok:
            raise GoogleAuthError(
                "This Loam does not have a hosted sign-in token configured.",
                code="not_configured",
                status=503,
            )
        payload: dict[str, Any] = {
            "nonce": nonce,
            "code_challenge": code_challenge,
            "services": services,
        }
        if select_account:
            payload["select_account"] = True
        if login_hint:
            payload["login_hint"] = login_hint
        status, body = self._http(
            "POST",
            f"{base}/google/start",
            headers={"Authorization": f"Bearer {tok}"},
            json_body=payload,
        )
        if status != 200 or not body.get("auth_url"):
            raise GoogleAuthError(
                str(body.get("error") or "Could not start Google sign-in."),
                code=str(body.get("code") or "relay_error"),
                status=status if 400 <= status < 600 else 502,
            )
        return body

    def exchange(self, *, code: str, state: str, nonce: str, code_verifier: str, origin: str = "") -> dict[str, Any]:
        base = self.relay_url()
        tok = self.box_token()
        if not base or not tok:
            raise GoogleAuthError(
                "This Loam does not have a hosted sign-in token configured.",
                code="not_configured",
                status=503,
            )
        status, body = self._http(
            "POST",
            f"{base}/google/exchange",
            headers={"Authorization": f"Bearer {tok}"},
            json_body={
                "code": code,
                "state": state,
                "nonce": nonce,
                "code_verifier": code_verifier,
            },
        )
        if status != 200 or not body.get("access_token"):
            raise GoogleAuthError(
                str(body.get("error") or "Could not finish Google sign-in."),
                code=str(body.get("code") or "exchange_failed"),
                status=status if 400 <= status < 600 else 502,
            )
        return body

    def refresh(self, *, refresh_token: str) -> dict[str, Any]:
        base = self.relay_url()
        tok = self.box_token()
        if not base or not tok:
            raise GoogleAuthError(
                "This Loam does not have a hosted sign-in token configured.",
                code="not_configured",
                status=503,
            )
        status, body = self._http(
            "POST",
            f"{base}/google/refresh",
            headers={"Authorization": f"Bearer {tok}"},
            json_body={"refresh_token": refresh_token},
        )
        if status == 401 or body.get("code") == "invalid_grant":
            raise GoogleReconnectRequired(
                str(body.get("error") or "Google revoked or expired access. Reconnect Google in Settings › Connections.")
            )
        if status != 200 or not body.get("access_token"):
            raise GoogleAuthError(
                str(body.get("error") or "Could not refresh Google access token."),
                code=str(body.get("code") or "refresh_failed"),
                status=status if 400 <= status < 600 else 502,
            )
        return body


class DirectAuthBackend:
    """Self-hosted bring-your-own Google OAuth Web application mode.

    Active when `$LOAM_PLUGIN_PRIVATE/direct_client.json` is present and no
    hosted relay token is configured. Uses the exact same token store, callback
    route, MCP proxy, held actions, and UI as hosted relay mode.
    """

    mode = "direct_byo"

    def __init__(
        self,
        private_dir: Path,
        *,
        http_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.private_dir = Path(private_dir)
        self.client_path = self.private_dir / "direct_client.json"
        self._http = http_fn or default_http_json

    @staticmethod
    def parse_client_json(raw: str | dict[str, Any]) -> dict[str, Any]:
        """Validate and normalize a Google Cloud OAuth 2.0 Web application client JSON."""
        if isinstance(raw, str):
            text = raw.strip()
            if not text:
                raise GoogleAuthError(
                    "Paste or upload your Google OAuth client JSON file.",
                    code="invalid_client_json",
                    status=400,
                )
            if len(text.encode("utf-8")) > MAX_DIRECT_CLIENT_BYTES:
                raise GoogleAuthError(
                    "Client JSON is too large. Upload the OAuth client JSON downloaded from Google Cloud Console.",
                    code="invalid_client_json",
                    status=400,
                )
            try:
                doc = json.loads(text)
            except ValueError as exc:
                raise GoogleAuthError(
                    "That is not valid JSON. Paste the full OAuth client JSON downloaded from Google Cloud Console.",
                    code="invalid_client_json",
                    status=400,
                ) from exc
        elif isinstance(raw, dict):
            doc = raw
        else:
            raise GoogleAuthError(
                "Paste or upload a valid Google OAuth client JSON object.",
                code="invalid_client_json",
                status=400,
            )

        if not isinstance(doc, dict):
            raise GoogleAuthError(
                "Google OAuth client JSON must be a JSON object.",
                code="invalid_client_json",
                status=400,
            )
        if "installed" in doc and "web" not in doc:
            raise GoogleAuthError(
                "This JSON is for a Desktop app client. Create a Web application OAuth client in Google Cloud Console instead.",
                code="wrong_client_type",
                status=400,
            )

        sec = doc.get("web") if isinstance(doc.get("web"), dict) else doc
        cid = str(sec.get("client_id") or "").strip()
        csec = str(sec.get("client_secret") or "").strip()
        if not cid or not csec:
            raise GoogleAuthError(
                "Client JSON must include both client_id and client_secret.",
                code="invalid_client_json",
                status=400,
            )
        if any(ch.isspace() for ch in cid) or len(cid) > 300:
            raise GoogleAuthError("client_id in the JSON does not look valid.", code="invalid_client_json", status=400)
        if any(ch.isspace() for ch in csec) or len(csec) > 300:
            raise GoogleAuthError("client_secret in the JSON does not look valid.", code="invalid_client_json", status=400)

        raw_auth = str(sec.get("auth_uri") or "").strip()
        if raw_auth:
            pa = urllib.parse.urlsplit(raw_auth)
            if pa.scheme != "https" or (pa.hostname or "").lower() != "accounts.google.com":
                raise GoogleAuthError(
                    "auth_uri must point to https://accounts.google.com/.",
                    code="invalid_client_json",
                    status=400,
                )
        raw_token = str(sec.get("token_uri") or "").strip()
        if raw_token:
            pt = urllib.parse.urlsplit(raw_token)
            if pt.scheme != "https" or (pt.hostname or "").lower() != "oauth2.googleapis.com":
                raise GoogleAuthError(
                    "token_uri must point to https://oauth2.googleapis.com/.",
                    code="invalid_client_json",
                    status=400,
                )

        project_id = str(sec.get("project_id") or "").strip()[:120]
        raw_redirects = sec.get("redirect_uris")
        redirects = (
            [str(u).strip() for u in raw_redirects if isinstance(u, str) and u.strip()][:20]
            if isinstance(raw_redirects, list)
            else []
        )
        return {
            "client_id": cid,
            "client_secret": csec,
            "project_id": project_id,
            "auth_uri": GOOGLE_AUTH_URI,
            "token_uri": GOOGLE_TOKEN_URI,
            "redirect_uris": redirects,
        }

    def _load_client(self) -> dict[str, Any] | None:
        try:
            doc = json.loads(self.client_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        try:
            return self.parse_client_json(doc)
        except GoogleAuthError:
            return None

    def client_summary(self) -> dict[str, Any]:
        """Return safe non-secret metadata for UI display (never includes client_secret)."""
        client = self._load_client()
        if not client:
            return {"configured": False}
        return {
            "configured": True,
            "project_id": client["project_id"] or None,
            "client_id_hint": _mask_client_id(client["client_id"]),
        }

    def save_client(self, raw: str | dict[str, Any]) -> dict[str, Any]:
        """Validate and persist `direct_client.json` (`0600`), returning safe metadata only."""
        client = self.parse_client_json(raw)
        stored = {
            "web": {
                "client_id": client["client_id"],
                "client_secret": client["client_secret"],
                "project_id": client["project_id"],
                "auth_uri": GOOGLE_AUTH_URI,
                "token_uri": GOOGLE_TOKEN_URI,
                **({"redirect_uris": client["redirect_uris"]} if client["redirect_uris"] else {}),
            }
        }
        _atomic_write_json(self.client_path, stored)
        return self.client_summary()

    def remove_client(self) -> bool:
        """Delete `direct_client.json` if present."""
        existed = self.client_path.is_file()
        with contextlib.suppress(OSError):
            self.client_path.unlink()
        return existed

    def is_configured(self) -> bool:
        return self._load_client() is not None

    def start(
        self,
        *,
        nonce: str,
        code_challenge: str,
        services: list[str],
        origin: str = "",
        select_account: bool = False,
        login_hint: str | None = None,
    ) -> dict[str, Any]:
        client = self._load_client()
        if not client or not origin:
            raise GoogleAuthError("Direct Google OAuth client is not configured.", code="not_configured", status=503)
        redirect_uri = f"{origin.rstrip('/')}/x/google/oauth/callback"
        params = {
            "client_id": client["client_id"],
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(DIRECT_SCOPES),
            "access_type": "offline",
            "prompt": "select_account consent" if select_account else "consent",
            "include_granted_scopes": "true",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": nonce,
        }
        if login_hint:
            params["login_hint"] = login_hint
        return {
            "ok": True,
            "auth_url": f"{client['auth_uri']}?{urllib.parse.urlencode(params)}",
            "expires_in": PENDING_TTL_S,
            "services": services,
            "redirect_uri": redirect_uri,
        }

    def exchange(self, *, code: str, state: str, nonce: str, code_verifier: str, origin: str = "") -> dict[str, Any]:
        client = self._load_client()
        if not client or not origin:
            raise GoogleAuthError("Direct Google OAuth client is not configured.", code="not_configured", status=503)
        redirect_uri = f"{origin.rstrip('/')}/x/google/oauth/callback"
        status, body = self._http(
            "POST",
            client["token_uri"],
            form_body={
                "client_id": client["client_id"],
                "client_secret": client["client_secret"],
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": code_verifier,
            },
        )
        if status != 200 or not body.get("access_token"):
            raise GoogleAuthError(
                str(body.get("error_description") or body.get("error") or "Google sign-in failed."),
                code=str(body.get("error") or "exchange_failed"),
                status=401 if body.get("error") == "invalid_grant" else 502,
            )
        body["project_id"] = client["project_id"]
        return body

    def refresh(self, *, refresh_token: str) -> dict[str, Any]:
        client = self._load_client()
        if not client:
            raise GoogleAuthError("Direct Google OAuth client is not configured.", code="not_configured", status=503)
        status, body = self._http(
            "POST",
            client["token_uri"],
            form_body={
                "client_id": client["client_id"],
                "client_secret": client["client_secret"],
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
            },
        )
        if status == 401 or body.get("error") == "invalid_grant":
            raise GoogleReconnectRequired()
        if status != 200 or not body.get("access_token"):
            raise GoogleAuthError(
                str(body.get("error_description") or body.get("error") or "Token refresh failed."),
                code=str(body.get("error") or "refresh_failed"),
                status=502,
            )
        body["project_id"] = client["project_id"]
        return body


# ---------------------------------------------------------------------------
# Main Multi-Account Token Manager
# ---------------------------------------------------------------------------

def _empty_store() -> dict[str, Any]:
    return {"version": 2, "default_account": None, "next_order": 1, "accounts": {}}


def _ordered_account_items(store: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    accounts = store.get("accounts")
    if not isinstance(accounts, dict):
        return []
    items = [(k, v) for k, v in accounts.items() if isinstance(v, dict)]
    items.sort(
        key=lambda kv: (
            int(kv[1].get("added_order") or 0),
            str(kv[1].get("connected_at") or ""),
            str(kv[1].get("email") or "").lower(),
            kv[0],
        )
    )
    return items


class GoogleAuthManager:
    """Owns multi-account OAuth flow state, private `0600` token persistence, refresh, and revoke."""

    def __init__(
        self,
        private_dir: Path,
        *,
        http_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
        clock: Callable[[], float] | None = None,
        relay_backend: RelayAuthBackend | None = None,
        direct_backend: DirectAuthBackend | None = None,
    ) -> None:
        self.private_dir = Path(private_dir)
        self.private_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.private_dir, 0o700)
        self.tokens_path = self.private_dir / "tokens.json"
        self.pending_path = self.private_dir / "pending_oauth.json"
        self.grants_log_path = self.private_dir / "access_grants.json"
        self._http = http_fn or default_http_json
        self._clock = clock or time.time
        self.relay_backend = relay_backend or RelayAuthBackend(self.private_dir, http_fn=self._http)
        self.direct_backend = direct_backend or DirectAuthBackend(self.private_dir, http_fn=self._http)
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        # Migrate any existing v1 single-account tokens.json in place on startup.
        with self._lock:
            self._read_store_locked(persist_migration=True)

    def active_backend(self) -> RelayAuthBackend | DirectAuthBackend | None:
        if self.relay_backend.is_configured():
            return self.relay_backend
        if self.direct_backend.is_configured():
            return self.direct_backend
        return None

    def save_direct_client(self, raw: str | dict[str, Any]) -> dict[str, Any]:
        """Save a self-hosted Google OAuth Web client JSON (`0600`) when no hosted relay is configured."""
        if self.relay_backend.is_configured():
            raise GoogleAuthError(
                "This Loam already uses hosted Google sign-in.",
                code="relay_active",
                status=409,
            )
        with self._lock:
            return self.direct_backend.save_client(raw)

    def remove_direct_client(self) -> bool:
        """Remove the saved self-hosted Google OAuth Web client JSON."""
        if self.relay_backend.is_configured():
            raise GoogleAuthError(
                "This Loam uses hosted Google sign-in.",
                code="relay_active",
                status=409,
            )
        with self._lock:
            return self.direct_backend.remove_client()

    def _migrate_v1_record(self, doc: dict[str, Any]) -> dict[str, Any]:
        sub = str(doc.get("sub") or "").strip()
        email = str(doc.get("email") or "").strip()
        key = sub or (f"email:{email.lower()}" if email else "legacy:1")
        now_iso = _now_iso(self._clock())
        granted = (
            doc.get("services")
            if isinstance(doc.get("services"), list)
            else services_from_scope(str(doc.get("scope") or ""))
        )
        acct = {
            "sub": sub or None,
            "email": email,
            "name": str(doc.get("name") or "").strip(),
            "status": str(doc.get("status") or "connected"),
            "mode": str(doc.get("mode") or "hosted_relay"),
            "access_token": str(doc.get("access_token") or ""),
            "refresh_token": str(doc.get("refresh_token") or ""),
            "expires_at": float(doc.get("expires_at") or 0),
            "scope": str(doc.get("scope") or ""),
            "services": granted,
            "project_id": str(doc.get("project_id") or ""),
            "added_order": 1,
            "connected_at": doc.get("connected_at") or now_iso,
            "updated_at": doc.get("updated_at") or now_iso,
            "error_message": doc.get("error_message"),
        }
        return {
            "version": 2,
            "default_account": key,
            "next_order": 2,
            "accounts": {key: acct},
        }

    def _read_store_locked(self, *, persist_migration: bool = True) -> dict[str, Any]:
        try:
            doc = json.loads(self.tokens_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return _empty_store()
        if not isinstance(doc, dict):
            return _empty_store()

        # v2 multi-account store
        if doc.get("version") == 2 and isinstance(doc.get("accounts"), dict):
            accounts = {
                str(k): v
                for k, v in doc["accounts"].items()
                if isinstance(v, dict)
            }
            store: dict[str, Any] = {
                "version": 2,
                "default_account": doc.get("default_account"),
                "next_order": int(doc.get("next_order") or 1),
                "accounts": accounts,
            }
            ordered = _ordered_account_items(store)
            max_order = max((int(v.get("added_order") or 0) for _, v in ordered), default=0)
            if store["next_order"] <= max_order:
                store["next_order"] = max_order + 1
            if not ordered:
                store["default_account"] = None
            elif store["default_account"] not in accounts:
                store["default_account"] = ordered[0][0]
            return store

        # v1 single-account tokens.json -> migrate seamlessly in place
        if any(k in doc for k in ("access_token", "refresh_token", "email", "status")):
            migrated = self._migrate_v1_record(doc)
            if persist_migration:
                self._write_store_locked(migrated)
            return migrated

        return _empty_store()

    def _write_store_locked(self, store: dict[str, Any]) -> None:
        accounts = store.get("accounts") if isinstance(store.get("accounts"), dict) else {}
        if not accounts:
            with contextlib.suppress(OSError):
                self.tokens_path.unlink()
            return
        _atomic_write_json(self.tokens_path, store)

    def _read_pending(self) -> dict[str, dict[str, Any]]:
        try:
            doc = json.loads(self.pending_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                now = self._clock()
                return {
                    k: v
                    for k, v in doc.items()
                    if isinstance(v, dict) and float(v.get("expires_ts") or 0) > now
                }
        except (OSError, ValueError):
            pass
        return {}

    def _write_pending(self, pending: dict[str, dict[str, Any]]) -> None:
        if not pending:
            with contextlib.suppress(OSError):
                self.pending_path.unlink()
            return
        _atomic_write_json(self.pending_path, pending)

    def _fetch_userinfo(self, access_token: str, id_token: str = "") -> dict[str, str]:
        sub = ""
        email = ""
        name = ""
        with contextlib.suppress(GoogleAuthError):
            status, body = self._http(
                "GET",
                GOOGLE_USERINFO_URI,
                headers={"Authorization": f"Bearer {access_token}"},
                timeout_s=12.0,
            )
            if status == 200 and isinstance(body, dict):
                sub = str(body.get("sub") or "").strip()
                email = str(body.get("email") or "").strip()
                name = str(body.get("name") or "").strip()
        if (not sub or not email or not name) and id_token:
            claims = _decode_jwt_claims(id_token)
            sub = sub or str(claims.get("sub") or "").strip()
            email = email or str(claims.get("email") or "").strip()
            name = name or str(claims.get("name") or "").strip()
        return {"sub": sub, "email": email, "name": name}

    @staticmethod
    def _find_account_key(store: dict[str, Any], account: str | None) -> str | None:
        accounts = store.get("accounts")
        if not isinstance(accounts, dict) or not accounts:
            return None
        if account is None or not str(account).strip():
            dkey = store.get("default_account")
            if isinstance(dkey, str) and dkey in accounts:
                return dkey
            ordered = _ordered_account_items(store)
            return ordered[0][0] if ordered else None

        needle = str(account).strip()
        if needle in accounts:
            return needle
        low = needle.lower()
        for k, acct in accounts.items():
            if not isinstance(acct, dict):
                continue
            if str(acct.get("sub") or "").strip() == needle:
                return k
            if str(acct.get("email") or "").strip().lower() == low:
                return k
        return None

    @staticmethod
    def _public_account(key: str, acct: dict[str, Any], *, is_default: bool, fallback_mode: str) -> dict[str, Any]:
        conn_state = str(acct.get("status") or "connected")
        needs_reconnect = conn_state == "needs_reconnect" or not acct.get("refresh_token")
        granted = (
            acct.get("services")
            if isinstance(acct.get("services"), list)
            else services_from_scope(str(acct.get("scope") or ""))
        )
        email = str(acct.get("email") or "").strip() or None
        name = str(acct.get("name") or "").strip() or None
        read_steps_done = _normalize_read_setup_tools(acct)
        gmail_steps_done = [
            t for t in GMAIL_READ_SETUP_TOOLS if f"gmail:{t}" in read_steps_done
        ]
        calendar_steps_done = [
            t for t in CALENDAR_READ_SETUP_TOOLS if f"calendar:{t}" in read_steps_done
        ]
        gmail_read_ready = all(t in gmail_steps_done for t in GMAIL_READ_SETUP_TOOLS)
        calendar_read_ready = all(t in calendar_steps_done for t in CALENDAR_READ_SETUP_TOOLS)
        granted_set = set(granted)
        required_products = [p for p in ("gmail", "calendar") if (not granted_set or p in granted_set)]
        read_setup_ready = all(
            (gmail_read_ready if p == "gmail" else calendar_read_ready)
            for p in required_products
        )
        full_access_tools = _normalize_full_access_tools(acct)
        full_access_deferred = _normalize_tool_key_list(acct.get("full_access_deferred_tools"))
        full_access_completed_at = str(acct.get("full_access_completed_at") or "").strip() or None
        raw_checked_prods = acct.get("full_access_products_checked")
        checked_prods = {
            str(p).strip().lower()
            for p in (raw_checked_prods if isinstance(raw_checked_prods, list) else [])
            if isinstance(p, str) and p.strip()
        }
        core_prods = [p for p in ("gmail", "calendar", "drive") if (not granted_set or p in granted_set)]
        required_core_tools = [t for t in FULL_ACCESS_CORE_TOOLS if t.split(":", 1)[0] in core_prods]
        covered_core = set(full_access_tools) | (set(full_access_deferred) if full_access_completed_at else set())
        all_core_granted = bool(required_core_tools) and all(t in full_access_tools for t in required_core_tools)
        completed_for_granted = bool(
            full_access_completed_at
            and all(t in covered_core for t in required_core_tools)
            and (not checked_prods or all(p in checked_prods for p in core_prods))
        )
        full_access_ready = all_core_granted or completed_for_granted
        return {
            "id": key,
            "sub": acct.get("sub") or None,
            "email": email,
            "name": name,
            "initial": _avatar_initial(name, email),
            "default": is_default,
            "status": "needs_reconnect" if needs_reconnect else "connected",
            "connected": not needs_reconnect,
            "needs_reconnect": needs_reconnect,
            "mode": str(acct.get("mode") or fallback_mode),
            "services": [
                {"id": s, "label": SERVICE_LABELS.get(s, s.capitalize())}
                for s in granted
                if s in SERVICE_LABELS
            ],
            "gmail_read_ready": gmail_read_ready,
            "gmail_read_steps_done": gmail_steps_done,
            "calendar_read_ready": calendar_read_ready,
            "calendar_read_steps_done": calendar_steps_done,
            "read_setup_ready": read_setup_ready,
            "read_setup_steps_done": read_steps_done,
            "full_access_ready": full_access_ready,
            "full_access_tools": full_access_tools,
            "full_access_deferred_tools": full_access_deferred,
            "full_access_completed_at": full_access_completed_at,
            "full_access_products_checked": sorted(checked_prods),
            "full_access_granted_count": len(full_access_tools),
            "connected_at": acct.get("connected_at"),
            "error_message": acct.get("error_message") if needs_reconnect else None,
        }

    @staticmethod
    def _connected_summary_list(store: dict[str, Any]) -> str:
        default_key = store.get("default_account")
        parts: list[str] = []
        for k, acct in _ordered_account_items(store):
            label = str(acct.get("email") or k)
            if k == default_key:
                label += " (default)"
            parts.append(label)
        return ", ".join(parts)

    def resolve_account(self, account: str | None = None) -> dict[str, Any]:
        """Resolve an optional account email/id to safe metadata (never returns tokens)."""
        backend = self.active_backend()
        fallback_mode = backend.mode if backend is not None else "unconfigured"
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            accounts = store.get("accounts") or {}
            if not accounts:
                if account and str(account).strip():
                    raise GoogleAuthError(
                        f"Google account '{str(account).strip()}' is not connected. "
                        "No Google accounts are connected yet — connect one in Settings › Connections › Google.",
                        code="not_connected",
                        status=401,
                    )
                raise GoogleAuthError(
                    "Google is not connected yet. Connect Google in Settings › Connections › Google.",
                    code="not_connected",
                    status=401,
                )
            key = self._find_account_key(store, account)
            if key is None:
                listed = self._connected_summary_list(store)
                raise GoogleAuthError(
                    f"Google account '{str(account).strip()}' is not connected. Connected accounts: {listed}.",
                    code="unknown_account",
                    status=400,
                )
            acct = accounts[key]
            pub = self._public_account(
                key,
                acct,
                is_default=(key == store.get("default_account")),
                fallback_mode=fallback_mode,
            )
            pub["key"] = key
            return pub

    def status(self) -> dict[str, Any]:
        """Return safe multi-account connection metadata for UI and agents. NEVER returns tokens."""
        relay_configured = bool(self.relay_backend.is_configured())
        backend = self.active_backend()
        mode = backend.mode if backend is not None else "unconfigured"
        direct_client = {"configured": False} if relay_configured else self.direct_backend.client_summary()
        available = [{"id": s, "label": SERVICE_LABELS[s]} for s in DEFAULT_SERVICES]

        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            ordered = _ordered_account_items(store)
            default_key = store.get("default_account")

        if not ordered:
            return {
                "status": "disconnected" if backend is not None else "not_configured",
                "connected": False,
                "needs_reconnect": False,
                "any_needs_reconnect": False,
                "mode": mode,
                "relay_configured": relay_configured,
                "direct_client": direct_client,
                "default_account": None,
                "account_count": 0,
                "accounts": [],
                "email": None,
                "name": None,
                "services": [],
                "available_services": available,
                "connected_at": None,
                "error_message": (
                    None
                    if backend is not None
                    else "Add your Google OAuth client JSON to connect Google on this Loam."
                ),
            }

        pub_accounts = [
            self._public_account(k, v, is_default=(k == default_key), fallback_mode=mode)
            for k, v in ordered
        ]
        default_pub = next((a for a in pub_accounts if a["default"]), pub_accounts[0])
        any_connected = any(a["connected"] for a in pub_accounts)
        any_needs_reconnect = any(a["needs_reconnect"] for a in pub_accounts)
        all_needs_reconnect = (not any_connected) and any_needs_reconnect
        first_broken = next((a for a in pub_accounts if a["needs_reconnect"]), None)

        return {
            "status": "connected" if any_connected else "needs_reconnect",
            "connected": any_connected,
            "needs_reconnect": all_needs_reconnect,
            "any_needs_reconnect": any_needs_reconnect,
            "mode": default_pub["mode"],
            "relay_configured": relay_configured,
            "direct_client": direct_client,
            "default_account": default_pub["email"],
            "account_count": len(pub_accounts),
            "accounts": pub_accounts,
            "email": default_pub["email"],
            "name": default_pub["name"],
            "services": default_pub["services"],
            "available_services": available,
            "connected_at": default_pub["connected_at"],
            "error_message": (
                default_pub["error_message"]
                if default_pub["needs_reconnect"]
                else (first_broken["error_message"] if first_broken else None)
            ),
        }

    def start_connect(
        self,
        *,
        services: list[str] | None = None,
        origin: str = "",
        login_hint: str | None = None,
        select_account: bool | None = None,
    ) -> dict[str, Any]:
        backend = self.active_backend()
        if backend is None:
            raise GoogleAuthError(
                "Google sign-in is not configured on this Loam.",
                code="not_configured",
                status=503,
            )
        chosen = [s for s in (services or list(DEFAULT_SERVICES)) if s in SERVICE_LABELS]
        if not chosen:
            chosen = list(DEFAULT_SERVICES)

        hint = (login_hint or "").strip() or None
        if hint and (len(hint) > 254 or not EMAIL_RE.match(hint)):
            raise GoogleAuthError("Invalid account email for reconnect.", code="invalid_login_hint", status=400)

        # Adding/connecting shows Google's account chooser (`prompt=select_account consent`);
        # reconnecting a specific email passes `login_hint` with `prompt=consent`.
        use_select_account = (not bool(hint)) if select_account is None else bool(select_account)
        intent = "reconnect" if hint else "connect"

        nonce = _b64url(secrets.token_bytes(24))
        verifier, challenge = _pkce_pair()

        res = backend.start(
            nonce=nonce,
            code_challenge=challenge,
            services=chosen,
            origin=origin,
            select_account=use_select_account,
            login_hint=hint,
        )
        now = self._clock()
        with self._lock:
            pending = self._read_pending()
            # Cap pending table to avoid disk bloat from abandoned clicks.
            if len(pending) >= 20:
                oldest = sorted(pending.items(), key=lambda kv: float(kv[1].get("expires_ts") or 0))
                for k, _ in oldest[:10]:
                    pending.pop(k, None)
            pending[nonce] = {
                "code_verifier": verifier,
                "services": chosen,
                "origin": origin,
                "mode": backend.mode,
                "intent": intent,
                "login_hint": hint,
                "created_at": _now_iso(now),
                "expires_ts": now + PENDING_TTL_S,
            }
            self._write_pending(pending)
        return {
            "ok": True,
            "auth_url": res["auth_url"],
            "expires_in": int(res.get("expires_in") or PENDING_TTL_S),
            "mode": backend.mode,
        }

    def finish_callback(self, query: str, *, origin: str = "") -> dict[str, Any]:
        """Consume single-use nonce, exchange code with backend, and save/update account privately."""
        qs = urllib.parse.parse_qs(query, keep_blank_values=True)
        error = (qs.get("error") or [""])[0].strip()
        code = (qs.get("code") or [""])[0].strip()
        state = (qs.get("state") or [""])[0].strip()
        nonce = (qs.get("nonce") or [""])[0].strip() or state

        with self._lock:
            pending = self._read_pending()
            entry = None
            matched_pending_key = None
            for k, v in pending.items():
                if nonce and hmac.compare_digest(k, nonce):
                    entry = v
                    matched_pending_key = k
                    break
            if matched_pending_key is not None:
                pending.pop(matched_pending_key, None)
                self._write_pending(pending)

        if entry is None:
            raise GoogleAuthError(
                "This Google sign-in attempt expired or did not start from this Loam. Try connecting again.",
                code="invalid_nonce",
                status=400,
            )

        if error:
            if error == "access_denied":
                raise GoogleAuthError("Google sign-in was cancelled. Nothing changed.", code="cancelled", status=400)
            raise GoogleAuthError(f"Google declined sign-in ({error}).", code=error, status=400)

        if not code:
            raise GoogleAuthError("Google did not return an authorization code. Try again.", code="missing_code", status=400)

        backend = self.active_backend()
        if backend is None:
            raise GoogleAuthError("Google sign-in is not configured on this Loam.", code="not_configured", status=503)

        tok_resp = backend.exchange(
            code=code,
            state=state or nonce,
            nonce=nonce,
            code_verifier=str(entry["code_verifier"]),
            origin=str(entry.get("origin") or "") or origin,
        )
        access_token = str(tok_resp.get("access_token") or "")
        refresh_token = str(tok_resp.get("refresh_token") or "")
        expires_in = max(60, int(tok_resp.get("expires_in") or 3600))
        scope = str(tok_resp.get("scope") or "")
        info = self._fetch_userinfo(access_token, str(tok_resp.get("id_token") or ""))
        sub = info.get("sub") or ""
        email = info.get("email") or ""
        name = info.get("name") or ""
        now = self._clock()
        now_iso = _now_iso(now)
        granted_services = services_from_scope(scope) or list(entry.get("services") or DEFAULT_SERVICES)

        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            accounts: dict[str, dict[str, Any]] = store["accounts"]

            # Deduplicate by Google `sub` first, then case-insensitive email (covers migrated v1 entries).
            existing_key: str | None = None
            if sub:
                if sub in accounts:
                    existing_key = sub
                else:
                    for k, v in accounts.items():
                        if str(v.get("sub") or "").strip() == sub:
                            existing_key = k
                            break
            if existing_key is None and email:
                low_email = email.lower()
                for k, v in accounts.items():
                    if str(v.get("email") or "").strip().lower() == low_email:
                        existing_key = k
                        break

            existing_acct = accounts.get(existing_key) if existing_key else None
            if not refresh_token and existing_acct and existing_acct.get("refresh_token"):
                # Reuse existing refresh token ONLY for the exact same matched account.
                refresh_token = str(existing_acct["refresh_token"])
            if not refresh_token:
                raise GoogleAuthError(
                    "Google did not issue a refresh token. Please try connecting again so Loam stays connected.",
                    code="missing_refresh_token",
                    status=502,
                )

            if sub:
                target_key = sub
            elif existing_key:
                target_key = existing_key
            elif email:
                target_key = f"email:{email.lower()}"
            else:
                target_key = f"acct:{secrets.token_hex(8)}"

            if existing_acct is not None:
                added_order = int(existing_acct.get("added_order") or store["next_order"])
                connected_at = existing_acct.get("connected_at") or now_iso
                was_broken = existing_acct.get("status") == "needs_reconnect"
                callback_action = "reconnected" if (was_broken or entry.get("intent") == "reconnect") else "updated"
                final_email = email or str(existing_acct.get("email") or "")
                final_name = name or str(existing_acct.get("name") or "")
                final_sub = sub or existing_acct.get("sub") or None
            else:
                added_order = int(store.get("next_order") or 1)
                store["next_order"] = added_order + 1
                connected_at = now_iso
                callback_action = "added"
                final_email = email
                final_name = name
                final_sub = sub or None

            preserved_read_tools = _normalize_read_setup_tools(existing_acct)
            preserved_gmail_tools = [
                t for t in GMAIL_READ_SETUP_TOOLS if f"gmail:{t}" in preserved_read_tools
            ]
            preserved_full_tools = _normalize_full_access_tools(existing_acct)
            preserved_deferred = _normalize_tool_key_list(
                existing_acct.get("full_access_deferred_tools") if isinstance(existing_acct, dict) else None
            )
            preserved_completed_at = (
                str(existing_acct.get("full_access_completed_at") or "").strip() or None
                if isinstance(existing_acct, dict)
                else None
            )
            preserved_checked_prods = (
                [
                    str(p).strip().lower()
                    for p in (existing_acct.get("full_access_products_checked") or [])
                    if isinstance(p, str) and p.strip()
                ]
                if isinstance(existing_acct, dict) and isinstance(existing_acct.get("full_access_products_checked"), list)
                else []
            )

            record = {
                "sub": final_sub,
                "email": final_email,
                "name": final_name,
                "status": "connected",
                "mode": backend.mode,
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": now + expires_in,
                "scope": scope,
                "services": granted_services,
                "gmail_read_tools": preserved_gmail_tools,
                "read_setup_tools": preserved_read_tools,
                "full_access_tools": preserved_full_tools,
                "full_access_deferred_tools": preserved_deferred,
                "full_access_completed_at": preserved_completed_at,
                "full_access_products_checked": preserved_checked_prods,
                "project_id": str(tok_resp.get("project_id") or ""),
                "added_order": added_order,
                "connected_at": connected_at,
                "updated_at": now_iso,
                "error_message": None,
            }

            if existing_key and existing_key != target_key:
                accounts.pop(existing_key, None)
                if store.get("default_account") == existing_key:
                    store["default_account"] = target_key
                # Move any grant log records when a legacy `email:` key upgrades to Google `sub`.
                logs = self._read_grants_log_locked()
                if existing_key in logs:
                    moved = logs.pop(existing_key)
                    for item in moved:
                        item["account_key"] = target_key
                    merged = (logs.get(target_key) or []) + moved
                    logs[target_key] = merged[-MAX_GRANT_LOG_ENTRIES_PER_ACCOUNT:]
                    self._write_grants_log_locked(logs)

            accounts[target_key] = record
            if not store.get("default_account") or store["default_account"] not in accounts:
                store["default_account"] = target_key
            self._write_store_locked(store)

        st = self.status()
        st["callback_action"] = callback_action
        st["callback_account"] = final_email
        st["callback_account_key"] = target_key
        return st

    def set_default(self, account: str) -> dict[str, Any]:
        """Set which connected Google account is the default for agents."""
        needle = (account or "").strip()
        if not needle:
            raise GoogleAuthError("Specify which Google account to make default.", code="missing_account", status=400)
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            accounts = store.get("accounts") or {}
            key = self._find_account_key(store, needle)
            if key is None:
                if accounts:
                    listed = self._connected_summary_list(store)
                    raise GoogleAuthError(
                        f"Google account '{needle}' is not connected. Connected accounts: {listed}.",
                        code="unknown_account",
                        status=404,
                    )
                raise GoogleAuthError(
                    "No Google accounts are connected.",
                    code="not_connected",
                    status=404,
                )
            store["default_account"] = key
            self._write_store_locked(store)
            email = str(accounts[key].get("email") or key)
        return {"ok": True, "default_account": email, "default_account_key": key}

    def mark_needs_reconnect(self, reason: str, *, account: str | None = None) -> None:
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            key = self._find_account_key(store, account)
            if key is None:
                return
            acct = store["accounts"][key]
            acct["status"] = "needs_reconnect"
            acct["error_message"] = reason[:240]
            acct["updated_at"] = _now_iso(self._clock())
            self._write_store_locked(store)

    def set_read_setup_tool(
        self,
        account: str | None,
        product: str,
        tool_name: str,
        *,
        allowed: bool,
    ) -> list[str]:
        """Record whether Google currently allows a read setup tool without prompting."""
        step_key = f"{product}:{tool_name}"
        if step_key not in READ_SETUP_TOOLS:
            return []
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            key = self._find_account_key(store, account)
            if key is None:
                return []
            acct = store["accounts"][key]
            current = _normalize_read_setup_tools(acct)
            changed = False
            if allowed and step_key not in current:
                current.append(step_key)
                changed = True
            elif not allowed and step_key in current:
                current.remove(step_key)
                changed = True
            ordered = [s for s in READ_SETUP_TOOLS if s in current]
            gmail_ordered = [t for t in GMAIL_READ_SETUP_TOOLS if f"gmail:{t}" in ordered]
            if changed or acct.get("read_setup_tools") != ordered or acct.get("gmail_read_tools") != gmail_ordered:
                acct["read_setup_tools"] = ordered
                acct["gmail_read_tools"] = gmail_ordered
                full_set = set(_normalize_full_access_tools(acct))
                if allowed:
                    full_set.add(step_key)
                else:
                    full_set.discard(step_key)
                    acct["full_access_completed_at"] = None
                acct["full_access_tools"] = (
                    [s for s in FULL_ACCESS_CORE_TOOLS if s in full_set]
                    + sorted(s for s in full_set if s not in FULL_ACCESS_CORE_TOOLS)
                )
                if changed:
                    acct["updated_at"] = _now_iso(self._clock())
                self._write_store_locked(store)
            return ordered

    def set_gmail_read_tool(self, account: str | None, tool_name: str, *, allowed: bool) -> list[str]:
        """Record whether Google currently allows a Gmail read setup tool without prompting."""
        if tool_name not in GMAIL_READ_SETUP_TOOLS:
            return []
        ordered = self.set_read_setup_tool(account, "gmail", tool_name, allowed=allowed)
        return [t for t in GMAIL_READ_SETUP_TOOLS if f"gmail:{t}" in ordered]

    def get_account_scope(self, account: str | None = None) -> str:
        """Return the saved OAuth scope string for `account` (internal server-side check only)."""
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            key = self._find_account_key(store, account)
            if key is None:
                return ""
            return str((store["accounts"].get(key) or {}).get("scope") or "")

    def set_full_access_tool(
        self,
        account: str | None,
        product: str,
        tool_name: str,
        *,
        allowed: bool,
    ) -> list[str]:
        """Record whether Google allows `<product>:<tool_name>` without prompting; re-prompt clears completion."""
        step_key = f"{(product or '').strip().lower()}:{(tool_name or '').strip()}"
        if not FULL_ACCESS_TOOL_KEY_RE.match(step_key):
            return []
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            key = self._find_account_key(store, account)
            if key is None:
                return []
            acct = store["accounts"][key]
            full_set = set(_normalize_full_access_tools(acct))
            deferred_set = set(_normalize_tool_key_list(acct.get("full_access_deferred_tools")))
            read_set = set(_normalize_read_setup_tools(acct))
            changed = False
            if allowed:
                if step_key not in full_set:
                    full_set.add(step_key)
                    changed = True
                if step_key in deferred_set:
                    deferred_set.discard(step_key)
                    changed = True
                if step_key in READ_SETUP_TOOLS and step_key not in read_set:
                    read_set.add(step_key)
                    changed = True
            else:
                if step_key in full_set:
                    full_set.discard(step_key)
                    changed = True
                if step_key in deferred_set:
                    deferred_set.discard(step_key)
                    changed = True
                if step_key in read_set:
                    read_set.discard(step_key)
                    changed = True
                if acct.get("full_access_completed_at"):
                    acct["full_access_completed_at"] = None
                    changed = True
            ordered_full = (
                [s for s in FULL_ACCESS_CORE_TOOLS if s in full_set]
                + sorted(s for s in full_set if s not in FULL_ACCESS_CORE_TOOLS)
            )
            ordered_read = [s for s in READ_SETUP_TOOLS if s in read_set]
            ordered_gmail = [t for t in GMAIL_READ_SETUP_TOOLS if f"gmail:{t}" in ordered_read]
            ordered_deferred = (
                [s for s in FULL_ACCESS_CORE_TOOLS if s in deferred_set]
                + sorted(s for s in deferred_set if s not in FULL_ACCESS_CORE_TOOLS)
            )
            if (
                changed
                or acct.get("full_access_tools") != ordered_full
                or acct.get("read_setup_tools") != ordered_read
                or acct.get("full_access_deferred_tools") != ordered_deferred
            ):
                acct["full_access_tools"] = ordered_full
                acct["full_access_deferred_tools"] = ordered_deferred
                acct["read_setup_tools"] = ordered_read
                acct["gmail_read_tools"] = ordered_gmail
                if changed:
                    acct["updated_at"] = _now_iso(self._clock())
                self._write_store_locked(store)
            return ordered_full

    def record_full_access_completion(
        self,
        account: str | None,
        *,
        allowed_tools: list[str] | set[str],
        deferred_tools: list[str] | set[str] | None = None,
        checked_products: list[str] | set[str] | None = None,
        mark_complete: bool = True,
    ) -> dict[str, Any]:
        """Atomically persist granted/allowed and deferred tools after a full-access setup run."""
        now_iso = _now_iso(self._clock())
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            key = self._find_account_key(store, account)
            if key is None:
                return {"full_access_tools": [], "full_access_deferred_tools": [], "full_access_completed_at": None}
            acct = store["accounts"][key]
            full_set = set(_normalize_full_access_tools(acct))
            for item in allowed_tools:
                s = str(item or "").strip()
                if FULL_ACCESS_TOOL_KEY_RE.match(s):
                    full_set.add(s)
            deferred_set = set(_normalize_tool_key_list(acct.get("full_access_deferred_tools")))
            for item in (deferred_tools or ()):
                s = str(item or "").strip()
                if FULL_ACCESS_TOOL_KEY_RE.match(s) and s not in full_set:
                    deferred_set.add(s)
            deferred_set -= full_set
            read_set = set(_normalize_read_setup_tools(acct)) | (full_set & set(READ_SETUP_TOOLS))
            existing_prods = {
                str(p).strip().lower()
                for p in (acct.get("full_access_products_checked") or [])
                if isinstance(p, str) and p.strip()
            }
            for p in (checked_products or ()):
                ps = str(p or "").strip().lower()
                if ps in ("gmail", "calendar", "drive", "people", "contacts"):
                    existing_prods.add("contacts" if ps == "people" else ps)

            ordered_full = (
                [s for s in FULL_ACCESS_CORE_TOOLS if s in full_set]
                + sorted(s for s in full_set if s not in FULL_ACCESS_CORE_TOOLS)
            )
            ordered_deferred = (
                [s for s in FULL_ACCESS_CORE_TOOLS if s in deferred_set]
                + sorted(s for s in deferred_set if s not in FULL_ACCESS_CORE_TOOLS)
            )
            ordered_read = [s for s in READ_SETUP_TOOLS if s in read_set]
            ordered_gmail = [t for t in GMAIL_READ_SETUP_TOOLS if f"gmail:{t}" in ordered_read]
            acct["full_access_tools"] = ordered_full
            acct["full_access_deferred_tools"] = ordered_deferred
            acct["read_setup_tools"] = ordered_read
            acct["gmail_read_tools"] = ordered_gmail
            acct["full_access_products_checked"] = sorted(existing_prods)
            if mark_complete:
                acct["full_access_completed_at"] = now_iso
            acct["updated_at"] = now_iso
            self._write_store_locked(store)
            return {
                "full_access_tools": ordered_full,
                "full_access_deferred_tools": ordered_deferred,
                "full_access_completed_at": acct.get("full_access_completed_at"),
                "full_access_products_checked": acct["full_access_products_checked"],
            }

    # -- Private 0600 per-account access grant audit log (never in vault) -----

    def _read_grants_log_locked(self) -> dict[str, list[dict[str, Any]]]:
        try:
            doc = json.loads(self.grants_log_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("accounts"), dict):
                return {
                    str(k): [e for e in v if isinstance(e, dict)]
                    for k, v in doc["accounts"].items()
                    if isinstance(v, list)
                }
        except (OSError, ValueError):
            pass
        return {}

    def _write_grants_log_locked(self, accounts_map: dict[str, list[dict[str, Any]]]) -> None:
        non_empty = {k: v for k, v in accounts_map.items() if v}
        if not non_empty:
            with contextlib.suppress(OSError):
                self.grants_log_path.unlink()
            return
        _atomic_write_json(self.grants_log_path, {"version": 1, "accounts": non_empty})

    def append_access_grant(
        self,
        *,
        account_key: str,
        account_email: str | None,
        source: str,
        choice: str,
        granted: list[str],
        already_allowed: list[str] | None = None,
        no_always_choice: list[str] | None = None,
        per_call_only: list[str] | None = None,
        no_sample: list[str] | None = None,
        unprobeable: list[str] | None = None,
        errors: list[dict[str, str]] | None = None,
        cleanup: list[dict[str, Any]] | None = None,
        cleared_pending_count: int = 0,
    ) -> dict[str, Any]:
        """Persist a safe metadata-only grant record (`0600`, no tokens, no `requestState`, no user content)."""
        entry_id = f"ag_{secrets.token_urlsafe(9)}"
        entry = {
            "id": entry_id,
            "at": _now_iso(self._clock()),
            "account_key": str(account_key or "").strip(),
            "account": str(account_email or "").strip() or None,
            "source": str(source or "full_access_one_tap").strip()[:48],
            "choice": str(choice or "ALLOW_TOOL_ALWAYS").strip()[:48],
            "granted": _normalize_tool_key_list(granted),
            "already_allowed": _normalize_tool_key_list(already_allowed or []),
            "no_always_choice": _normalize_tool_key_list(no_always_choice or []),
            "per_call_only": _normalize_tool_key_list(per_call_only or []),
            "no_sample": _normalize_tool_key_list(no_sample or []),
            "unprobeable": _normalize_tool_key_list(unprobeable or []),
            "errors": [
                {"tool": str(e.get("tool") or "")[:80], "code": str(e.get("code") or "")[:48]}
                for e in (errors or [])
                if isinstance(e, dict)
            ][:30],
            "cleanup": [
                {
                    "kind": str(c.get("kind") or "")[:40],
                    "deleted": bool(c.get("deleted")),
                    "status": int(c.get("status") or 0),
                }
                for c in (cleanup or [])
                if isinstance(c, dict)
            ][:20],
            "cleared_pending_count": max(0, int(cleared_pending_count or 0)),
        }
        bucket_key = entry["account_key"] or (f"email:{entry['account'].lower()}" if entry["account"] else "default")
        with self._lock:
            logs = self._read_grants_log_locked()
            items = list(logs.get(bucket_key) or [])
            items.append(entry)
            if len(items) > MAX_GRANT_LOG_ENTRIES_PER_ACCOUNT:
                items = items[-MAX_GRANT_LOG_ENTRIES_PER_ACCOUNT:]
            logs[bucket_key] = items
            self._write_grants_log_locked(logs)
        return dict(entry)

    def list_access_grants(self, *, account: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent metadata-only access grant log records (newest first)."""
        lim = max(1, min(100, int(limit or 20)))
        needle = (account or "").strip()
        needle_low = needle.lower()
        with self._lock:
            logs = self._read_grants_log_locked()
            resolved_key: str | None = None
            if needle:
                store = self._read_store_locked(persist_migration=False)
                resolved_key = self._find_account_key(store, needle)
            entries: list[dict[str, Any]] = []
            for k, items in logs.items():
                for e in reversed(items):
                    if needle:
                        ek = str(e.get("account_key") or k).strip()
                        ee = str(e.get("account") or "").strip().lower()
                        if ek != needle and (not resolved_key or ek != resolved_key) and ee != needle_low:
                            continue
                    entries.append(dict(e))
        entries.sort(key=lambda e: str(e.get("at") or ""), reverse=True)
        return entries[:lim]

    def get_valid_access_token(self, account: str | None = None, *, force_refresh: bool = False) -> str:
        """Return a fresh Google access token for `account` (or the default account)."""
        with self._refresh_lock:
            with self._lock:
                store = self._read_store_locked(persist_migration=True)
                accounts = store.get("accounts") or {}
                if not accounts:
                    if account and str(account).strip():
                        raise GoogleAuthError(
                            f"Google account '{str(account).strip()}' is not connected. "
                            "No Google accounts are connected yet — connect one in Settings › Connections › Google.",
                            code="not_connected",
                            status=401,
                        )
                    raise GoogleAuthError(
                        "Google is not connected yet. Connect Google in Settings › Connections › Google.",
                        code="not_connected",
                        status=401,
                    )
                key = self._find_account_key(store, account)
                if key is None:
                    listed = self._connected_summary_list(store)
                    raise GoogleAuthError(
                        f"Google account '{str(account).strip()}' is not connected. Connected accounts: {listed}.",
                        code="unknown_account",
                        status=400,
                    )
                acct = dict(accounts[key])

            label = str(acct.get("email") or "Google")
            if acct.get("status") == "needs_reconnect":
                raise GoogleReconnectRequired(
                    str(
                        acct.get("error_message")
                        or f"Your Google connection for {label} needs to be reconnected in Settings › Connections › Google."
                    )
                )
            now = self._clock()
            access_token = str(acct.get("access_token") or "")
            expires_at = float(acct.get("expires_at") or 0)
            if not force_refresh and access_token and expires_at > (now + REFRESH_SKEW_S):
                return access_token

            refresh_token = str(acct.get("refresh_token") or "")
            if not refresh_token:
                self.mark_needs_reconnect(
                    f"Your saved Google connection for {label} is missing its refresh token. Reconnect it.",
                    account=key,
                )
                raise GoogleReconnectRequired(
                    f"Your Google connection for {label} needs to be reconnected in Settings › Connections › Google."
                )

            backend = self.active_backend()
            if backend is None:
                raise GoogleAuthError(
                    "Cannot refresh Google token: sign-in backend is not configured.",
                    code="not_configured",
                    status=503,
                )
            try:
                refreshed = backend.refresh(refresh_token=refresh_token)
            except GoogleReconnectRequired as exc:
                self.mark_needs_reconnect(str(exc), account=key)
                raise

            new_access = str(refreshed.get("access_token") or "")
            expires_in = max(60, int(refreshed.get("expires_in") or 3600))
            with self._lock:
                store = self._read_store_locked(persist_migration=True)
                live_acct = store["accounts"].get(key)
                if live_acct is not None:
                    live_acct["access_token"] = new_access
                    if refreshed.get("refresh_token"):
                        live_acct["refresh_token"] = str(refreshed["refresh_token"])
                    if refreshed.get("scope"):
                        live_acct["scope"] = str(refreshed["scope"])
                        live_acct["services"] = services_from_scope(live_acct["scope"])
                    live_acct["expires_at"] = now + expires_in
                    live_acct["status"] = "connected"
                    live_acct["error_message"] = None
                    live_acct["updated_at"] = _now_iso(now)
                    self._write_store_locked(store)
            return new_access

    def disconnect(self, account: str | None = None) -> dict[str, Any]:
        """Revoke one account's token at Google and remove only that account locally."""
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            accounts = store.get("accounts") or {}
            if not accounts:
                return {
                    "ok": True,
                    "disconnected": True,
                    "account": None,
                    "account_key": None,
                    "revoked_at_google": False,
                    "was_default": False,
                    "new_default": None,
                    "remaining_count": 0,
                }
            if (account is None or not str(account).strip()) and len(accounts) > 1:
                listed = self._connected_summary_list(store)
                raise GoogleAuthError(
                    f"Specify which Google account to disconnect. Connected accounts: {listed}.",
                    code="missing_account",
                    status=400,
                )
            key = self._find_account_key(store, account)
            if key is None:
                listed = self._connected_summary_list(store)
                raise GoogleAuthError(
                    f"Google account '{str(account).strip()}' is not connected. Connected accounts: {listed}.",
                    code="unknown_account",
                    status=404,
                )
            acct = accounts[key]
            email = str(acct.get("email") or "").strip() or None
            token_to_revoke = str(acct.get("refresh_token") or acct.get("access_token") or "")
            was_default = store.get("default_account") == key

        revoked_at_google = False
        revoke_note = ""
        if token_to_revoke:
            try:
                status, body = self._http(
                    "POST",
                    GOOGLE_REVOKE_URI,
                    form_body={"token": token_to_revoke},
                    timeout_s=15.0,
                )
                if status == 200:
                    revoked_at_google = True
                else:
                    # Google returns 400 invalid_token if already revoked — still clean up locally.
                    revoke_note = str(body.get("error") or f"HTTP {status}")
            except GoogleAuthError:
                revoke_note = "Google revoke endpoint unreachable; removed local token."

        new_default_email: str | None = None
        remaining_count = 0
        with self._lock:
            store = self._read_store_locked(persist_migration=True)
            accounts = store["accounts"]
            accounts.pop(key, None)
            remaining = _ordered_account_items(store)
            remaining_count = len(remaining)
            if remaining_count == 0:
                store["default_account"] = None
                self._write_store_locked(store)
                self._write_grants_log_locked({})
                with contextlib.suppress(OSError):
                    self.pending_path.unlink()
            else:
                if was_default or store.get("default_account") not in accounts:
                    next_key, next_acct = remaining[0]
                    store["default_account"] = next_key
                    new_default_email = str(next_acct.get("email") or "").strip() or None
                self._write_store_locked(store)
                logs = self._read_grants_log_locked()
                low_em = (email or "").strip().lower()
                changed_logs = key in logs
                logs.pop(key, None)
                if low_em:
                    for lk in list(logs.keys()):
                        kept_items = [
                            item for item in logs[lk]
                            if str(item.get("account") or "").strip().lower() != low_em
                        ]
                        if len(kept_items) != len(logs[lk]):
                            logs[lk] = kept_items
                            changed_logs = True
                if changed_logs:
                    self._write_grants_log_locked(logs)

        return {
            "ok": True,
            "disconnected": True,
            "account": email,
            "account_key": key,
            "revoked_at_google": revoked_at_google,
            "was_default": was_default,
            "new_default": new_default_email,
            "remaining_count": remaining_count,
            **({"note": revoke_note} if revoke_note else {}),
        }
