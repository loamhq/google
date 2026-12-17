#!/usr/bin/env python3
"""Loopback HTTP server for the `google` Loam plugin (`/x/google/`).

Serves three callers over loopback:
  1. The owner's authenticated browser (via Loam's `plugin-gateway` at `/x/google/`):
       - `GET  /status[?check=1|force]`  Multi-account state, per-service health, pending approvals, today's quota (ZERO tokens!)
       - `POST /direct-client`           Save self-hosted Google OAuth Web client JSON (`0600`, owner browser only)
       - `POST /direct-client/remove`    Remove self-hosted Google OAuth Web client JSON (owner browser only)
       - `POST /connect/start`           Start OAuth flow (`select_account` for add, `login_hint` for reconnect)
       - `GET  /oauth/callback`          Receive return from Google or hosted relay, exchange, save `0600`, redirect to `/?loam_google_return=...`
       - `POST /default`                 Change the default Google account for agents
       - `POST /disconnect`              Revoke one account's token at Google and delete only that account locally
       - `POST /account/full-access/preview` Preview Google prompts across all 4 products without answering any
       - `POST /account/full-access/grant`   Answer every `ALLOW_TOOL_ALWAYS` prompt across all 4 products on owner tap
       - `POST /account/full-access/cancel`  Discard an open full-access preview locally without sending `decline`
       - `GET  /account/full-access/log`     Metadata-only per-account grant log (zero tokens, zero `requestState`)
       - `POST /account/setup-read`      Trigger calm read setup across Gmail & Calendar so owner can confirm up front
       - `POST /gmail/setup-read`        Backward-compatible Gmail-only read setup alias
       - `POST /actions/<id>/approve`    Approve a held action or answer a Google confirmation (`{"choice": "..."}`, owner click ONLY)
       - `POST /actions/<id>/dismiss`    Dismiss a held action (sends `action: decline` for Google confirmations)
       - `POST /actions/<id>/retire`     Retire a pending card locally without sending Google a decline (e.g. setup "Not now")
  2. The box's stdio MCP server (`tools/google_mcp.py`, on `LOAM_PLUGIN_URL`):
       - `POST /mcp/call`                Guarded agent tool dispatch (NEVER approves held actions or calls blocked speaking-for-owner tools!)
  3. Peer Loam apps (`google.workspace` v1 plugin service, strictly loopback-only & read-only):
       - `GET  /service/status`          Safe multi-account connection status (zero tokens)
       - `POST /service/call`            Read-only Calendar, Contacts metadata, and Gmail last-exchange metadata lookup
"""

from __future__ import annotations

import json
import os
import re
import signal
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from actions import HeldActionStore  # noqa: E402
from auth import GoogleAuthError, GoogleAuthManager, GoogleReconnectRequired  # noqa: E402
from loam_cards_client import LoamCardsClient  # noqa: E402
from quota import QuotaTracker, make_relay_quota_reporter  # noqa: E402
from workspace_mcp import GoogleQuotaError, GoogleToolError, GoogleWorkspaceService  # noqa: E402

MAX_BODY = 128 * 1024
ACTION_ID_RE = re.compile(r"^ga_[A-Za-z0-9_-]{8,48}$")
PREVIEW_ID_RE = re.compile(r"^fap_[A-Za-z0-9_-]{8,48}$")


def _default_private_dir() -> Path:
    env_dir = os.environ.get("LOAM_PLUGIN_PRIVATE")
    if env_dir:
        return Path(env_dir)
    return Path.home() / ".local" / "state" / "loam" / "plugins" / "private" / "google"


def _request_origin(handler: BaseHTTPRequestHandler) -> str:
    origin = (handler.headers.get("Origin") or "").strip().rstrip("/")
    if origin.startswith(("https://", "http://")):
        return origin
    proto = (handler.headers.get("X-Forwarded-Proto") or "https").split(",", 1)[0].strip() or "https"
    host = (handler.headers.get("X-Forwarded-Host") or handler.headers.get("Host") or "").split(",", 1)[0].strip()
    if host:
        return f"{proto}://{host}"
    return ""


def _is_cross_site(handler: BaseHTTPRequestHandler) -> bool:
    site = (handler.headers.get("Sec-Fetch-Site") or "").strip().lower()
    return bool(site and site not in ("same-origin", "none"))


def make_google_server(
    host: str,
    port: int,
    *,
    private_dir: Path | None = None,
    auth: GoogleAuthManager | None = None,
    actions: HeldActionStore | None = None,
    quota: QuotaTracker | None = None,
    cards: LoamCardsClient | None = None,
    workspace: GoogleWorkspaceService | None = None,
) -> ThreadingHTTPServer:
    pdir = Path(private_dir) if private_dir is not None else _default_private_dir()
    auth_mgr = auth or GoogleAuthManager(pdir)
    quota_tracker = quota or QuotaTracker(pdir)
    if quota is None:
        quota_tracker.set_reporter(
            make_relay_quota_reporter(
                auth_mgr.relay_backend.relay_url,
                auth_mgr.relay_backend.box_token,
            )
        )
    action_store = actions or HeldActionStore(pdir)
    cards_client = cards if cards is not None else LoamCardsClient()
    ws = workspace or GoogleWorkspaceService(
        auth=auth_mgr,
        actions=action_store,
        quota=quota_tracker,
        cards=cards_client,
    )

    def _full_status(*, check_services: bool = False, force_check: bool = False) -> dict[str, Any]:
        return ws.status_payload(check_services=check_services, force_check=force_check)

    class Handler(BaseHTTPRequestHandler):
        server_version = "loam-google-plugin"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            # Never log tokens, codes, or OAuth query strings.
            return

        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    return

        def _redirect(self, location: str) -> None:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _read_json(self) -> dict[str, Any]:
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype and ctype != "application/json":
                raise GoogleToolError("Send application/json.", code="unsupported_media_type", status=415)
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError as exc:
                raise GoogleToolError("Invalid Content-Length.", code="bad_request", status=400) from exc
            if length < 0 or length > MAX_BODY:
                raise GoogleToolError("Request too large.", code="payload_too_large", status=413)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                doc = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, ValueError) as exc:
                raise GoogleToolError("Request body was not valid JSON.", code="invalid_json", status=400) from exc
            if not isinstance(doc, dict):
                raise GoogleToolError("Request body must be a JSON object.", code="invalid_json", status=400)
            return doc

        def _is_loopback_only(self) -> bool:
            return not self.headers.get("X-Forwarded-Prefix") and not self.headers.get("Origin")

        def _is_owner_action_request(self) -> bool:
            """Allow owner browser actions from both inline thread cards and Settings via plugin-gateway.

            Strictly refuses direct loopback / agent requests (missing Origin and gateway prefix,
            missing `X-Loam-Google-Confirm: owner`, carrying `X-Loam-Agent`, or cross-site).
            """
            if _is_cross_site(self):
                return False
            if (self.headers.get("X-Loam-Agent") or "").strip():
                return False
            if (self.headers.get("X-Loam-Google-Confirm") or "").strip().lower() != "owner":
                return False
            prefix = (self.headers.get("X-Forwarded-Prefix") or "").strip()
            origin = (self.headers.get("Origin") or "").strip()
            has_gateway = prefix == "/x/google" or prefix.startswith("/x/google/")
            has_origin = origin.startswith(("https://", "http://"))
            return has_gateway or has_origin

        def do_GET(self) -> None:
            path, _, query = self.path.partition("?")
            clean = path.rstrip("/") or "/"
            if clean == "/health":
                self._send_json(200, {"ok": True, "service": "loam-google", "version": "1.6.1"})
                return
            if clean == "/service/status":
                if not self._is_loopback_only():
                    self._send_json(403, {"ok": False, "code": "loopback_only", "error": "This service interface is loopback-only."})
                    return
                self._send_json(200, _full_status(check_services=False, force_check=False))
                return
            if clean in ("/", "/status"):
                qs = urllib.parse.parse_qs(query, keep_blank_values=True)
                check = (qs.get("check") or [""])[0].strip().lower()
                check_services = check in ("1", "true", "yes", "force")
                force_check = check == "force"
                self._send_json(200, _full_status(check_services=check_services, force_check=force_check))
                return
            if clean == "/account/full-access/log":
                qs = urllib.parse.parse_qs(query, keep_blank_values=True)
                acct_q = (qs.get("account") or [""])[0].strip() or None
                raw_lim = (qs.get("limit") or ["20"])[0].strip()
                try:
                    lim = max(1, min(100, int(raw_lim)))
                except ValueError:
                    lim = 20
                try:
                    self._send_json(200, ws.list_access_grants(account=acct_q, limit=lim))
                except (GoogleAuthError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                return
            if clean == "/oauth/callback":
                try:
                    cb_res = auth_mgr.finish_callback(query, origin=_request_origin(self))
                    ws.reset_sessions(account_key=cb_res.get("callback_account_key"))
                    params: dict[str, str] = {"loam_google_return": "connected"}
                    if cb_res.get("callback_action"):
                        params["loam_google_action"] = str(cb_res["callback_action"])
                    if cb_res.get("callback_account"):
                        params["loam_google_account"] = str(cb_res["callback_account"])
                    self._redirect(f"/?{urllib.parse.urlencode(params)}")
                except GoogleAuthError as exc:
                    kind = "cancelled" if exc.code == "cancelled" else "error"
                    qs = urllib.parse.urlencode(
                        {"loam_google_return": kind, "reason": str(exc)[:200]}
                    )
                    self._redirect(f"/?{qs}")
                except Exception:  # noqa: BLE001
                    qs = urllib.parse.urlencode(
                        {"loam_google_return": "error", "reason": "Could not finish Google sign-in. Please try again."}
                    )
                    self._redirect(f"/?{qs}")
                return
            self._send_json(404, {"ok": False, "code": "not_found", "error": "not found"})

        do_HEAD = do_GET

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0].rstrip("/")
            if _is_cross_site(self):
                self._send_json(403, {"ok": False, "code": "cross_site", "error": "Cross-site requests are refused."})
                return

            if path == "/direct-client":
                if not self._is_owner_action_request():
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Save your Google OAuth client JSON from Settings › Connections › Google.",
                        },
                    )
                    return
                try:
                    body = self._read_json()
                    raw_client = body.get("client_json")
                    if raw_client is None and ("web" in body or "client_id" in body or "installed" in body):
                        raw_client = body
                    summary = auth_mgr.save_direct_client(raw_client)
                    self._send_json(200, {"ok": True, "direct_client": summary, "state": _full_status()})
                except (GoogleAuthError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                return

            if path == "/direct-client/remove":
                if not self._is_owner_action_request():
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Remove your Google OAuth client JSON from Settings › Connections › Google.",
                        },
                    )
                    return
                try:
                    removed = auth_mgr.remove_direct_client()
                    self._send_json(200, {"ok": True, "removed": removed, "state": _full_status()})
                except (GoogleAuthError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                return

            if path == "/connect/start":
                try:
                    body = self._read_json()
                    raw_services = body.get("services")
                    services = raw_services if isinstance(raw_services, list) else None
                    raw_hint = body.get("login_hint")
                    login_hint = str(raw_hint).strip() if isinstance(raw_hint, str) and raw_hint.strip() else None
                    raw_select = body.get("select_account")
                    select_account = bool(raw_select) if raw_select is not None else None
                    res = auth_mgr.start_connect(
                        services=services,
                        origin=_request_origin(self),
                        login_hint=login_hint,
                        select_account=select_account,
                    )
                    self._send_json(200, res)
                except (GoogleAuthError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                return

            if path == "/default":
                try:
                    body = self._read_json()
                    account = str(body.get("account") or "").strip()
                    res = auth_mgr.set_default(account)
                    self._send_json(200, {**res, "state": _full_status()})
                except (GoogleAuthError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                return

            if path == "/disconnect":
                try:
                    body = self._read_json()
                    raw_acct = body.get("account")
                    account = str(raw_acct).strip() if isinstance(raw_acct, str) and raw_acct.strip() else None
                    res = auth_mgr.disconnect(account=account)
                    if res.get("remaining_count") == 0:
                        ws.clear_actions_for_disconnect(clear_all=True)
                        ws.reset_sessions()
                    else:
                        ws.clear_actions_for_disconnect(
                            account=res.get("account"),
                            account_key=res.get("account_key"),
                        )
                        ws.reset_sessions(account_key=res.get("account_key"))
                    self._send_json(200, {**res, "state": _full_status()})
                except (GoogleAuthError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                return

            if path == "/account/full-access/preview":
                if (self.headers.get("X-Loam-Google-Confirm") or "").strip().lower() != "owner":
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Start full-access setup from Settings › Connections › Google.",
                        },
                    )
                    return
                try:
                    body = self._read_json()
                    raw_acct = body.get("account")
                    account = str(raw_acct).strip() if isinstance(raw_acct, str) and raw_acct.strip() else None
                    res = ws.preview_full_access(account=account)
                    self._send_json(200, {**res, "state": _full_status()})
                except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc), "state": _full_status()})
                return

            if path == "/account/full-access/grant":
                if (self.headers.get("X-Loam-Google-Confirm") or "").strip().lower() != "owner":
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Full access must be granted by the owner in Settings › Connections › Google.",
                        },
                    )
                    return
                try:
                    body = self._read_json()
                    raw_acct = body.get("account")
                    account = str(raw_acct).strip() if isinstance(raw_acct, str) and raw_acct.strip() else None
                    raw_pid = body.get("preview_id")
                    preview_id: str | None = None
                    if isinstance(raw_pid, str) and raw_pid.strip():
                        cand = raw_pid.strip()
                        if not PREVIEW_ID_RE.match(cand):
                            raise GoogleToolError("Invalid preview_id.", code="invalid_preview_id", status=400)
                        preview_id = cand
                    res = ws.grant_full_access(account=account, preview_id=preview_id)
                    self._send_json(200, {**res, "state": _full_status()})
                except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc), "state": _full_status()})
                return

            if path == "/account/full-access/cancel":
                if (self.headers.get("X-Loam-Google-Confirm") or "").strip().lower() != "owner":
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Cancel full-access setup from Settings › Connections › Google.",
                        },
                    )
                    return
                try:
                    body = self._read_json()
                    raw_acct = body.get("account")
                    account = str(raw_acct).strip() if isinstance(raw_acct, str) and raw_acct.strip() else None
                    raw_pid = body.get("preview_id")
                    preview_id = str(raw_pid).strip() if isinstance(raw_pid, str) and PREVIEW_ID_RE.match(raw_pid.strip()) else None
                    res = ws.cancel_full_access_preview(preview_id=preview_id, account=account)
                    self._send_json(200, {**res, "state": _full_status()})
                except (GoogleAuthError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                return

            if path == "/account/setup-read":
                if (self.headers.get("X-Loam-Google-Confirm") or "").strip().lower() != "owner":
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Start account read setup from Settings › Connections › Google.",
                        },
                    )
                    return
                try:
                    body = self._read_json()
                    raw_acct = body.get("account")
                    account = str(raw_acct).strip() if isinstance(raw_acct, str) and raw_acct.strip() else None
                    raw_prods = body.get("products")
                    products = (
                        [str(p).strip().lower() for p in raw_prods if isinstance(p, str) and p.strip()]
                        if isinstance(raw_prods, list)
                        else None
                    )
                    raw_skip = body.get("skip_steps")
                    skip_steps = (
                        [str(s).strip() for s in raw_skip if isinstance(s, str) and s.strip()]
                        if isinstance(raw_skip, list)
                        else None
                    )
                    res = ws.setup_account_read(account=account, products=products, skip_steps=skip_steps)
                    self._send_json(200, {**res, "state": _full_status()})
                except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc), "state": _full_status()})
                return

            if path == "/gmail/setup-read":
                if (self.headers.get("X-Loam-Google-Confirm") or "").strip().lower() != "owner":
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Start Gmail read setup from Settings › Connections › Google.",
                        },
                    )
                    return
                try:
                    body = self._read_json()
                    raw_acct = body.get("account")
                    account = str(raw_acct).strip() if isinstance(raw_acct, str) and raw_acct.strip() else None
                    res = ws.setup_gmail_read(account=account)
                    self._send_json(200, {**res, "state": _full_status()})
                except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc), "state": _full_status()})
                return

            if path.startswith("/actions/"):
                parts = path[len("/actions/"):].split("/")
                if len(parts) != 2 or not ACTION_ID_RE.match(parts[0]) or parts[1] not in ("approve", "dismiss", "retire"):
                    self._send_json(404, {"ok": False, "code": "not_found", "error": "Pending action not found."})
                    return
                action_id, verb = parts
                if verb == "approve":
                    # Strictly owner-only: requires owner confirmation header + browser/gateway context.
                    if not self._is_owner_action_request():
                        self._send_json(
                            403,
                            {
                                "ok": False,
                                "code": "owner_confirmation_required",
                                "error": "Held Google actions must be approved by the owner.",
                            },
                        )
                        return
                    try:
                        body = self._read_json()
                        raw_choice = body.get("choice")
                        choice = str(raw_choice).strip() if isinstance(raw_choice, str) and raw_choice.strip() else None
                        raw_idx = body.get("choice_index")
                        choice_index: int | None = None
                        if raw_idx is not None:
                            if isinstance(raw_idx, bool) or not isinstance(raw_idx, int):
                                raise GoogleToolError("Invalid choice_index.", code="invalid_choice", status=400)
                            choice_index = raw_idx
                        res = ws.execute_approved_action(action_id, choice=choice, choice_index=choice_index)
                        self._send_json(200, {**res, "state": _full_status()})
                    except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                        self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc), "state": _full_status()})
                    return
                if verb == "retire":
                    is_owner = (self.headers.get("X-Loam-Google-Confirm") or "").strip().lower() == "owner"
                    if not (is_owner or self._is_loopback_only()):
                        self._send_json(
                            403,
                            {
                                "ok": False,
                                "code": "owner_confirmation_required",
                                "error": "Retire pending actions from Settings › Connections › Google.",
                            },
                        )
                        return
                    removed = ws.retire_action(action_id)
                    self._send_json(
                        200 if removed else 404,
                        {"ok": removed, "action_id": action_id, "retired": removed, "state": _full_status()},
                    )
                    return
                if not self._is_owner_action_request():
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "owner_confirmation_required",
                            "error": "Held Google actions must be declined by the owner.",
                        },
                    )
                    return
                try:
                    res = ws.dismiss_action_detail(action_id, by_owner=True)
                    removed = bool(res.get("dismissed"))
                    self._send_json(
                        200 if removed else 404,
                        {**res, "state": _full_status()},
                    )
                except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc), "state": _full_status()})
                return

            if path == "/service/call":
                if not self._is_loopback_only():
                    self._send_json(403, {"ok": False, "code": "loopback_only", "error": "This service interface is loopback-only."})
                    return
                try:
                    body = self._read_json()
                    tool = str(body.get("tool") or "").strip()
                    arguments = body.get("arguments")
                    if not tool:
                        raise GoogleToolError("Missing tool name.", code="missing_tool", status=400)
                    if arguments is not None and not isinstance(arguments, dict):
                        raise GoogleToolError("arguments must be a JSON object.", code="invalid_arguments", status=400)
                    caller = (
                        self.headers.get("X-Loam-Caller")
                        or str(body.get("caller") or "People")
                    ).strip()[:48] or "People"
                    probe_mode = (
                        (self.headers.get("X-Loam-Google-Probe") or "").strip().lower() in ("1", "true", "yes")
                        or body.get("hold_confirmation") is False
                        or body.get("probe") is True
                    )
                    res = ws.dispatch_service_call(
                        tool,
                        arguments or {},
                        caller=caller,
                        hold_confirmation=not probe_mode,
                    )
                    self._send_json(200, res)
                except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                except Exception:  # noqa: BLE001
                    self._send_json(500, {"ok": False, "code": "internal_error", "error": "Unexpected error running Google service call."})
                return

            if path == "/mcp/call":
                try:
                    body = self._read_json()
                    tool = str(body.get("tool") or "").strip()
                    arguments = body.get("arguments")
                    if not tool:
                        raise GoogleToolError("Missing tool name.", code="missing_tool", status=400)
                    if arguments is not None and not isinstance(arguments, dict):
                        raise GoogleToolError("arguments must be a JSON object.", code="invalid_arguments", status=400)
                    agent = (
                        self.headers.get("X-Loam-Agent")
                        or str(body.get("agent") or "agent")
                    ).strip()[:48]
                    thread_id = (
                        self.headers.get("X-Loam-Thread-Id")
                        or str(body.get("thread_id") or "")
                    ).strip()[:80] or None
                    session_id = (
                        self.headers.get("X-Loam-Session-Id")
                        or str(body.get("session_id") or "")
                    ).strip()[:120] or None
                    probe_mode = self._is_loopback_only() and (
                        (self.headers.get("X-Loam-Google-Probe") or "").strip().lower() in ("1", "true", "yes")
                        or body.get("hold_confirmation") is False
                        or body.get("probe") is True
                    )
                    res = ws.dispatch_agent_tool(
                        tool,
                        arguments or {},
                        agent=agent,
                        hold_confirmation=not probe_mode,
                        thread_id=thread_id,
                        session_id=session_id,
                    )
                    self._send_json(200, res)
                except (GoogleAuthError, GoogleReconnectRequired, GoogleQuotaError, GoogleToolError) as exc:
                    self._send_json(exc.status, {"ok": False, "code": exc.code, "error": str(exc)})
                except Exception:  # noqa: BLE001
                    self._send_json(500, {"ok": False, "code": "internal_error", "error": "Unexpected error running Google tool."})
                return

            self._send_json(404, {"ok": False, "code": "not_found", "error": "not found"})

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    # Attach references for testing/inspection.
    srv.google_auth = auth_mgr  # type: ignore[attr-defined]
    srv.google_actions = action_store  # type: ignore[attr-defined]
    srv.google_quota = quota_tracker  # type: ignore[attr-defined]
    srv.google_cards = cards_client  # type: ignore[attr-defined]
    srv.google_workspace = ws  # type: ignore[attr-defined]
    return srv


def main() -> int:
    port = int(os.environ.get("PORT") or os.environ.get("LOAM_PLUGIN_PORT") or "9210")
    srv = make_google_server("127.0.0.1", port)
    stop_sweep = threading.Event()

    def _sweep_expired() -> None:
        # Clean up any expired held actions (and companion Gmail drafts) on startup and periodically.
        try:
            srv.google_actions.prune_expired()  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
        while not stop_sweep.wait(900.0):
            try:
                srv.google_actions.prune_expired()  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=_sweep_expired, name="loam-google-expiry-sweep", daemon=True).start()

    def _stop(_sig, _frame):
        stop_sweep.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        srv.serve_forever()
    finally:
        stop_sweep.set()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
