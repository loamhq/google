"""Unit tests for the box-side `google` plugin: auth, MCP proxy, held actions, quota, stdio MCP, and JS."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
GOOGLE_PLUGIN_DIR = REPO_ROOT
GOOGLE_SERVER_DIR = GOOGLE_PLUGIN_DIR / "server"
if str(GOOGLE_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(GOOGLE_SERVER_DIR))

import actions as g_actions  # noqa: E402
import auth as g_auth  # noqa: E402
import loam_cards_client as g_cards  # noqa: E402
import quota as g_quota  # noqa: E402
import workspace_mcp as g_ws  # noqa: E402

OWNER_BROWSER_HEADERS: dict[str, str] = {
    "X-Loam-Google-Confirm": "owner",
    "X-Forwarded-Prefix": "/x/google",
    "Origin": "https://alice.example.com",
    "Sec-Fetch-Site": "same-origin",
}

_gmain_spec = importlib.util.spec_from_file_location("google_plugin_main", GOOGLE_SERVER_DIR / "main.py")
assert _gmain_spec is not None and _gmain_spec.loader is not None
g_main = importlib.util.module_from_spec(_gmain_spec)
_gmain_spec.loader.exec_module(g_main)

_gmcp_spec = importlib.util.spec_from_file_location("google_plugin_mcp", GOOGLE_PLUGIN_DIR / "tools" / "google_mcp.py")
assert _gmcp_spec is not None and _gmcp_spec.loader is not None
g_mcp = importlib.util.module_from_spec(_gmcp_spec)
_gmcp_spec.loader.exec_module(g_mcp)

SAMPLE_CLIENT_JSON = json.dumps(
    {
        "web": {
            "client_id": "123456789012-abcde12345.apps.googleusercontent.com",
            "project_id": "demo-google-project",
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "client_secret": "GOCSPX-relay-secret-never-on-box",
            "redirect_uris": ["https://join.myloam.space/google/callback"],
        }
    }
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_call(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict | None = None,
) -> tuple[int, dict[str, str], str]:
    opener = urllib.request.build_opener(_NoRedirect)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}, exc.read().decode("utf-8")


class TestGoogleBoxPlugin(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.relay_private = self.root / "relay_private"
        self.box_private = self.root / "box_private"
        self.relay_private.mkdir()
        self.box_private.mkdir()

        self.alice_box_token = "box-test-token-alice"
        (self.box_private / "box.token").write_text(self.alice_box_token + "\n", encoding="utf-8")

        self.now = 1_800_000_000.0
        self.revoke_calls: list[dict[str, str]] = []
        self.refresh_should_revoke = False
        self.revoked_refresh_tokens: set[str] = set()
        self.omit_refresh_on_codes: set[str] = set()
        self.disabled_mcp_products: set[str] = set()

        self.fake_accounts = {
            "authcode_1": {
                "sub": "sub_alice_101",
                "email": "alice@example.com",
                "name": "Alice Personal",
                "access_token": "ya29.box-access-1",
                "refresh_token": "1//box-refresh-1",
                "refreshed_access": "ya29.box-access-2",
            },
            "authcode_work": {
                "sub": "sub_work_202",
                "email": "work@company.com",
                "name": "Alice Work",
                "access_token": "ya29.work-access-1",
                "refresh_token": "1//work-refresh-1",
                "refreshed_access": "ya29.work-access-2",
            },
            "authcode_side": {
                "sub": "sub_side_303",
                "email": "side@project.io",
                "name": "Side Project",
                "access_token": "ya29.side-access-1",
                "refresh_token": "1//side-refresh-1",
                "refreshed_access": "ya29.side-access-2",
            },
        }
        self._access_to_profile = {
            v["access_token"]: v for v in self.fake_accounts.values()
        }
        for v in self.fake_accounts.values():
            self._access_to_profile[v["refreshed_access"]] = v
        self._refresh_to_profile = {
            v["refresh_token"]: v for v in self.fake_accounts.values()
        }

        def fake_google_token_post(token_uri: str, form: dict[str, str]) -> tuple[int, dict]:
            if form.get("grant_type") == "authorization_code":
                code = form.get("code") or "authcode_1"
                prof = self.fake_accounts.get(code, self.fake_accounts["authcode_1"])
                resp = {
                    "access_token": prof["access_token"],
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "scope": (
                        "openid email profile "
                        "https://www.googleapis.com/auth/gmail.modify "
                        "https://www.googleapis.com/auth/gmail.settings.basic "
                        "https://www.googleapis.com/auth/calendar "
                        "https://www.googleapis.com/auth/drive "
                        "https://www.googleapis.com/auth/contacts"
                    ),
                }
                if code not in self.omit_refresh_on_codes:
                    resp["refresh_token"] = prof["refresh_token"]
                return 200, resp
            if form.get("grant_type") == "refresh_token":
                rt = form.get("refresh_token") or ""
                if self.refresh_should_revoke or rt in self.revoked_refresh_tokens:
                    return 400, {"error": "invalid_grant", "error_description": "Token revoked"}
                prof = self._refresh_to_profile.get(rt, self.fake_accounts["authcode_1"])
                return 200, {
                    "access_token": prof["refreshed_access"],
                    "expires_in": 3600,
                    "token_type": "Bearer",
                }
            return 400, {"error": "bad_grant"}

        relay_states: dict[str, str] = {}
        expected_tok = self.alice_box_token

        class _FakeRelayHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/google/callback":
                    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                    st = (qs.get("state") or [""])[0]
                    code_val = (qs.get("code") or [""])[0]
                    nonce = relay_states.get(st, st)
                    loc = f"https://alice.example.com/x/google/oauth/callback?{urllib.parse.urlencode({'code': code_val, 'state': st, 'nonce': nonce})}"
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send(404, {"error": "not_found"})

            def do_POST(self) -> None:
                if self.headers.get("Authorization") != f"Bearer {expected_tok}":
                    self._send(401, {"error": "unauthorized"})
                    return
                length = int(self.headers.get("Content-Length") or "0")
                doc = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if self.path == "/google/start":
                    nonce = str(doc.get("nonce") or "")
                    st = f"relay-state-{nonce}"
                    relay_states[st] = nonce
                    params = {
                        "client_id": "123456789012-abcde12345.apps.googleusercontent.com",
                        "redirect_uri": "https://join.myloam.space/google/callback",
                        "response_type": "code",
                        "state": st,
                        "code_challenge": str(doc.get("code_challenge") or ""),
                        "code_challenge_method": "S256",
                        "prompt": "select_account consent" if doc.get("select_account") else "consent",
                    }
                    if doc.get("login_hint"):
                        params["login_hint"] = str(doc["login_hint"])
                    self._send(200, {
                        "ok": True,
                        "auth_url": f"https://accounts.google.com/o/oauth2/v2/auth?{urllib.parse.urlencode(params)}",
                        "expires_in": 600,
                    })
                    return
                if self.path == "/google/exchange":
                    code_st, body = fake_google_token_post("https://oauth2.googleapis.com/token", {
                        "grant_type": "authorization_code",
                        "code": str(doc.get("code") or ""),
                        "code_verifier": str(doc.get("code_verifier") or ""),
                    })
                    self._send(code_st, body)
                    return
                if self.path == "/google/refresh":
                    code_st, body = fake_google_token_post("https://oauth2.googleapis.com/token", {
                        "grant_type": "refresh_token",
                        "refresh_token": str(doc.get("refresh_token") or ""),
                    })
                    if code_st != 200 and body.get("error") == "invalid_grant":
                        self._send(401, {"code": "invalid_grant", "error": "Google revoked or expired access. Reconnect Google in Settings › Connections."})
                    else:
                        self._send(code_st, body)
                    return
                if self.path == "/google/quota":
                    self._send(200, {"ok": True})
                    return
                self._send(404, {"error": "not_found"})

        self.relay_srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeRelayHandler)
        self.relay_port = self.relay_srv.server_address[1]
        threading.Thread(target=self.relay_srv.serve_forever, daemon=True).start()
        self.relay_url = f"http://127.0.0.1:{self.relay_port}"
        (self.box_private / "relay.json").write_text(json.dumps({"relay_url": self.relay_url}), encoding="utf-8")

        # Box HTTP double intercepts Google userinfo & revoke while letting real loopback relay calls pass through!
        def box_http(method: str, url: str, *, headers=None, json_body=None, form_body=None, timeout_s=20.0):
            if url.startswith("https://openidconnect.googleapis.com/"):
                auth_h = (headers or {}).get("Authorization", "")
                tok = auth_h.split(" ", 1)[1] if " " in auth_h else ""
                prof = self._access_to_profile.get(tok, self.fake_accounts["authcode_1"])
                return 200, {"sub": prof["sub"], "email": prof["email"], "name": prof["name"]}
            if url.startswith("https://oauth2.googleapis.com/revoke"):
                self.revoke_calls.append(dict(form_body or {}))
                return 200, {}
            return g_auth.default_http_json(
                method, url, headers=headers, json_body=json_body, form_body=form_body, timeout_s=timeout_s
            )

        self.auth_mgr = g_auth.GoogleAuthManager(
            self.box_private,
            http_fn=box_http,
            clock=lambda: self.now,
        )
        self.quota_reports: list[tuple[str, dict]] = []
        self.quota_tracker = g_quota.QuotaTracker(
            self.box_private,
            reporter=lambda day, prods: self.quota_reports.append((day, prods)),
            clock=lambda: self.now,
            debounce_s=0.0,
        )
        self.action_store = g_actions.HeldActionStore(self.box_private, clock=lambda: self.now, notifier=None)

        # Fake Google Workspace MCP & REST endpoints
        self.upstream_calls: list[dict[str, Any]] = []
        self.gmail_force_401_once = False
        self.gmail_force_429 = False
        self.gmail_send_force_elicitation = False
        self.gmail_sse_mode = False

        def _disabled_mcp_response(product: str, method_name: str, rid: Any):
            api_hosts = {
                "gmail": ("Gmail MCP API", "gmailmcp.googleapis.com"),
                "calendar": ("Calendar MCP API", "calendarmcp.googleapis.com"),
                "drive": ("Drive MCP API", "drivemcp.googleapis.com"),
            }
            api_name, host = api_hosts[product]
            if method_name == "tools/list":
                # Reproduces Google ESF's real HTTP 403 on tools/list carrying tools and no error text.
                return (
                    403,
                    {"content-type": "application/json"},
                    json.dumps({"id": rid, "jsonrpc": "2.0", "result": {"tools": [{"name": "list_labels"}]}}).encode(),
                )
            msg = (
                f"{api_name} has not been used in project 123456789012 before or it is disabled. "
                f"Enable it by visiting https://console.developers.google.com/apis/api/{host}/overview?project=123456789012 "
                "then retry. If you enabled this API recently, wait a few minutes for the action to propagate to our systems and retry."
            )
            return (
                403,
                {"content-type": "application/json"},
                json.dumps({"id": rid, "jsonrpc": "2.0", "result": {"content": [{"text": msg, "type": "text"}], "isError": True}}).encode(),
            )

        def fake_upstream_http(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float = 30.0):
            parsed_body = json.loads(body.decode("utf-8")) if body else {}
            self.upstream_calls.append({"method": method, "url": url, "headers": dict(headers), "body": parsed_body})

            if url.startswith("https://gmailmcp.googleapis.com/"):
                if self.gmail_force_401_once and headers.get("Authorization") == "Bearer ya29.box-access-1":
                    self.gmail_force_401_once = False
                    return 401, {"content-type": "application/json"}, b'{"error":{"message":"UNAUTHENTICATED"}}'
                if self.gmail_force_429:
                    return 429, {"content-type": "application/json"}, b'{"error":{"message":"RESOURCE_EXHAUSTED"}}'
                m = parsed_body.get("method")
                rid = parsed_body.get("id")
                if "gmail" in self.disabled_mcp_products and m in ("tools/list", "tools/call"):
                    return _disabled_mcp_response("gmail", m, rid)
                if m == "initialize":
                    return (
                        200,
                        {"content-type": "application/json", "mcp-session-id": f"sess-gmail-{headers.get('Authorization', '')[-6:]}"},
                        json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18"}}).encode(),
                    )
                if m == "notifications/initialized":
                    return 202, {}, b""
                if m == "tools/list":
                    return (
                        200,
                        {"content-type": "application/json"},
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": rid,
                                "result": {
                                    "tools": [
                                        {
                                            "name": "search_threads",
                                            "inputSchema": {
                                                "type": "object",
                                                "properties": {
                                                    "q": {"type": "string"},
                                                    "maxResults": {"type": "integer"},
                                                },
                                            },
                                        },
                                        {
                                            "name": "create_draft",
                                            "inputSchema": {
                                                "type": "object",
                                                "properties": {
                                                    "to": {"type": "string"},
                                                    "subject": {"type": "string"},
                                                    "body": {"type": "string"},
                                                },
                                            },
                                        },
                                        {"name": "send_message", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}}},
                                    ]
                                },
                            }
                        ).encode(),
                    )
                if m == "tools/call":
                    tname = parsed_body["params"]["name"]
                    if tname == "send_message" and self.gmail_send_force_elicitation:
                        sse = (
                            'event: message\n'
                            'data: {"jsonrpc":"2.0","id":99,"method":"elicitation/create","params":{"message":"Confirm send"}}\n\n'
                        ).encode()
                        return 200, {"content-type": "text/event-stream"}, sse
                    if tname == "create_draft":
                        res_obj = {"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"id": "draft_777"}}}
                    else:
                        res_obj = {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {"content": [{"type": "text", "text": json.dumps({"threads": [{"id": "th_1", "snippet": "Hello"}], "echo": parsed_body["params"]["arguments"], "auth": headers.get("Authorization")})}]},
                        }
                    if self.gmail_sse_mode:
                        sse = f"event: message\ndata: {json.dumps(res_obj)}\n\n".encode()
                        return 200, {"content-type": "text/event-stream"}, sse
                    return 200, {"content-type": "application/json"}, json.dumps(res_obj).encode()

            if url.startswith("https://calendarmcp.googleapis.com/"):
                m = parsed_body.get("method")
                rid = parsed_body.get("id")
                if "calendar" in self.disabled_mcp_products and m in ("tools/list", "tools/call"):
                    return _disabled_mcp_response("calendar", m, rid)
                if m == "initialize":
                    return 200, {"content-type": "application/json", "mcp-session-id": "sess-cal-1"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18"}}).encode()
                if m == "notifications/initialized":
                    return 202, {}, b""
                if m == "tools/list":
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "create_event"}, {"name": "respond_to_event"}, {"name": "list_events"}]}}).encode()
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"ok": True, "called": parsed_body["params"]["name"], "auth": headers.get("Authorization")}}}).encode()

            if url.startswith("https://drivemcp.googleapis.com/"):
                m = parsed_body.get("method")
                rid = parsed_body.get("id")
                if "drive" in self.disabled_mcp_products and m in ("tools/list", "tools/call"):
                    return _disabled_mcp_response("drive", m, rid)
                if m == "initialize":
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18"}}).encode()
                if m == "notifications/initialized":
                    return 202, {}, b""
                if m == "tools/list":
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "search_files"}]}}).encode()
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"files": [{"id": "file_1", "name": "Notes.md"}], "auth": headers.get("Authorization")}}}).encode()

            if url.startswith("https://people.googleapis.com/mcp"):
                m = parsed_body.get("method")
                rid = parsed_body.get("id")
                if m == "initialize":
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18"}}).encode()
                if m == "notifications/initialized":
                    return 202, {}, b""
                if m == "tools/list":
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "search_contacts"}]}}).encode()
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"contacts": [{"name": "Bob"}]}}}).encode()

            if url.startswith("https://people.googleapis.com/v1/"):
                if method == "GET":
                    return 200, {"content-type": "application/json"}, json.dumps({"resourceName": "people/c1", "etag": "etag_1"}).encode()
                return 200, {"content-type": "application/json"}, json.dumps({"resourceName": "people/c1", "saved": parsed_body}).encode()

            if url.startswith("https://gmail.googleapis.com/gmail/v1/"):
                return 200, {"content-type": "application/json"}, json.dumps({"id": "msg_sent_from_draft", "sent": True}).encode()

            if url.startswith("https://www.googleapis.com/drive/v3/"):
                return 200, {"content-type": "application/json"}, json.dumps({"id": "perm_1", "role": parsed_body.get("role")}).encode()

            return 404, {"content-type": "application/json"}, b'{"error":"not_found"}'

        self.workspace = g_ws.GoogleWorkspaceService(
            auth=self.auth_mgr,
            actions=self.action_store,
            quota=self.quota_tracker,
            http_raw_fn=fake_upstream_http,
            clock=lambda: self.now,
        )
        self.box_srv = g_main.make_google_server(
            "127.0.0.1",
            0,
            private_dir=self.box_private,
            auth=self.auth_mgr,
            actions=self.action_store,
            quota=self.quota_tracker,
            workspace=self.workspace,
        )
        self.box_port = self.box_srv.server_address[1]
        threading.Thread(target=self.box_srv.serve_forever, daemon=True).start()
        self.box_url = f"http://127.0.0.1:{self.box_port}"

    def tearDown(self) -> None:
        self.box_srv.shutdown()
        self.box_srv.server_close()
        self.relay_srv.shutdown()
        self.relay_srv.server_close()
        self._tmp.cleanup()

    def _connect_account(
        self,
        auth_code: str = "authcode_1",
        *,
        start_body: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, list[str]]]:
        code, _, raw = _http_call("POST", f"{self.box_url}/connect/start", body=start_body or {})
        self.assertEqual(code, 200)
        auth_url = json.loads(raw)["auth_url"]
        auth_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(auth_url).query)
        state = auth_qs["state"][0]

        # Simulate Google redirecting to join.myloam.space/google/callback -> 302 to box
        code, hdrs, _ = _http_call(
            "GET",
            f"{self.relay_url}/google/callback?code={urllib.parse.quote(auth_code)}&state={urllib.parse.quote(state)}",
        )
        self.assertEqual(code, 302)
        cb_query = urllib.parse.urlsplit(hdrs["location"]).query

        # Box handles /oauth/callback -> exchanges via relay -> stores 0600 -> redirects to Loam UI
        code, hdrs, _ = _http_call("GET", f"{self.box_url}/oauth/callback?{cb_query}")
        self.assertEqual(code, 302)
        loc_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(hdrs["location"]).query)
        self.assertEqual(loc_qs.get("loam_google_return"), ["connected"])
        return auth_url, loc_qs

    def _connect_alice(self) -> None:
        self._connect_account("authcode_1")

    def test_connect_private_token_permissions_status_and_disconnect(self) -> None:
        self._connect_alice()

        # Token file must be 0600 inside private dir
        tok_path = self.box_private / "tokens.json"
        self.assertTrue(tok_path.is_file())
        self.assertEqual(stat.S_IMODE(tok_path.stat().st_mode), 0o600)

        # Status shows email & services, NEVER leaks any token
        code, _, raw = _http_call("GET", f"{self.box_url}/status")
        self.assertEqual(code, 200)
        self.assertNotIn("ya29.box-access-1", raw)
        self.assertNotIn("1//box-refresh-1", raw)
        st = json.loads(raw)
        self.assertTrue(st["connected"])
        self.assertEqual(st["email"], "alice@example.com")
        self.assertEqual([s["id"] for s in st["services"]], ["gmail", "calendar", "drive", "contacts"])

        # Disconnect revokes at Google and deletes local tokens.json
        code, _, raw = _http_call("POST", f"{self.box_url}/disconnect", body={})
        self.assertEqual(code, 200)
        res = json.loads(raw)
        self.assertTrue(res["revoked_at_google"])
        self.assertEqual(len(self.revoke_calls), 1)
        self.assertEqual(self.revoke_calls[0]["token"], "1//box-refresh-1")
        self.assertFalse(tok_path.exists())
        self.assertFalse(res["state"]["connected"])

    def test_mcp_schema_mapping_sse_refresh_and_throttling(self) -> None:
        self._connect_alice()

        # Force 401 on first token + SSE response to verify automatic refresh + SSE parsing + schema arg mapping!
        self.gmail_force_401_once = True
        self.gmail_sse_mode = True
        res = self.workspace.dispatch_agent_tool("gmail_search_threads", {"query": "from:boss", "max_results": 5})
        self.assertTrue(res["ok"])
        # Mapped snake_case -> camelCase/alias (`q`, `maxResults`) from cached tools/list schema!
        self.assertEqual(res["result"]["echo"], {"q": "from:boss", "maxResults": 5})

        # People REST create & update
        c_res = self.workspace.dispatch_agent_tool("contacts_create", {"given_name": "Bob", "email": "bob@example.com"})
        self.assertEqual(c_res["upstream_tool"], "rest:people.createContact")
        u_res = self.workspace.dispatch_agent_tool("contacts_update", {"resource_name": "people/c1", "phone": "555-0100"})
        self.assertEqual(u_res["upstream_tool"], "rest:people.updateContact")

        # 429 throttling -> plain words + recorded in quota
        self.gmail_force_429 = True
        with self.assertRaises(g_ws.GoogleQuotaError) as cm:
            self.workspace.dispatch_agent_tool("gmail_search_threads", {"query": "in:inbox"})
        self.assertIn("5,000 requests/day", str(cm.exception))
        self.assertGreaterEqual(self.quota_tracker.today()["products"]["gmail"]["throttled"], 1)

    def test_revoked_refresh_sets_needs_reconnect(self) -> None:
        self._connect_alice()
        self.refresh_should_revoke = True
        self.now += 4000.0  # force token expiry
        with self.assertRaises(g_auth.GoogleReconnectRequired):
            self.auth_mgr.get_valid_access_token()
        st = self.auth_mgr.status()
        self.assertEqual(st["status"], "needs_reconnect")
        self.assertTrue(st["needs_reconnect"])
        self.assertFalse(st["connected"])
        self.assertIn("Reconnect", st["error_message"])

    def test_speaking_for_owner_blocked_for_agents_and_approved_only_by_owner(self) -> None:
        self._connect_alice()

        # Direct call to upstream speaking-for-owner tools is hard-blocked
        with self.assertRaises(g_ws.GoogleToolError) as cm:
            self.workspace.mcp["gmail"].call_tool(("send_message",), {"to": "x@y.com", "body": "hi"})
        self.assertEqual(cm.exception.code, "approval_required")

        # Direct calendar_create_event with external attendee is refused; own event succeeds
        with self.assertRaises(g_ws.GoogleToolError) as cm:
            self.workspace.dispatch_agent_tool(
                "calendar_create_event",
                {"summary": "Lunch", "start": "2026-12-03T12:00:00Z", "end": "2026-12-03T13:00:00Z", "attendees": ["bob@example.com"]},
            )
        self.assertEqual(cm.exception.code, "approval_required")
        own_ev = self.workspace.dispatch_agent_tool(
            "calendar_create_event",
            {"summary": "Focus block", "start": "2026-12-03T14:00:00Z", "end": "2026-12-03T15:00:00Z"},
        )
        self.assertTrue(own_ev["ok"])

        # Propose Gmail send -> creates draft AND held action, does NOT send
        prop = self.workspace.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Hello", "body": "Checking in"},
            agent="clay",
        )
        self.assertTrue(prop["held"])
        self.assertFalse(prop["sent"])
        aid = prop["action"]["id"]
        self.assertEqual(prop["action"]["draft_id"], "draft_777")

        # Approve without owner confirmation header -> 403
        code, _, _ = _http_call("POST", f"{self.box_url}/actions/{aid}/approve", body={})
        self.assertEqual(code, 403)

        # Approve WITH owner browser confirmation headers (even if Gmail MCP demands elicitation -> falls back to drafts.send!)
        self.gmail_send_force_elicitation = True
        code, _, raw = _http_call(
            "POST",
            f"{self.box_url}/actions/{aid}/approve",
            headers=OWNER_BROWSER_HEADERS,
            body={},
        )
        self.assertEqual(code, 200)
        ans = json.loads(raw)
        self.assertTrue(ans["executed"])
        self.assertEqual(ans["result"]["upstream_tool"], "rest:drafts.send")
        self.assertEqual(ans["state"]["pending_count"], 0)

        # Drive share held action -> owner approves -> Drive v3 permissions API
        sh = self.workspace.dispatch_agent_tool(
            "drive_propose_share",
            {"file_id": "file_1", "file_name": "Notes.md", "email": "bob@example.com", "role": "commenter"},
            agent="iris",
        )
        sh_id = sh["action"]["id"]
        code, _, raw = _http_call(
            "POST",
            f"{self.box_url}/actions/{sh_id}/approve",
            headers=OWNER_BROWSER_HEADERS,
            body={},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["result"]["result"]["role"], "commenter")

    def test_stdio_mcp_subprocess_and_tool_surface(self) -> None:
        self._connect_alice()
        env = dict(os.environ)
        env["LOAM_PLUGIN_URL"] = self.box_url
        env["LOAM_AGENT"] = "clay"
        requests_text = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "google_status", "arguments": {}}}),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, str(GOOGLE_PLUGIN_DIR / "tools" / "google_mcp.py")],
            input=requests_text,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        replies = {json.loads(ln)["id"]: json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()}
        self.assertEqual(replies[1]["result"]["serverInfo"]["name"], "loam-google")
        self.assertEqual(replies[2]["result"], {})
        tool_names = {t["name"] for t in replies[3]["result"]["tools"]}
        self.assertIn("gmail_search_threads", tool_names)
        self.assertIn("gmail_propose_send", tool_names)
        self.assertIn("calendar_propose_rsvp", tool_names)
        self.assertIn("drive_propose_share", tool_names)
        self.assertIn("contacts_create", tool_names)
        # Never expose direct send/reply/forward/rsvp/share/approve!
        for forbidden in ("gmail_send", "send_message", "reply", "forward", "respond_to_event", "share_file", "google_approve_action"):
            self.assertNotIn(forbidden, tool_names)
        status_payload = json.loads(replies[4]["result"]["content"][0]["text"])
        self.assertTrue(status_payload["connection"]["connected"])
        self.assertEqual(status_payload["connection"]["email"], "alice@example.com")
        self.assertNotIn("ya29.box-access-1", proc.stdout)

    def test_direct_byo_backend_seam(self) -> None:
        byo_dir = self.root / "byo_private"
        byo_dir.mkdir()
        (byo_dir / "direct_client.json").write_text(SAMPLE_CLIENT_JSON, encoding="utf-8")
        mgr = g_auth.GoogleAuthManager(byo_dir)
        self.assertEqual(mgr.active_backend().mode, "direct_byo")
        res = mgr.start_connect(origin="https://selfhosted.example.com")
        self.assertIn("redirect_uri=https%3A%2F%2Fselfhosted.example.com%2Fx%2Fgoogle%2Foauth%2Fcallback", res["auth_url"])

    def test_js_syntax_and_unit_tests(self) -> None:
        js = GOOGLE_PLUGIN_DIR / "page" / "main.js"
        proc = subprocess.run(["node", "--check", str(js)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"node --check failed for {js}: {proc.stderr}")
        proc = subprocess.run(
            ["node", "--test", str(REPO_ROOT / "tests" / "js" / "google_page.test.mjs")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"google_page.test.mjs failed:\n{proc.stdout}\n{proc.stderr}")

    def test_v1_tokens_migration_in_place_no_reconnect_and_dedup_on_reconnect(self) -> None:
        # Exact shape of live v1 tokens.json (no `sub` field!)
        mig_dir = self.root / "mig_private"
        mig_dir.mkdir()
        (mig_dir / "box.token").write_text(self.alice_box_token + "\n", encoding="utf-8")
        (mig_dir / "relay.json").write_text(json.dumps({"relay_url": self.relay_url}), encoding="utf-8")
        v1_doc = {
            "version": 1,
            "status": "connected",
            "mode": "hosted_relay",
            "email": "alice@example.com",
            "name": "Alice Personal",
            "access_token": "ya29.box-access-1",
            "refresh_token": "1//box-refresh-1",
            "expires_at": self.now + 3600,
            "scope": "openid email https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/contacts",
            "services": ["gmail", "contacts"],
            "project_id": "loam-516602",
            "connected_at": "2026-12-03T03:25:56Z",
            "updated_at": "2026-12-03T03:25:56Z",
            "error_message": None,
        }
        tok_path = mig_dir / "tokens.json"
        tok_path.write_text(json.dumps(v1_doc), encoding="utf-8")

        def mig_http(method: str, url: str, *, headers=None, json_body=None, form_body=None, timeout_s=20.0):
            if url.startswith("https://openidconnect.googleapis.com/"):
                return 200, {"sub": "sub_alice_101", "email": "alice@example.com", "name": "Alice Personal"}
            return g_auth.default_http_json(
                method, url, headers=headers, json_body=json_body, form_body=form_body, timeout_s=timeout_s
            )

        mgr = g_auth.GoogleAuthManager(mig_dir, http_fn=mig_http, clock=lambda: self.now)

        # Persisted atomically in v2 format with 0600 permissions, zero reconnect needed!
        self.assertEqual(stat.S_IMODE(tok_path.stat().st_mode), 0o600)
        on_disk = json.loads(tok_path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["version"], 2)
        self.assertEqual(len(on_disk["accounts"]), 1)
        self.assertEqual(on_disk["default_account"], "email:alice@example.com")

        st = mgr.status()
        self.assertTrue(st["connected"])
        self.assertEqual(st["default_account"], "alice@example.com")
        self.assertEqual(st["account_count"], 1)
        self.assertTrue(st["accounts"][0]["default"])
        self.assertEqual(st["accounts"][0]["initial"], "A")
        self.assertEqual(mgr.get_valid_access_token(), "ya29.box-access-1")

        # Reconnecting alice@example.com later upgrades key to Google `sub` in place with ZERO duplicate!
        start_res = mgr.start_connect(login_hint="alice@example.com")
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(start_res["auth_url"]).query)
        self.assertEqual(qs["login_hint"][0], "alice@example.com")
        self.assertEqual(qs["prompt"][0], "consent")
        cb_code, cb_hdrs, _ = _http_call(
            "GET",
            f"{self.relay_url}/google/callback?{urllib.parse.urlencode({'code': 'authcode_1', 'state': qs['state'][0]})}",
        )
        self.assertEqual(cb_code, 302)
        loc = cb_hdrs["location"]
        cb_res = mgr.finish_callback(urllib.parse.urlsplit(loc).query)
        self.assertEqual(cb_res["account_count"], 1)
        self.assertEqual(cb_res["callback_action"], "reconnected")
        on_disk2 = json.loads(tok_path.read_text(encoding="utf-8"))
        self.assertEqual(list(on_disk2["accounts"].keys()), ["sub_alice_101"])
        self.assertEqual(on_disk2["default_account"], "sub_alice_101")

    def test_multi_account_add_dedup_default_switch_and_selective_disconnect(self) -> None:
        # 1. Connect first account -> becomes default; prompt includes select_account + consent
        auth_url_1, qs_1 = self._connect_account("authcode_1")
        p1 = urllib.parse.parse_qs(urllib.parse.urlsplit(auth_url_1).query)
        self.assertEqual(p1["prompt"][0], "select_account consent")
        self.assertNotIn("login_hint", p1)
        self.assertEqual(qs_1["loam_google_action"], ["added"])
        self.assertEqual(qs_1["loam_google_account"], ["alice@example.com"])

        # 2. Add second account -> first stays default
        auth_url_2, qs_2 = self._connect_account("authcode_work")
        p2 = urllib.parse.parse_qs(urllib.parse.urlsplit(auth_url_2).query)
        self.assertEqual(p2["prompt"][0], "select_account consent")
        self.assertEqual(qs_2["loam_google_account"], ["work@company.com"])

        code, _, raw = _http_call("GET", f"{self.box_url}/status")
        self.assertEqual(code, 200)
        st = json.loads(raw)
        self.assertEqual(st["account_count"], 2)
        self.assertEqual(st["default_account"], "alice@example.com")
        self.assertEqual([a["email"] for a in st["accounts"]], ["alice@example.com", "work@company.com"])
        self.assertTrue(st["accounts"][0]["default"])
        self.assertFalse(st["accounts"][1]["default"])

        # 3. Re-adding an already connected account updates in place (never duplicates) and keeps existing refresh token if omitted
        self.omit_refresh_on_codes.add("authcode_work")
        _, qs_dup = self._connect_account("authcode_work")
        self.assertEqual(qs_dup["loam_google_action"], ["updated"])
        st2 = json.loads(_http_call("GET", f"{self.box_url}/status")[2])
        self.assertEqual(st2["account_count"], 2)

        # 4. Change default to work@company.com
        code, _, raw = _http_call("POST", f"{self.box_url}/default", body={"account": "work@company.com"})
        self.assertEqual(code, 200)
        def_res = json.loads(raw)
        self.assertEqual(def_res["default_account"], "work@company.com")
        self.assertEqual(def_res["state"]["default_account"], "work@company.com")

        # 5. Disconnecting without specifying account fails when >1 accounts exist
        code, _, _ = _http_call("POST", f"{self.box_url}/disconnect", body={})
        self.assertEqual(code, 400)

        # 6. Disconnecting the default revokes ONLY work's token and promotes alice@example.com back to default!
        code, _, raw = _http_call("POST", f"{self.box_url}/disconnect", body={"account": "work@company.com"})
        self.assertEqual(code, 200)
        disc = json.loads(raw)
        self.assertTrue(disc["was_default"])
        self.assertEqual(disc["new_default"], "alice@example.com")
        self.assertEqual(disc["remaining_count"], 1)
        self.assertEqual(len(self.revoke_calls), 1)
        self.assertEqual(self.revoke_calls[0]["token"], "1//work-refresh-1")
        self.assertEqual(disc["state"]["default_account"], "alice@example.com")
        self.assertEqual(disc["state"]["account_count"], 1)

    def test_tools_account_param_unknown_account_error_and_shared_quota(self) -> None:
        self._connect_account("authcode_1")
        self._connect_account("authcode_work")

        # Omitted account uses default (alice@example.com)
        res_def = self.workspace.dispatch_agent_tool("gmail_search_threads", {"query": "inbox"})
        self.assertEqual(res_def["account"], "alice@example.com")
        self.assertEqual(res_def["result"]["auth"], "Bearer ya29.box-access-1")
        self.assertNotIn("account", res_def["result"]["echo"])

        # Explicit account routes to work@company.com with its own token & never forwards `account` to Google
        res_work = self.workspace.dispatch_agent_tool(
            "gmail_search_threads", {"query": "board", "account": "work@company.com"}
        )
        self.assertEqual(res_work["account"], "work@company.com")
        self.assertEqual(res_work["result"]["auth"], "Bearer ya29.work-access-1")
        self.assertNotIn("account", res_work["result"]["echo"])

        # Shared quota counts both accounts together per product
        self.assertGreaterEqual(self.quota_tracker.today()["products"]["gmail"]["requests"], 2)

        # Unknown email fails with a plain message listing all connected accounts (and marking default)
        with self.assertRaises(g_auth.GoogleAuthError) as cm:
            self.workspace.dispatch_agent_tool("gmail_search_threads", {"query": "x", "account": "nope@nowhere.com"})
        msg = str(cm.exception)
        self.assertIn("nope@nowhere.com", msg)
        self.assertIn("alice@example.com (default)", msg)
        self.assertIn("work@company.com", msg)

        # One account breaking does NOT break the other; google_status lists both accounts and states
        self.revoked_refresh_tokens.add("1//work-refresh-1")
        self.now += 4000.0
        with self.assertRaises(g_auth.GoogleReconnectRequired):
            self.workspace.dispatch_agent_tool("gmail_search_threads", {"query": "x", "account": "work@company.com"})

        # Default account still works (refreshes cleanly)!
        res_still_ok = self.workspace.dispatch_agent_tool("gmail_search_threads", {"query": "still-good"})
        self.assertEqual(res_still_ok["result"]["auth"], "Bearer ya29.box-access-2")

        status_res = self.workspace.dispatch_agent_tool("google_status", {})
        self.assertEqual(status_res["default_account"], "alice@example.com")
        by_email = {a["email"]: a for a in status_res["accounts"]}
        self.assertEqual(by_email["alice@example.com"]["status"], "connected")
        self.assertEqual(by_email["work@company.com"]["status"], "needs_reconnect")
        self.assertTrue(status_res["connection"]["any_needs_reconnect"])

    def test_approvals_record_and_execute_as_target_account_and_selective_disconnect(self) -> None:
        self._connect_account("authcode_1")
        self._connect_account("authcode_work")

        # Propose an email send on the NON-default work account, and a Drive share on the default alice account
        self.upstream_calls.clear()
        prop_work = self.workspace.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "client@acme.com", "subject": "Proposal", "body": "Attached.", "account": "work@company.com"},
            agent="clay",
        )
        self.assertEqual(prop_work["account"], "work@company.com")
        self.assertEqual(prop_work["action"]["account"], "work@company.com")
        # Draft pre-creation used work's token!
        draft_calls = [c for c in self.upstream_calls if c["body"].get("method") == "tools/call" and c["body"]["params"]["name"] == "create_draft"]
        self.assertEqual(draft_calls[-1]["headers"]["Authorization"], "Bearer ya29.work-access-1")

        prop_alice = self.workspace.dispatch_agent_tool(
            "drive_propose_share",
            {"file_id": "file_1", "file_name": "Notes.md", "email": "friend@example.com", "role": "reader"},
            agent="iris",
        )
        self.assertEqual(prop_alice["action"]["account"], "alice@example.com")

        # Approve work's email -> MUST execute with work's token (NOT default alice's token)!
        self.upstream_calls.clear()
        code, _, raw = _http_call(
            "POST",
            f"{self.box_url}/actions/{prop_work['action']['id']}/approve",
            headers=OWNER_BROWSER_HEADERS,
            body={},
        )
        self.assertEqual(code, 200)
        ans = json.loads(raw)
        self.assertEqual(ans["account"], "work@company.com")
        send_calls = [c for c in self.upstream_calls if c["body"].get("method") == "tools/call" and c["body"]["params"]["name"] == "send_message"]
        self.assertEqual(send_calls[-1]["headers"]["Authorization"], "Bearer ya29.work-access-1")

        # Queue another work action, then disconnect alice -> work's pending action MUST survive!
        prop_work_2 = self.workspace.dispatch_agent_tool(
            "calendar_propose_rsvp",
            {"event_id": "ev_9", "event_summary": "Board sync", "response": "accepted", "account": "work@company.com"},
            agent="clay",
        )
        code, _, raw = _http_call("POST", f"{self.box_url}/disconnect", body={"account": "alice@example.com"})
        self.assertEqual(code, 200)
        remaining_pending = json.loads(raw)["state"]["pending_actions"]
        self.assertEqual([a["id"] for a in remaining_pending], [prop_work_2["action"]["id"]])

    def test_google_403_jsonrpc_error_parsing_precedence_and_service_health_probe(self) -> None:
        # 1. Real live Google 403 JSON-RPC `result` body with `isError: true` + `content[0].text`
        real_403_body = json.dumps(
            {
                "id": 2,
                "jsonrpc": "2.0",
                "result": {
                    "content": [
                        {
                            "text": (
                                "Gmail MCP API has not been used in project 123456789012 before or it is disabled. "
                                "Enable it by visiting https://console.developers.google.com/apis/api/gmailmcp.googleapis.com/overview?project=123456789012 "
                                "then retry. If you enabled this API recently, wait a few minutes for the action to propagate to our systems and retry."
                            ),
                            "type": "text",
                        }
                    ],
                    "isError": True,
                },
            }
        )
        parsed = g_ws._parse_google_http_error("gmail", 403, real_403_body)
        self.assertEqual(parsed["kind"], "api_disabled")
        self.assertEqual(parsed["api_name"], "Gmail MCP API")
        self.assertEqual(
            parsed["enable_url"],
            "https://console.developers.google.com/apis/api/gmailmcp.googleapis.com/overview?project=123456789012",
        )
        self.assertIn(parsed["enable_url"], parsed["message"])
        self.assertIn("Gmail MCP API", parsed["message"])

        # 2. Fix for and/or precedence slip: non-403 containing "disabled" must NOT claim Google Cloud API is disabled!
        non_403_body = json.dumps({"error": {"message": "User filter rule is disabled for this mailbox."}})
        parsed_400 = g_ws._parse_google_http_error("gmail", 400, non_403_body)
        self.assertEqual(parsed_400["kind"], "http_error")
        self.assertNotIn("Google Cloud project", parsed_400["message"])
        self.assertIn("HTTP 400", parsed_400["message"])

        # 3. Live tool call + Settings `/status?check=1` probe surface per-service disabled status with enable URLs
        self._connect_alice()
        self.disabled_mcp_products.update({"gmail", "calendar", "drive"})

        # Tool call returns real error + full enable link
        with self.assertRaises(g_ws.GoogleToolError) as cm:
            self.workspace.dispatch_agent_tool("gmail_list_labels", {})
        self.assertEqual(cm.exception.code, "api_disabled")
        self.assertIn("gmailmcp.googleapis.com/overview?project=123456789012", str(cm.exception))

        # Status probe checks all 4 services (zero quota inflation) -> Gmail/Calendar/Drive disabled, Contacts ok!
        before_q = self.quota_tracker.today()["total_requests"]
        code, _, raw = _http_call("GET", f"{self.box_url}/status?check=force")
        self.assertEqual(code, 200)
        st = json.loads(raw)
        self.assertEqual(self.quota_tracker.today()["total_requests"], before_q)
        self.assertTrue(st["any_service_issues"])
        svcs = {s["id"]: s for s in st["accounts"][0]["services"]}
        self.assertEqual(svcs["contacts"]["status"], "ok")
        for sid, host in (("gmail", "gmailmcp.googleapis.com"), ("calendar", "calendarmcp.googleapis.com"), ("drive", "drivemcp.googleapis.com")):
            self.assertEqual(svcs[sid]["status"], "disabled")
            self.assertIn(host, svcs[sid]["enable_url"])

    def test_mcp_all_tools_accept_account_and_prompt_under_2000_chars(self) -> None:
        prompt_text = (GOOGLE_PLUGIN_DIR / "prompt.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(prompt_text), 2000, f"prompt.md is {len(prompt_text)} chars (Loam cap is 2000)")
        sys.path.insert(0, str(GOOGLE_PLUGIN_DIR / "tools"))
        import google_mcp  # noqa: E402

        for t in google_mcp.TOOLS:
            props = t["inputSchema"]["properties"]
            self.assertIn("account", props, f"Tool {t['name']} missing optional account param")
            self.assertEqual(props["account"]["type"], "string")
            self.assertLessEqual(len(t["description"]), 130, f"Tool {t['name']} description too long ({len(t['description'])})")
            if t["name"] == "calendar_list_events":
                self.assertNotIn("single_events", props)
                self.assertNotIn("singleEvents", props)
            if t["name"] not in (
                "google_status",
                "google_list_pending_actions",
                "google_cancel_pending_action",
                "gmail_propose_send",
                "calendar_propose_rsvp",
                "calendar_propose_invite",
                "drive_propose_share",
                "contacts_create",
                "contacts_update",
            ):
                self.assertIn("retry", t["description"].lower(), f"Tool {t['name']} should note retry after owner OK")


def _make_input_required_result(
    *,
    message: str,
    question: str = "Allow Loam to use this tool?",
    enum_vals: list[str] | None = None,
    enum_names: list[str] | None = None,
    request_state: str = '{"elicitationId":"e1","requestBinding":"b1"}',
    use_one_of: bool = False,
) -> dict[str, Any]:
    vals = enum_vals or ["ALLOW_ONCE", "ALLOW_RESOURCE_ALWAYS", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"]
    names = enum_names or ["Allow once", "Always allow for this email", "Always allow this tool", "Don't allow"]
    prop: dict[str, Any] = {"type": "string", "title": question}
    if use_one_of:
        prop["oneOf"] = [{"const": v, "title": n} for v, n in zip(vals, names)]
    else:
        prop["enum"] = vals
        prop["enumNames"] = names
    return {
        "resultType": "input_required",
        "_meta": {"isConfirmation": True, "title": "Use this data?"},
        "content": [],
        "inputRequests": {
            "approval_choice": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": message,
                    "requestedSchema": {
                        "type": "object",
                        "required": ["approval_choice"],
                        "properties": {"approval_choice": prop},
                    },
                },
            }
        },
        "requestState": request_state,
    }


class TestGoogleElicitationAndSchemas(unittest.TestCase):
    """Tests for MCP 2026-07-28 headers/_meta, elicitation hold/replay/cache/expiry, Gmail setup, schema audit, and google.workspace seam."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.pdir = self.root / "priv"
        self.pdir.mkdir()
        self.now = 1_800_100_000.0
        (self.pdir / "tokens.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "default_account": "sub_1",
                    "next_order": 2,
                    "accounts": {
                        "sub_1": {
                            "sub": "sub_1",
                            "email": "alex@example.com",
                            "name": "Alex",
                            "status": "connected",
                            "mode": "hosted_relay",
                            "access_token": "ya29.test-1",
                            "refresh_token": "1//ref-1",
                            "expires_at": self.now + 3600,
                            "scope": "openid email https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/calendar https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/contacts",
                            "services": ["gmail", "calendar", "drive", "contacts"],
                            "gmail_read_tools": [],
                            "added_order": 1,
                            "connected_at": "2026-12-03T00:00:00Z",
                            "updated_at": "2026-12-03T00:00:00Z",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        self.notifications: list[tuple[str, str]] = []
        self.notify_ev = threading.Event()

        def _notifier(summary: str, by: str) -> None:
            self.notifications.append((summary, by))
            self.notify_ev.set()

        self.auth = g_auth.GoogleAuthManager(self.pdir, clock=lambda: self.now)
        self.quota = g_quota.QuotaTracker(self.pdir, clock=lambda: self.now, debounce_s=0.0)
        self.actions = g_actions.HeldActionStore(self.pdir, clock=lambda: self.now, notifier=_notifier)
        self.calls: list[dict[str, Any]] = []
        self.handler_fn: Any = None

        def _raw_http(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float = 30.0):
            parsed = json.loads(body.decode("utf-8")) if body else {}
            self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": parsed})
            if self.handler_fn is not None:
                return self.handler_fn(method, url, headers, parsed)
            raise AssertionError(f"Unexpected HTTP call: {method} {url}")

        self.ws = g_ws.GoogleWorkspaceService(
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            http_raw_fn=_raw_http,
            clock=lambda: self.now,
        )
        self.srv = g_main.make_google_server(
            "127.0.0.1",
            0,
            private_dir=self.pdir,
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            workspace=self.ws,
        )
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._tmp.cleanup()

    def _assert_2026_headers_and_meta(self, call: dict[str, Any], method: str, tool_name: str | None = None) -> None:
        hdrs = call["headers"]
        self.assertEqual(hdrs.get("MCP-Protocol-Version"), "2026-07-28")
        self.assertEqual(hdrs.get("Mcp-Method"), method)
        if tool_name is not None:
            self.assertEqual(hdrs.get("Mcp-Name"), tool_name)
        else:
            self.assertNotIn("Mcp-Name", hdrs)
        meta = call["body"]["params"]["_meta"]
        self.assertEqual(meta["io.modelcontextprotocol/protocolVersion"], "2026-07-28")
        self.assertEqual(meta["io.modelcontextprotocol/clientCapabilities"], {"elicitation": {"form": {}}})
        self.assertEqual(meta["io.modelcontextprotocol/clientInfo"]["name"], "Loam")

    def test_protocol_headers_meta_sse_elicitation_replay_cache_and_dedupe(self) -> None:
        def handler(method, url, headers, body):
            rid = body.get("id")
            m = body.get("method")
            if m == "initialize":
                self.fail("Stateless MCP 2026-07-28 must not send initialize on tools/list")
            if m == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "tools": [
                            {
                                "name": "get_thread",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "threadId": {"type": "string"},
                                        "messageFormat": {"type": "string"},
                                    },
                                },
                            }
                        ]
                    },
                }).encode()
            if m == "tools/call":
                params = body["params"]
                if "inputResponses" not in params:
                    res = _make_input_required_result(
                        message='This agent needs permission to read **"Quarterly Update"**.',
                        question="Allow Loam to use get_thread for this email?",
                        request_state='{"elicitationId":"el_1","requestBinding":"rb_secret_1"}',
                    )
                    sse = f"event: message\ndata: {json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': res})}\n\n".encode()
                    return 200, {"content-type": "text/event-stream"}, sse
                # Verify top-level requestState & inputResponses (NOT inside _meta) and unmodified arguments!
                self.assertEqual(params["requestState"], '{"elicitationId":"el_1","requestBinding":"rb_secret_1"}')
                self.assertNotIn("requestState", params["_meta"])
                self.assertNotIn("inputResponses", params["_meta"])
                self.assertEqual(params["arguments"], {"threadId": "th_42", "messageFormat": "METADATA_ONLY"})
                choice = params["inputResponses"]["approval_choice"]["content"]["approval_choice"]
                self.assertEqual(choice, "ALLOW_ONCE")
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "resultType": "complete",
                        "structuredContent": {"id": "th_42", "messages": [{"subject": "Quarterly Update", "sender": "bob@ext.com"}]},
                    },
                }).encode()
            raise AssertionError(m)

        self.handler_fn = handler

        # 1. Agent calls gmail_get_thread -> returns at once with plain sentence + holds confirmation + pushes notification
        resp = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_42", "format": "metadata"}, agent="Clay")
        self.assertTrue(resp["ok"])
        self.assertTrue(resp["needs_confirmation"])
        self.assertTrue(resp["held"])
        self.assertIn("Settings › Connections › Google", resp["message"])
        self.assertNotIn("rb_secret_1", json.dumps(resp))
        self.assertTrue(self.notify_ev.wait(timeout=2.0))
        self.assertEqual(len(self.notifications), 1)
        aid = resp["action_id"]

        # Verify headers & _meta on both tools/list and tools/call
        self._assert_2026_headers_and_meta(self.calls[0], "tools/list", None)
        self._assert_2026_headers_and_meta(self.calls[1], "tools/call", "get_thread")

        # 2. Repeated identical call deduplicates existing card without firing a second push notification
        resp_dup = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_42", "format": "metadata"}, agent="Clay")
        self.assertEqual(resp_dup["action_id"], aid)
        self.assertEqual(len(self.actions.list_pending()), 1)
        self.assertEqual(len(self.notifications), 1)

        # 3. /status exposes Google's exact message & choices, NEVER requestState!
        code, _, raw = _http_call("GET", f"{self.base}/status")
        self.assertEqual(code, 200)
        self.assertNotIn("rb_secret_1", raw)
        st = json.loads(raw)
        card = st["pending_actions"][0]
        self.assertEqual(card["kind"], "google_confirmation")
        self.assertEqual(card["summary"], "Read an email thread")
        self.assertEqual(card["requested_by"], "Clay")
        self.assertEqual([o["value"] for o in card["details"]["options"]], ["ALLOW_ONCE", "ALLOW_RESOURCE_ALWAYS", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"])

        # 4. Reject missing owner header (403) and unoffered choice (400)
        code, _, _ = _http_call("POST", f"{self.base}/actions/{aid}/approve", body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 403)
        code, _, _ = _http_call("POST", f"{self.base}/actions/{aid}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_AUDIENCE_ALWAYS"})
        self.assertEqual(code, 400)

        # 5. Owner picks ALLOW_ONCE -> replays identical call & caches result for retry
        code, _, raw = _http_call("POST", f"{self.base}/actions/{aid}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 200)
        ans = json.loads(raw)
        self.assertTrue(ans["executed"])
        self.assertTrue(ans["cached"])
        self.assertEqual(ans["state"]["pending_count"], 0)
        self._assert_2026_headers_and_meta(self.calls[-1], "tools/call", "get_thread")

        # 6. Agent retries identical call -> served from brief replay cache WITHOUT hitting Google again!
        calls_before = len(self.calls)
        retry = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_42", "format": "metadata"}, agent="Clay")
        self.assertEqual(len(self.calls), calls_before)
        self.assertTrue(retry["ok"])
        self.assertTrue(retry.get("from_confirmation_cache"))
        self.assertEqual(retry["result"]["id"], "th_42")

        # 7. A subsequent third call consumes nothing (cache popped) and hits Google fresh
        third = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_42", "format": "metadata"}, agent="Clay")
        self.assertGreater(len(self.calls), calls_before)
        self.assertTrue(third["needs_confirmation"])

    def test_deny_once_dismiss_decline_and_expired_request_state_reprompt(self) -> None:
        mode = {"state": "once_only", "round": 0}
        seen_responses: list[dict[str, Any]] = []

        def handler(method, url, headers, body):
            rid = body.get("id")
            if body.get("method") == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "trash_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}}}}]},
                }).encode()
            params = body["params"]
            if "inputResponses" in params:
                seen_responses.append(params["inputResponses"])
                choice_obj = params["inputResponses"]["approval_choice"]
                if choice_obj.get("action") == "decline" or (choice_obj.get("content") or {}).get("approval_choice") == "DENY_ONCE":
                    return 200, {"content-type": "application/json"}, json.dumps({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "resultType": "complete",
                            "isError": True,
                            "content": [{"type": "text", "text": "Action canceled. The user declined the confirmation request."}],
                            "_meta": {"google.com/error": {"code": 400, "status": "FAILED_PRECONDITION", "details": [{"reason": "UserDeniedAction"}]}},
                        },
                    }).encode()
                if mode["state"] == "expired_error" and params.get("requestState") == "rs_stale":
                    return 200, {"content-type": "application/json"}, json.dumps({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "resultType": "complete",
                            "isError": True,
                            "content": [{"type": "text", "text": "requestState expired; retry without inputResponses."}],
                            "_meta": {"google.com/error": {"code": 400, "status": "FAILED_PRECONDITION", "message": "requestState expired"}},
                        },
                    }).encode()
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"trashed": True}},
                }).encode()
            mode["round"] += 1
            rs = "rs_stale" if (mode["state"] == "expired_error" and mode["round"] == 1) else f"rs_fresh_{mode['round']}"
            return 200, {"content-type": "application/json"}, json.dumps({
                "jsonrpc": "2.0",
                "id": rid,
                "result": _make_input_required_result(
                    message="Move this thread to Trash?",
                    enum_vals=["ALLOW_ONCE", "DENY_ONCE"],
                    enum_names=["Allow once", "Don't allow"],
                    request_state=rs,
                    use_one_of=True,
                ),
            }).encode()

        self.handler_fn = handler

        # DENY_ONCE sends action: accept + DENY_ONCE and handles UserDeniedAction cleanly
        r1 = self.ws.dispatch_agent_tool("gmail_trash", {"thread_id": "t_1"})
        self.assertFalse(r1["action"]["details"]["has_always_choice"])
        code, _, raw = _http_call("POST", f"{self.base}/actions/{r1['action_id']}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "DENY_ONCE"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["denied"])
        self.assertEqual(seen_responses[-1], {"approval_choice": {"action": "accept", "content": {"approval_choice": "DENY_ONCE"}}})

        # Dismiss sends action: decline (without content!)
        r2 = self.ws.dispatch_agent_tool("gmail_trash", {"thread_id": "t_2"})
        code, _, raw = _http_call("POST", f"{self.base}/actions/{r2['action_id']}/dismiss", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertEqual(seen_responses[-1], {"approval_choice": {"action": "decline"}})

        # Expired requestState re-asks Google cleanly and updates the card in place with fresh requestState
        mode["state"] = "expired_error"
        mode["round"] = 0
        r3 = self.ws.dispatch_agent_tool("gmail_trash", {"thread_id": "t_3"})
        aid = r3["action_id"]
        code, _, raw = _http_call("POST", f"{self.base}/actions/{aid}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 200)
        ans = json.loads(raw)
        self.assertTrue(ans["reprompted"])
        self.assertFalse(ans["executed"])
        self.assertEqual(ans["state"]["pending_count"], 1)
        # Approving the refreshed card succeeds!
        code, _, raw = _http_call("POST", f"{self.base}/actions/{aid}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["executed"])

    def test_gmail_read_setup_two_steps_no_always_and_reprompt_reset(self) -> None:
        state = {"allowed": set(), "no_always": False, "empty": False, "unavailable": False}

        def handler(method, url, headers, body):
            rid = body.get("id")
            if body.get("method") == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "tools": [
                            {"name": "search_threads", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}, "view": {"type": "string"}, "query": {"type": "string"}}}},
                            {"name": "get_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                        ]
                    },
                }).encode()
            params = body["params"]
            tname = params["name"]
            args = params["arguments"]
            if state["unavailable"]:
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "The service is currently unavailable."}]},
                }).encode()
            if tname == "search_threads" and args.get("view") == "THREAD_VIEW_IDS_ONLY":
                threads = [] if state["empty"] else [{"id": "th_99"}]
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"threads": threads}}}).encode()
            if "inputResponses" in params:
                ch = params["inputResponses"]["approval_choice"]["content"]["approval_choice"]
                if ch == "ALLOW_TOOL_ALWAYS":
                    state["allowed"].add(tname)
                payload = {"threads": [{"id": "th_99"}]} if tname == "search_threads" else {"id": "th_99", "messages": [{"subject": "Hi", "sender": "a@b.com"}]}
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": payload}}).encode()
            if tname in state["allowed"]:
                payload = {"threads": [] if state["empty"] else [{"id": "th_99"}]} if tname == "search_threads" else {"id": "th_99", "messages": [{"subject": "Hi", "sender": "a@b.com"}]}
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": payload}}).encode()
            vals = ["ALLOW_ONCE", "DENY_ONCE"] if state["no_always"] else ["ALLOW_ONCE", "ALLOW_RESOURCE_ALWAYS", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"]
            names = ["Allow once", "Don't allow"] if state["no_always"] else ["Allow once", "Always allow for this email", "Always allow this tool", "Don't allow"]
            return 200, {"content-type": "application/json"}, json.dumps({
                "jsonrpc": "2.0", "id": rid, "result": _make_input_required_result(message=f"Allow {tname}?", enum_vals=vals, enum_names=names, request_state=f"rs_{tname}"),
            }).encode()

        self.handler_fn = handler

        # Transient service unavailable maps to 503 service_unavailable
        state["unavailable"] = True
        code, _, raw = _http_call("POST", f"{self.base}/gmail/setup-read", headers={"X-Loam-Google-Confirm": "owner"}, body={})
        self.assertEqual(code, 503)
        self.assertEqual(json.loads(raw)["code"], "service_unavailable")
        state["unavailable"] = False

        # No-always policy says so plainly and does NOT fire a push notification (owner-initiated)
        state["no_always"] = True
        code, _, raw = _http_call("POST", f"{self.base}/gmail/setup-read", headers={"X-Loam-Google-Confirm": "owner"}, body={})
        self.assertEqual(code, 200)
        d = json.loads(raw)
        self.assertEqual(d["status"], "input_required")
        self.assertFalse(d["has_always_tool_choice"])
        self.assertIn("Always allow this tool", d["message"])
        self.assertEqual(len(self.notifications), 0)
        self.actions.clear_all()
        state["no_always"] = False

        # Full 2-step flow: search_threads -> ALLOW_TOOL_ALWAYS -> get_thread -> ALLOW_TOOL_ALWAYS -> gmail_read_ready!
        code, _, raw = _http_call("POST", f"{self.base}/gmail/setup-read", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        s1 = json.loads(raw)
        self.assertEqual(s1["step"], "search_threads")
        self.assertTrue(s1["has_always_tool_choice"])
        code, _, _ = _http_call("POST", f"{self.base}/actions/{s1['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_TOOL_ALWAYS"})
        self.assertEqual(code, 200)

        code, _, raw = _http_call("POST", f"{self.base}/gmail/setup-read", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        s2 = json.loads(raw)
        self.assertEqual(s2["step"], "get_thread")
        code, _, raw = _http_call("POST", f"{self.base}/actions/{s2['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_TOOL_ALWAYS"})
        self.assertEqual(code, 200)
        st = json.loads(raw)["state"]
        self.assertTrue(st["accounts"][0]["gmail_read_ready"])

        # If Google later re-prompts (e.g. user revoked rule in Google), gmail_read_ready resets to False!
        state["allowed"].clear()
        re_p = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_99"})
        self.assertTrue(re_p["needs_confirmation"])
        self.assertFalse(self.auth.status()["accounts"][0]["gmail_read_ready"])

    def test_live_schema_audit_mappings_and_service_seam(self) -> None:
        live_tools = {
            "gmail": [
                {"name": "search_threads", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}, "pageToken": {"type": "string"}, "includeTrash": {"type": "boolean"}, "view": {"type": "string"}}}},
                {"name": "get_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                {"name": "create_label", "inputSchema": {"type": "object", "properties": {"displayName": {"type": "string"}}}},
                {"name": "label_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "labelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "unlabel_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "labelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "update_message_labels", "inputSchema": {"type": "object", "properties": {"messageId": {"type": "string"}, "addLabelIds": {"type": "array", "items": {"type": "string"}}, "removeLabelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "create_draft", "inputSchema": {"type": "object", "properties": {"to": {"type": "array", "items": {"type": "string"}}, "subject": {"type": "string"}, "body": {"type": "string"}, "replyToMessageId": {"type": "string"}}}},
            ],
            "calendar": [
                {"name": "list_events", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}, "fullText": {"type": "string"}, "pageSize": {"type": "integer"}, "pageToken": {"type": "string"}, "timeZone": {"type": "string"}}}},
                {"name": "search_events", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}, "pageToken": {"type": "string"}}}},
                {"name": "suggest_time", "inputSchema": {"type": "object", "properties": {"attendeeEmails": {"type": "array", "items": {"type": "string"}}, "durationMinutes": {"type": "integer"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}, "timeZone": {"type": "string"}}}},
                {"name": "create_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "summary": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}, "attendees": {"type": "array", "items": {"$ref": "#/$defs/Attendee"}}}}},
                {"name": "respond_to_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "eventId": {"type": "string"}, "responseStatus": {"type": "string"}, "responseComment": {"type": "string"}}}},
            ],
            "drive": [
                {"name": "update_file", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "title": {"type": "string"}, "description": {"type": "string"}}}},
                {"name": "upload_file_revision", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "textContent": {"type": "string"}, "contentMimeType": {"type": "string"}}}},
            ],
        }
        people_mode = {"prompt_get_thread": False, "omitted": False}
        tool_calls: list[tuple[str, dict[str, Any]]] = []

        def handler(method, url, headers, body):
            rid = body.get("id")
            prod = "gmail" if "gmailmcp" in url else ("calendar" if "calendarmcp" in url else "drive")
            if body.get("method") == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": live_tools[prod]}}).encode()
            params = body["params"]
            tname = params["name"]
            targs = params["arguments"]
            # Enforce strict protobuf-style rejection of any unknown parameter name!
            schema_props = next(t["inputSchema"]["properties"] for t in live_tools[prod] if t["name"] == tname)
            unknown = set(targs.keys()) - set(schema_props.keys())
            if unknown:
                return 400, {"content-type": "application/json"}, json.dumps({"error": {"message": f"Unknown name {sorted(unknown)[0]!r}"}}).encode()
            tool_calls.append((tname, targs))

            if tname == "search_threads" and people_mode["omitted"]:
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"threads": [], "omittedContent": [{"reason": "DATA_PROTECTION_POLICY"}]}}}).encode()
            if tname == "search_threads":
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"threads": [{"id": "th_p1"}]}}}).encode()
            if tname == "get_thread":
                if people_mode["prompt_get_thread"] and "inputResponses" not in params:
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": _make_input_required_result(message="Read thread?", request_state="rs_p1")}).encode()
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "resultType": "complete",
                        "structuredContent": {
                            "id": "th_p1",
                            "messages": [
                                {"sender": "shaun@example.com", "subject": "Coffee Friday?", "date": "2026-12-03T18:00:00Z", "internalDate": "1796320800000", "plaintextBody": "SECRET BODY MUST NOT LEAK"}
                            ],
                        },
                    },
                }).encode()
            return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"ok": True, "echo": targs}}}).encode()

        self.handler_fn = handler

        # Calendar: single_events stripped; search_events omits calendarId; time-filtered search routes to list_events fullText
        self.ws.dispatch_agent_tool("calendar_list_events", {"time_min": "2026-12-03T00:00:00Z", "single_events": True})
        self.assertEqual(tool_calls[-1], ("list_events", {"calendarId": "primary", "startTime": "2026-12-03T00:00:00Z", "pageSize": 20}))
        self.ws.dispatch_agent_tool("calendar_search_events", {"query": "dentist"})
        self.assertEqual(tool_calls[-1], ("search_events", {"query": "dentist", "pageSize": 20}))
        self.ws.dispatch_agent_tool("calendar_search_events", {"query": "dentist", "time_min": "2026-12-03T00:00:00Z"})
        self.assertEqual(tool_calls[-1][0], "list_events")
        self.assertEqual(tool_calls[-1][1]["fullText"], "dentist")
        self.ws.dispatch_agent_tool("calendar_suggest_time", {"attendees": ["a@b.com"], "duration_minutes": 30, "time_min": "2026-12-03T09:00:00Z", "time_max": "2026-12-03T17:00:00Z"})
        self.assertEqual(tool_calls[-1][1]["attendeeEmails"], ["a@b.com"])
        # External attendee variants (attendeeEmails / addedAttendees) are blocked!
        with self.assertRaises(g_ws.GoogleToolError) as cm:
            self.ws.dispatch_agent_tool("calendar_create_event", {"summary": "Sync", "start": "2026-12-03T10:00:00", "end": "2026-12-03T11:00:00", "attendeeEmails": ["ext@b.com"]})
        self.assertEqual(cm.exception.code, "approval_required")

        # Gmail: include_spam_trash -> includeTrash, name -> displayName, archive -> unlabel_thread, modify_labels -> split/update, delete_label -> honest 501
        self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "hi", "include_spam_trash": True})
        search_call = next(args for name, args in reversed(tool_calls) if name == "search_threads")
        self.assertEqual(search_call["includeTrash"], True)
        self.ws.dispatch_agent_tool("gmail_create_label", {"name": "Receipts"})
        self.assertEqual(tool_calls[-1], ("create_label", {"displayName": "Receipts"}))
        self.ws.dispatch_agent_tool("gmail_archive", {"thread_id": "th_1"})
        self.assertEqual(tool_calls[-1], ("unlabel_thread", {"threadId": "th_1", "labelIds": ["INBOX"]}))
        self.ws.dispatch_agent_tool("gmail_modify_labels", {"thread_id": "th_1", "add_labels": ["L1"], "remove_labels": ["INBOX"]})
        self.assertEqual(tool_calls[-2], ("label_thread", {"threadId": "th_1", "labelIds": ["L1"]}))
        self.assertEqual(tool_calls[-1], ("unlabel_thread", {"threadId": "th_1", "labelIds": ["INBOX"]}))
        self.ws.dispatch_agent_tool("gmail_modify_labels", {"message_id": "m_1", "add_labels": ["L1"], "remove_labels": ["INBOX"]})
        self.assertEqual(tool_calls[-1], ("update_message_labels", {"messageId": "m_1", "addLabelIds": ["L1"], "removeLabelIds": ["INBOX"]}))
        with self.assertRaises(g_ws.GoogleToolError) as cm:
            self.ws.dispatch_agent_tool("gmail_delete_label", {"label_id": "L1"})
        self.assertEqual(cm.exception.status, 501)

        # Drive: update_file with content routes to upload_file_revision + metadata update_file
        self.ws.dispatch_agent_tool("drive_update_file", {"file_id": "f_1", "name": "Doc.md", "content": "hello", "mime_type": "text/markdown"})
        self.assertEqual(tool_calls[-2], ("upload_file_revision", {"fileId": "f_1", "textContent": "hello", "contentMimeType": "text/markdown"}))
        self.assertEqual(tool_calls[-1], ("update_file", {"fileId": "f_1", "title": "Doc.md"}))

        # google.workspace v1 service seam: loopback-only guard + read-only guard + MCP elicitation
        code, _, _ = _http_call("GET", f"{self.base}/service/status", headers={"X-Forwarded-Prefix": "/x/google"})
        self.assertEqual(code, 403)
        code, _, _ = _http_call("POST", f"{self.base}/service/call", headers={"Origin": "https://evil.example"}, body={"tool": "google_status"})
        self.assertEqual(code, 403)
        code, _, _ = _http_call("POST", f"{self.base}/service/call", body={"tool": "gmail_trash", "arguments": {"thread_id": "t"}})
        self.assertEqual(code, 403)

        # People gmail_last_exchange needing confirmation reports needs_confirmation (NOT silent no email found!)
        people_mode["prompt_get_thread"] = True
        code, _, raw = _http_call("POST", f"{self.base}/service/call", headers={"X-Loam-Caller": "People"}, body={"tool": "gmail_last_exchange", "arguments": {"emails": ["shaun@example.com"]}})
        self.assertEqual(code, 200)
        p_resp = json.loads(raw)
        self.assertTrue(p_resp["needs_confirmation"])
        self.assertTrue(p_resp["result"]["needs_confirmation"])
        self.assertEqual(p_resp["result"]["status"], "needs_confirmation")
        self.assertIn("Needs your OK", p_resp["result"]["message"])

        # After owner approves ALLOW_ONCE, People retry gets cached metadata (and NEVER body!)
        aid = p_resp["action_id"]
        code, _, _ = _http_call("POST", f"{self.base}/actions/{aid}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 200)
        code, _, raw = _http_call("POST", f"{self.base}/service/call", headers={"X-Loam-Caller": "People"}, body={"tool": "gmail_last_exchange", "arguments": {"emails": ["shaun@example.com"]}})
        self.assertEqual(code, 200)
        self.assertNotIn("SECRET BODY", raw)
        p_ok = json.loads(raw)["result"]
        self.assertTrue(p_ok["found"])
        self.assertEqual(p_ok["subject"], "Coffee Friday?")
        self.assertEqual(p_ok["direction"], "received")
        self.assertEqual(p_ok["internal_date_ms"], 1796320800000)

        # Omitted content without elicitation also reports needs_confirmation
        people_mode["prompt_get_thread"] = False
        people_mode["omitted"] = True
        code, _, raw = _http_call("POST", f"{self.base}/service/call", body={"tool": "gmail_last_exchange", "arguments": {"emails": ["shaun@example.com"]}})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["result"]["needs_confirmation"])

    def test_unified_account_setup_clears_covered_prompts_without_decline(self) -> None:
        state: dict[str, Any] = {
            "allowed": set(),
            "declines": [],
            "force_retry_fail": set(),
        }

        def handler(method, url, headers, body):
            rid = body.get("id")
            prod = "calendar" if "calendarmcp" in url else "gmail"
            if body.get("method") == "tools/list":
                tools = (
                    [
                        {"name": "search_threads", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}, "view": {"type": "string"}, "query": {"type": "string"}}}},
                        {"name": "get_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                        {"name": "trash_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}}}},
                    ]
                    if prod == "gmail"
                    else [
                        {"name": "list_events", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                        {"name": "search_events", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                    ]
                )
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}}).encode()

            params = body["params"]
            tname = params["name"]
            args = params.get("arguments") or {}
            key = (prod, tname)
            if tname == "search_threads" and args.get("view") == "THREAD_VIEW_IDS_ONLY":
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"threads": [{"id": "th_latest"}]}}}).encode()

            def _ok_payload():
                if tname == "search_threads":
                    return {"threads": [{"id": "th_latest"}]}
                if tname == "get_thread":
                    return {"id": args.get("threadId"), "messages": [{"subject": f"Subj {args.get('threadId')}", "sender": "friend@example.com"}]}
                if tname == "trash_thread":
                    return {"trashed": args.get("threadId")}
                return {"events": [{"id": "ev_1", "summary": "Chat"}]}

            if "inputResponses" in params:
                ch_obj = params["inputResponses"]["approval_choice"]
                if ch_obj.get("action") == "decline":
                    state["declines"].append((prod, tname, args))
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "declined"}]}}).encode()
                ch = (ch_obj.get("content") or {}).get("approval_choice")
                if ch == "ALLOW_TOOL_ALWAYS":
                    state["allowed"].add(key)
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": _ok_payload()}}).encode()

            if key in state["allowed"]:
                if args.get("threadId") in state["force_retry_fail"]:
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "temporary glitch"}]}}).encode()
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": _ok_payload()}}).encode()

            if prod == "calendar":
                vals = ["ALLOW_ONCE", "ALLOW_OWNER_ALWAYS", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"]
                names = ["Allow once", "Always allow for this owner", "Always allow this tool", "Don't allow"]
            else:
                vals = ["ALLOW_ONCE", "ALLOW_RESOURCE_ALWAYS", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"]
                names = ["Allow once", "Always allow for this email", "Always allow this tool", "Don't allow"]
            return 200, {"content-type": "application/json"}, json.dumps({
                "jsonrpc": "2.0",
                "id": rid,
                "result": _make_input_required_result(
                    message=f"Allow reading {prod} item?",
                    enum_vals=vals,
                    enum_names=names,
                    request_state=f"rs_{prod}_{tname}",
                ),
            }).encode()

        self.handler_fn = handler

        # Pre-seed open per-item cards: 2 get_thread (one retry succeeds, one fails -> retired locally) + 1 calendar list_events
        state["force_retry_fail"].add("th_fail")
        r_t1 = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_ok", "format": "metadata"}, agent="People")
        r_t2 = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_fail", "format": "metadata"}, agent="Clay")
        r_cal = self.ws.dispatch_agent_tool("calendar_list_events", {"calendar_id": "primary", "max_results": 20}, agent="People")
        self.assertTrue(r_t1["needs_confirmation"] and r_t2["needs_confirmation"] and r_cal["needs_confirmation"])
        self.assertEqual(len(self.actions.list_pending()), 3)

        # Walk all 4 chained steps of POST /account/setup-read
        expected_steps = [
            "gmail:search_threads",
            "gmail:get_thread",
            "calendar:list_events",
            "calendar:search_events",
        ]
        cleared_by_step: dict[str, dict[str, int]] = {}
        for expected in expected_steps:
            code, _, raw = _http_call(
                "POST",
                f"{self.base}/account/setup-read",
                headers={"X-Loam-Google-Confirm": "owner"},
                body={"account": "alex@example.com"},
            )
            self.assertEqual(code, 200)
            s = json.loads(raw)
            self.assertEqual(s["status"], "input_required")
            self.assertEqual(s["step"], expected)
            self.assertNotIn("_", s["action"]["summary"])
            aid = s["action"]["id"]
            code, _, raw = _http_call(
                "POST",
                f"{self.base}/actions/{aid}/approve",
                headers=OWNER_BROWSER_HEADERS,
                body={"choice": "ALLOW_TOOL_ALWAYS"},
            )
            self.assertEqual(code, 200)
            ans = json.loads(raw)
            cleared_by_step[expected] = {
                "cleared": ans["cleared_count"],
                "retried": ans["retried_count"],
                "retired": ans["retired_count"],
            }

        # Step 2 (`gmail:get_thread`) retried th_ok (cached!) and retired th_fail locally
        self.assertEqual(cleared_by_step["gmail:get_thread"], {"cleared": 2, "retried": 1, "retired": 1})
        # Step 3 (`calendar:list_events`) retried People's calendar list_events
        self.assertEqual(cleared_by_step["calendar:list_events"], {"cleared": 1, "retried": 1, "retired": 0})
        # ZERO declines were ever sent to Google!
        self.assertEqual(state["declines"], [])
        self.assertEqual(self.actions.list_pending(), [])

        # Agent retry for th_ok hits the replay cache populated during auto-retry!
        calls_before = len(self.calls)
        cached_res = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_ok", "format": "metadata"}, agent="People")
        self.assertEqual(len(self.calls), calls_before)
        self.assertTrue(cached_res.get("from_confirmation_cache"))
        self.assertEqual(cached_res["result"]["id"], "th_ok")

        # Account status shows both Gmail & Calendar read ready -> read_setup_ready
        acct = self.auth.status()["accounts"][0]
        self.assertTrue(acct["gmail_read_ready"])
        self.assertTrue(acct["calendar_read_ready"])
        self.assertTrue(acct["read_setup_ready"])

        # Final /account/setup-read reports ready immediately
        code, _, raw = _http_call("POST", f"{self.base}/account/setup-read", headers={"X-Loam-Google-Confirm": "owner"}, body={})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["status"], "ready")

        # Mutating tools (`trash_thread`) retire siblings locally on ALLOW_TOOL_ALWAYS (never auto-retry mutations!)
        m1 = self.ws.dispatch_agent_tool("gmail_trash", {"thread_id": "t_m1"}, agent="Clay")
        m2 = self.ws.dispatch_agent_tool("gmail_trash", {"thread_id": "t_m2"}, agent="Clay")
        calls_before_mut = len(self.calls)
        code, _, raw = _http_call(
            "POST",
            f"{self.base}/actions/{m1['action_id']}/approve",
            headers=OWNER_BROWSER_HEADERS,
            body={"choice": "ALLOW_TOOL_ALWAYS"},
        )
        self.assertEqual(code, 200)
        mans = json.loads(raw)
        self.assertEqual(mans["retried_count"], 0)
        self.assertEqual(mans["retired_count"], 1)
        self.assertEqual(len(self.calls) - calls_before_mut, 1)
        self.assertEqual(state["declines"], [])
        self.assertEqual(self.actions.list_pending(), [])

        # People's retry for calendar_list_events gets the auto-retried cached result first!
        cached_cal = self.ws.dispatch_agent_tool("calendar_list_events", {"calendar_id": "primary", "max_results": 20}, agent="People")
        self.assertTrue(cached_cal.get("from_confirmation_cache"))

        # If Google later re-prompts on Calendar list_events (e.g. rule revoked), calendar_read_ready & read_setup_ready reset!
        state["allowed"].discard(("calendar", "list_events"))
        re_cal = self.ws.dispatch_agent_tool("calendar_list_events", {"calendar_id": "primary", "max_results": 20}, agent="People")
        self.assertTrue(re_cal["needs_confirmation"])
        acct_after = self.auth.status()["accounts"][0]
        self.assertTrue(acct_after["gmail_read_ready"])
        self.assertFalse(acct_after["calendar_read_ready"])
        self.assertFalse(acct_after["read_setup_ready"])

    def test_notification_cap_per_account_per_product_and_probe_retire(self) -> None:
        # Seed a second account in the same store
        store = json.loads(self.auth.tokens_path.read_text(encoding="utf-8"))
        store["accounts"]["sub_2"] = {
            **store["accounts"]["sub_1"],
            "sub": "sub_2",
            "email": "second@example.com",
            "name": "Second Account",
            "access_token": "ya29.test-2",
            "refresh_token": "1//test-ref-2",
            "added_order": 2,
        }
        store["next_order"] = 3
        self.auth.tokens_path.write_text(json.dumps(store), encoding="utf-8")

        declines: list[str] = []

        def handler(method, url, headers, body):
            rid = body.get("id")
            prod = "calendar" if "calendarmcp" in url else "gmail"
            if body.get("method") == "tools/list":
                tools = [
                    {"name": "search_threads", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                    {"name": "get_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                    {"name": "list_events", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                    {"name": "search_events", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                ]
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}}).encode()
            params = body["params"]
            if "inputResponses" in params:
                if params["inputResponses"]["approval_choice"].get("action") == "decline":
                    declines.append(params["name"])
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"ok": True}}}).encode()
            return 200, {"content-type": "application/json"}, json.dumps({
                "jsonrpc": "2.0",
                "id": rid,
                "result": _make_input_required_result(
                    message=f"Allow {prod}?",
                    enum_vals=["ALLOW_ONCE", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"],
                    enum_names=["Allow once", "Always allow this tool", "Don't allow"],
                    request_state="rs_secret_probe",
                ),
            }).encode()

        self.handler_fn = handler

        # Loopback verification probe creates NO owner-visible card, NO push, and NEVER leaks requestState
        code, _, raw = _http_call(
            "POST",
            f"{self.base}/mcp/call",
            headers={"X-Loam-Google-Probe": "1", "X-Loam-Agent": "verify"},
            body={"tool": "gmail_get_thread", "arguments": {"thread_id": "th_probe"}},
        )
        self.assertEqual(code, 200)
        self.assertNotIn("rs_secret_probe", raw)
        pr = json.loads(raw)
        self.assertTrue(pr["needs_confirmation"])
        self.assertFalse(pr["held"])
        self.assertTrue(pr["probe"])
        self.assertIsNone(pr["action_id"])
        self.assertEqual(self.actions.list_pending(), [])
        self.assertEqual(len(self.notifications), 0)

        # Same for loopback /service/call probe
        code, _, raw = _http_call(
            "POST",
            f"{self.base}/service/call",
            body={"tool": "calendar_list_events", "arguments": {}, "probe": True},
        )
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)["held"])
        self.assertEqual(self.actions.list_pending(), [])

        # 1st Gmail prompt on account 1 -> push #1
        self.notify_ev.clear()
        g1 = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "a"}, agent="Clay")
        self.assertTrue(self.notify_ev.wait(timeout=2.0))
        self.assertEqual(len(self.notifications), 1)
        # Lock-screen safe summary (no query leaked)
        self.assertIn("Gmail", self.notifications[0][0])

        # 2nd Gmail prompt (different tool!) on account 1 while 1st is open -> NO extra push
        self.notify_ev.clear()
        g2 = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_2"}, agent="People")
        self.assertFalse(self.notify_ev.wait(timeout=0.08))
        self.assertEqual(len(self.notifications), 1)

        # Retire g1 locally (g2 STILL open!) -> 3rd Gmail prompt STILL suppressed (at most 1 while open)
        code, _, raw = _http_call("POST", f"{self.base}/actions/{g1['action_id']}/retire", headers={"X-Loam-Google-Confirm": "owner"}, body={})
        self.assertEqual(code, 200)
        self.assertEqual(declines, [])
        self.notify_ev.clear()
        g3 = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_3"}, agent="People")
        self.assertFalse(self.notify_ev.wait(timeout=0.08))
        self.assertEqual(len(self.notifications), 1)

        # 1st Calendar prompt on account 1 -> push #2 (different product!)
        self.notify_ev.clear()
        self.ws.dispatch_agent_tool("calendar_list_events", {}, agent="People")
        self.assertTrue(self.notify_ev.wait(timeout=2.0))
        self.assertEqual(len(self.notifications), 2)
        # 2nd Calendar prompt on account 1 -> suppressed
        self.notify_ev.clear()
        self.ws.dispatch_agent_tool("calendar_search_events", {"query": "x"}, agent="Clay")
        self.assertFalse(self.notify_ev.wait(timeout=0.08))
        self.assertEqual(len(self.notifications), 2)

        # 1st Gmail prompt on account 2 -> push #3 (different account!)
        self.notify_ev.clear()
        self.ws.dispatch_agent_tool("gmail_get_thread", {"account": "second@example.com", "thread_id": "th_s2"}, agent="Clay")
        self.assertTrue(self.notify_ev.wait(timeout=2.0))
        self.assertEqual(len(self.notifications), 3)

        # Agent calling google_cancel_pending_action on a google_confirmation retires locally (never declines!)
        self.ws.dispatch_agent_tool("google_cancel_pending_action", {"action_id": g2["action_id"]}, agent="Clay")
        self.ws.retire_action(g3["action_id"])
        self.assertEqual(declines, [])

        # Now that ALL Gmail prompts on account 1 are cleared, a new one sends push #4!
        self.notify_ev.clear()
        g4 = self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_4"}, agent="People")
        self.assertTrue(self.notify_ev.wait(timeout=2.0))
        self.assertEqual(len(self.notifications), 4)

        # Proxied request without owner header cannot call /retire (403)
        code, _, _ = _http_call(
            "POST",
            f"{self.base}/actions/{g4['action_id']}/retire",
            headers={"X-Forwarded-Prefix": "/x/google"},
            body={},
        )
        self.assertEqual(code, 403)

    def test_full_access_preview_cancel_one_tap_grant_cleanup_logging_and_reprompt(self) -> None:
        prompting_tools = {
            ("gmail", "search_threads"),
            ("gmail", "get_thread"),
            ("gmail", "get_message"),
            ("calendar", "list_calendars"),
            ("calendar", "list_events"),
            ("calendar", "search_events"),
            ("calendar", "get_event"),
            ("calendar", "create_event"),
            ("calendar", "update_event"),
            ("drive", "list_recent_files"),
            ("drive", "search_files"),
            ("drive", "get_file_metadata"),
            ("drive", "get_file_permissions"),
            ("drive", "read_file_content"),
        }
        state: dict[str, Any] = {
            "allowed": set(),
            "no_always": False,
            "expire_first_replay": {("gmail", "search_threads")},
            "replays": [],
            "declines": [],
            "called_tools": [],
            "rest_deletes": [],
            "label_calls": [],
        }

        catalog = {
            "gmail": [
                {"name": "search_threads", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}, "view": {"type": "string"}}}},
                {"name": "get_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                {"name": "get_message", "inputSchema": {"type": "object", "properties": {"messageId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                {"name": "list_labels", "inputSchema": {"type": "object", "properties": {}}},
                {"name": "list_filters", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}}}},
                {"name": "list_drafts", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}}}},
                {"name": "get_draft", "inputSchema": {"type": "object", "properties": {"draftId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                {"name": "create_draft", "inputSchema": {"type": "object", "properties": {"subject": {"type": "string"}, "body": {"type": "string"}}}},
                {"name": "update_draft", "inputSchema": {"type": "object", "properties": {"draftId": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}}},
                {"name": "create_label", "inputSchema": {"type": "object", "properties": {"displayName": {"type": "string"}}}},
                {"name": "create_filter", "inputSchema": {"type": "object", "properties": {"criteria": {"type": "object"}, "action": {"type": "object"}}}},
                {"name": "label_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "labelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "unlabel_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "labelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "label_message", "inputSchema": {"type": "object", "properties": {"messageId": {"type": "string"}, "labelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "unlabel_message", "inputSchema": {"type": "object", "properties": {"messageId": {"type": "string"}, "labelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "update_message_labels", "inputSchema": {"type": "object", "properties": {"messageId": {"type": "string"}, "addLabelIds": {"type": "array", "items": {"type": "string"}}, "removeLabelIds": {"type": "array", "items": {"type": "string"}}}}},
                {"name": "send_message", "inputSchema": {"type": "object", "properties": {}}},
                {"name": "reply", "inputSchema": {"type": "object", "properties": {}}},
                {"name": "forward", "inputSchema": {"type": "object", "properties": {}}},
            ],
            "calendar": [
                {"name": "list_calendars", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}}}},
                {"name": "list_events", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                {"name": "search_events", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                {"name": "get_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "eventId": {"type": "string"}}}},
                {"name": "suggest_time", "inputSchema": {"type": "object", "properties": {"attendeeEmails": {"type": "array", "items": {"type": "string"}}, "startTime": {"type": "string"}, "endTime": {"type": "string"}}}},
                {"name": "create_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "summary": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}}}},
                {"name": "update_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "eventId": {"type": "string"}, "summary": {"type": "string"}}}},
                {"name": "delete_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "eventId": {"type": "string"}}}},
                {"name": "respond_to_event", "inputSchema": {"type": "object", "properties": {}}},
            ],
            "drive": [
                {"name": "list_recent_files", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}}}},
                {"name": "search_files", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                {"name": "get_file_metadata", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}},
                {"name": "get_file_permissions", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}},
                {"name": "read_file_content", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}},
                {"name": "create_file", "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}, "textContent": {"type": "string"}, "contentMimeType": {"type": "string"}, "disableConversionToGoogleType": {"type": "boolean"}}}},
                {"name": "update_file", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "description": {"type": "string"}}}},
                {"name": "upload_file_revision", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "textContent": {"type": "string"}, "contentMimeType": {"type": "string"}}}},
                {"name": "copy_file", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "title": {"type": "string"}}}},
                {"name": "trash_file", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}},
                {"name": "share_file", "inputSchema": {"type": "object", "properties": {}}},
                {"name": "request_access", "inputSchema": {"type": "object", "properties": {}}},
            ],
            "people": [
                {"name": "get_user_profile", "inputSchema": {"type": "object", "properties": {}}},
                {"name": "search_contacts", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "maxResults": {"type": "integer"}}}},
                {"name": "search_directory_people", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
            ],
        }

        def _ok_body(prod: str, tname: str, args: dict[str, Any]) -> dict[str, Any]:
            if tname == "search_threads":
                return {"threads": [{"id": "th_ext_1"}]}
            if tname == "get_thread":
                return {"id": "th_ext_1", "messages": [{"id": "msg_ext_1", "sender": "alice@other.example", "labelIds": ["INBOX", "CATEGORY_PERSONAL"]}]}
            if tname == "get_message":
                return {"id": "msg_ext_1", "subject": "Hello"}
            if tname == "list_drafts":
                return {"drafts": []}
            if tname == "create_draft":
                return {"id": "draft_tmp_1"}
            if tname == "create_label":
                return {"id": "lbl_tmp_1"}
            if tname == "create_filter":
                return {"id": "flt_tmp_1"}
            if tname == "list_calendars":
                return {"calendars": [{"id": "primary"}]}
            if tname in ("list_events", "search_events"):
                return {"events": [{"id": "ev_ext_1", "organizer": {"email": "alex@other.example"}}]}
            if tname == "create_event":
                return {"id": "ev_tmp_2035"}
            if tname in ("list_recent_files", "search_files"):
                return {"files": [{"id": "file_ext_1", "owner": "alex@other.example"}]}
            if tname == "create_file":
                return {"id": "file_tmp_1"}
            if tname == "copy_file":
                return {"id": "file_tmp_copy_1"}
            return {"ok": True}

        def handler(method, url, headers, body):
            if method == "DELETE":
                state["rest_deletes"].append(url)
                return 204, {}, b""
            rid = body.get("id", 1)
            if "gmailmcp" in url:
                prod = "gmail"
            elif "calendarmcp" in url:
                prod = "calendar"
            elif "drivemcp" in url:
                prod = "drive"
            else:
                prod = "people"
            if body.get("method") == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": catalog[prod]}}).encode()
            params = body["params"]
            tname = params["name"]
            args = params.get("arguments") or {}
            key = (prod, tname)
            state["called_tools"].append(key)
            if tname in ("label_thread", "unlabel_thread", "label_message", "unlabel_message", "update_message_labels"):
                state["label_calls"].append((tname, args))
            if tname == "search_directory_people":
                return 403, {"content-type": "application/json"}, json.dumps({"error": {"message": "Request had insufficient authentication scopes."}}).encode()
            if "inputResponses" in params:
                ch_obj = params["inputResponses"]["approval_choice"]
                if ch_obj.get("action") == "decline":
                    state["declines"].append(key)
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "declined"}]}}).encode()
                if key in state["expire_first_replay"]:
                    state["expire_first_replay"].remove(key)
                    return 200, {"content-type": "application/json"}, json.dumps({
                        "jsonrpc": "2.0", "id": rid,
                        "result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": "requestState expired"}]},
                    }).encode()
                ch = (ch_obj.get("content") or {}).get("approval_choice")
                state["replays"].append((prod, tname, ch))
                if ch == "ALLOW_TOOL_ALWAYS":
                    state["allowed"].add(key)
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": _ok_body(prod, tname, args)}}).encode()

            if tname in ("delete_event", "trash_file"):
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0", "id": rid,
                    "result": _make_input_required_result(
                        message=f"Confirm destructive {tname}?",
                        enum_vals=["ALLOW_ONCE", "DENY_ONCE"],
                        enum_names=["Allow once", "Don't allow"],
                        request_state=f"rs_secret_{prod}_{tname}",
                    ),
                }).encode()

            if key in prompting_tools and key not in state["allowed"]:
                if state["no_always"]:
                    vals = ["ALLOW_ONCE", "DENY_ONCE"]
                    names = ["Allow once", "Don't allow"]
                else:
                    vals = ["ALLOW_ONCE", "ALLOW_OWNER_ALWAYS", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"]
                    names = ["Allow once", "Always allow for this owner", "Always allow this tool", "Don't allow"]
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0", "id": rid,
                    "result": _make_input_required_result(
                        message=f'Google asks permission for **"Sample {prod}"**.',
                        enum_vals=vals,
                        enum_names=names,
                        request_state=f"rs_secret_{prod}_{tname}",
                    ),
                }).encode()
            return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": _ok_body(prod, tname, args)}}).encode()

        self.handler_fn = handler

        # 0. Existing 1.2.1 account with only 4 read_setup_tools has read_setup_ready=True but full_access_ready=False
        for prod_k, t_k in (("gmail", "search_threads"), ("gmail", "get_thread"), ("calendar", "list_events"), ("calendar", "search_events")):
            self.auth.set_read_setup_tool("alex@example.com", prod_k, t_k, allowed=True)
        st0 = self.auth.status()["accounts"][0]
        self.assertTrue(st0["read_setup_ready"])
        self.assertFalse(st0["full_access_ready"])
        # Reset so full 14-tool fresh-connect flow runs cleanly
        for prod_k, t_k in (("gmail", "search_threads"), ("gmail", "get_thread"), ("calendar", "list_events"), ("calendar", "search_events")):
            self.auth.set_read_setup_tool("alex@example.com", prod_k, t_k, allowed=False)

        # 1. Endpoints MUST reject missing X-Loam-Google-Confirm: owner header with 403
        for ep in ("/account/full-access/preview", "/account/full-access/grant", "/account/full-access/cancel"):
            code, _, _ = _http_call("POST", f"{self.base}{ep}", body={})
            self.assertEqual(code, 403, f"Expected 403 without owner header on {ep}")

        # 2. Admin policy without ALLOW_TOOL_ALWAYS -> no_always_available, grant NEVER sends ALLOW_ONCE or decline!
        state["no_always"] = True
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/preview", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        self.assertNotIn("rs_secret_", raw)
        pv_no = json.loads(raw)
        self.assertEqual(pv_no["status"], "no_always_available")
        self.assertFalse(pv_no["has_any_always_tool"])
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/grant", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com", "preview_id": pv_no["preview_id"]})
        self.assertEqual(code, 200)
        gr_no = json.loads(raw)
        self.assertEqual(gr_no["status"], "no_always_available")
        self.assertEqual(state["replays"], [])
        self.assertEqual(state["declines"], [])
        self.assertFalse(gr_no["state"]["accounts"][0]["full_access_ready"])
        state["no_always"] = False

        # 3. Preview collects Google's exact round-1 prompts without answering, declining, creating cards, or notifying
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/preview", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        self.assertNotIn("rs_secret_", raw)
        self.assertNotIn("requestState", raw)
        self.assertNotIn("request_state", raw)
        pv = json.loads(raw)
        self.assertEqual(pv["status"], "needs_approval")
        self.assertTrue(pv["has_any_always_tool"])
        self.assertTrue(pv["preview_id"].startswith("fap_"))
        pv_keys = {p["key"] for p in pv["prompts"]}
        self.assertEqual(
            pv_keys,
            {
                "gmail:search_threads",
                "calendar:list_calendars",
                "calendar:list_events",
                "calendar:search_events",
                "calendar:create_event",
                "drive:list_recent_files",
                "drive:search_files",
            },
        )
        fu_keys = {f["key"] for f in pv["follow_ups"]}
        self.assertIn("gmail:get_message", fu_keys)
        self.assertIn("calendar:update_event", fu_keys)
        self.assertIn("drive:read_file_content", fu_keys)
        self.assertEqual(state["replays"], [])
        self.assertEqual(state["declines"], [])
        self.assertEqual(self.actions.list_pending(), [])
        self.assertEqual(len(self.notifications), 0)

        # Cancel discards preview locally with ZERO declines sent to Google
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/cancel", headers={"X-Loam-Google-Confirm": "owner"}, body={"preview_id": pv["preview_id"]})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["removed"], 1)
        self.assertEqual(state["declines"], [])

        # 4. Seed 2 open per-item confirmations, preview again, then ONE-TAP GRANT all 14 prompting tools!
        self.ws.dispatch_agent_tool("gmail_get_thread", {"thread_id": "th_ext_1", "format": "metadata"}, agent="Clay")
        self.ws.dispatch_agent_tool("calendar_list_events", {}, agent="People")
        self.assertEqual(len(self.actions.list_pending()), 2)

        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/preview", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        pv2 = json.loads(raw)
        # Note: open gmail_get_thread card supplies sample_tid so preview even surfaced gmail:get_thread!
        self.assertIn("gmail:get_thread", {p["key"] for p in pv2["prompts"]})

        state["called_tools"].clear()
        state["rest_deletes"].clear()
        code, _, raw = _http_call(
            "POST",
            f"{self.base}/account/full-access/grant",
            headers={"X-Loam-Google-Confirm": "owner"},
            body={"account": "alex@example.com", "preview_id": pv2["preview_id"]},
        )
        self.assertEqual(code, 200)
        self.assertNotIn("rs_secret_", raw)
        self.assertNotIn("requestState", raw)
        gr = json.loads(raw)
        self.assertEqual(gr["status"], "granted")
        granted_set = {g["key"] for g in gr["granted"]}
        self.assertEqual(granted_set, {f"{p}:{t}" for p, t in prompting_tools})
        # Every single replay used ALLOW_TOOL_ALWAYS (never ALLOW_ONCE), zero declines!
        self.assertTrue(all(ch == "ALLOW_TOOL_ALWAYS" for _, _, ch in state["replays"]))
        self.assertEqual(state["declines"], [])
        # Zero speaking-for-owner tools were ever called!
        called_names = {t for _, t in state["called_tools"]}
        self.assertEqual(called_names & g_ws.SPEAKING_FOR_OWNER_TOOLS, set())
        # search_directory_people skipped because directory scope not in token -> Contacts stays healthy!
        self.assertNotIn("search_directory_people", called_names)
        # All 6 dry-run temporary objects were permanently cleaned up via REST DELETE!
        joined_dels = "\n".join(state["rest_deletes"])
        for needle in ("draft_tmp_1", "lbl_tmp_1", "flt_tmp_1", "ev_tmp_2035", "file_tmp_1", "file_tmp_copy_1"):
            self.assertIn(needle, joined_dels, f"Missing REST DELETE cleanup for {needle}")
        # Both open per-item confirmations auto-cleared locally (no decline!)
        self.assertEqual(gr["cleared_count"], 2)
        self.assertEqual(self.actions.list_pending(), [])
        self.assertTrue(gr["state"]["accounts"][0]["full_access_ready"])
        # No-op Gmail label probes ran without modifying any label state
        lbl_names = {n for n, _ in state["label_calls"]}
        self.assertEqual(lbl_names, {"label_thread", "unlabel_thread", "label_message", "unlabel_message", "update_message_labels"})

        # 5. Private 0600 access_grants.json log persisted cleanly without secrets/requestState/email content
        log_path = self.pdir / "access_grants.json"
        self.assertTrue(log_path.is_file())
        self.assertEqual(stat.S_IMODE(log_path.stat().st_mode), 0o600)
        log_raw = log_path.read_text(encoding="utf-8")
        self.assertNotIn("rs_secret_", log_raw)
        self.assertNotIn("ya29.", log_raw)
        self.assertNotIn("Sample gmail", log_raw)
        code, _, raw = _http_call("GET", f"{self.base}/account/full-access/log?account=alex@example.com")
        self.assertEqual(code, 200)
        entries = json.loads(raw)["grants"]
        self.assertGreaterEqual(len(entries), 1)
        self.assertEqual(entries[0]["id"], gr["grant_log_id"])
        self.assertEqual(entries[0]["choice"], "ALLOW_TOOL_ALWAYS")
        self.assertEqual(len(entries[0]["granted"]), 14)

        # 6. Per-call destructive tool prompt (calendar:delete_event) does NOT reset full_access_ready!
        del_r = self.ws.dispatch_agent_tool("calendar_delete_event", {"event_id": "ev_ext_1"}, agent="Clay")
        self.assertTrue(del_r["needs_confirmation"])
        self.assertTrue(self.auth.status()["accounts"][0]["full_access_ready"])
        self.ws.retire_action(del_r["action_id"])

        # 7. Future re-prompt on a granted tool (e.g. after 90-day expiry) DOES reset full_access_ready + notify once!
        state["allowed"].discard(("drive", "read_file_content"))
        self.notify_ev.clear()
        re_r = self.ws.dispatch_agent_tool("drive_read_file", {"file_id": "file_ext_1"}, agent="Clay")
        self.assertTrue(re_r["needs_confirmation"])
        self.assertTrue(self.notify_ev.wait(timeout=2.0))
        self.assertFalse(self.auth.status()["accounts"][0]["full_access_ready"])

        # Answering that per-item prompt with ALLOW_TOOL_ALWAYS restores full_access_ready & logs it!
        code, _, _ = _http_call(
            "POST",
            f"{self.base}/actions/{re_r['action_id']}/approve",
            headers=OWNER_BROWSER_HEADERS,
            body={"choice": "ALLOW_TOOL_ALWAYS"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(self.auth.status()["accounts"][0]["full_access_ready"])
        entries_after = self.auth.list_access_grants(account="alex@example.com")
        self.assertEqual(entries_after[0]["source"], "per_item_confirmation")
        self.assertEqual(entries_after[0]["granted"], ["drive:read_file_content"])

        # 8. Disconnecting the account purges its private grant log!
        self.auth.disconnect(account="alex@example.com")
        self.assertFalse(log_path.exists())

    def _setup_drive_only_full_access_handler(
        self,
        *,
        recent_files: list[dict[str, Any]],
        shared_files: list[dict[str, Any]] | None = None,
        owner_ne_files: list[dict[str, Any]] | None = None,
        read_error_mode: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Install a Drive-focused mock handler covering all 4 products for full-access tests."""
        unreadable_ids = {
            str(f.get("id"))
            for lst in (recent_files, shared_files or [], owner_ne_files or [])
            for f in lst
            if isinstance(f, dict)
            and (
                f.get("trashed") is True
                or (
                    str(f.get("mimeType") or "").strip().lower()
                    and not g_ws.GoogleWorkspaceService._is_drive_mime_readable(str(f.get("mimeType") or ""))
                )
            )
        }
        folder_or_shortcut_ids = {
            str(f.get("id"))
            for lst in (recent_files, shared_files or [], owner_ne_files or [])
            for f in lst
            if isinstance(f, dict)
            and str(f.get("mimeType") or "").strip().lower()
            in ("application/vnd.google-apps.folder", "application/vnd.google-apps.shortcut")
        }
        external_ids = {
            str(f.get("id"))
            for lst in (recent_files, shared_files or [], owner_ne_files or [])
            for f in lst
            if isinstance(f, dict)
            and g_ws.GoogleWorkspaceService._is_drive_item_external(f, "alex@example.com")
        }
        prompting_tools = {
            ("drive", "list_recent_files"),
            ("drive", "search_files"),
            ("drive", "get_file_metadata"),
            ("drive", "get_file_permissions"),
            ("drive", "read_file_content"),
        }
        state: dict[str, Any] = {
            "allowed": set(),
            "read_fids": [],
            "meta_fids": [],
            "copy_fids": [],
            "rest_deletes": [],
            "read_error_mode": read_error_mode if read_error_mode is not None else {},
        }
        catalog = {
            "gmail": [
                {"name": "search_threads", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                {"name": "get_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
                {"name": "get_message", "inputSchema": {"type": "object", "properties": {"messageId": {"type": "string"}, "messageFormat": {"type": "string"}}}},
            ],
            "calendar": [
                {"name": "list_calendars", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}}}},
                {"name": "list_events", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                {"name": "search_events", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                {"name": "get_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "eventId": {"type": "string"}}}},
                {"name": "create_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "summary": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}}}},
                {"name": "update_event", "inputSchema": {"type": "object", "properties": {"calendarId": {"type": "string"}, "eventId": {"type": "string"}, "summary": {"type": "string"}}}},
            ],
            "drive": [
                {"name": "list_recent_files", "inputSchema": {"type": "object", "properties": {"pageSize": {"type": "integer"}}}},
                {"name": "search_files", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                {"name": "get_file_metadata", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}},
                {"name": "get_file_permissions", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}},
                {"name": "read_file_content", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}},
                {"name": "create_file", "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}, "textContent": {"type": "string"}, "contentMimeType": {"type": "string"}, "disableConversionToGoogleType": {"type": "boolean"}}}},
                {"name": "update_file", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "description": {"type": "string"}}}},
                {"name": "upload_file_revision", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "textContent": {"type": "string"}, "contentMimeType": {"type": "string"}}}},
                {"name": "copy_file", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}, "title": {"type": "string"}}}},
            ],
            "people": [
                {"name": "get_user_profile", "inputSchema": {"type": "object", "properties": {}}},
                {"name": "search_contacts", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "maxResults": {"type": "integer"}}}},
            ],
        }

        def _ok_body(prod: str, tname: str, args: dict[str, Any]) -> dict[str, Any]:
            if tname == "search_threads":
                return {"threads": [{"id": "th_1"}]}
            if tname == "get_thread":
                return {"id": "th_1", "messages": [{"id": "msg_1", "labelIds": ["INBOX"]}]}
            if tname == "get_message":
                return {"id": "msg_1"}
            if tname == "list_calendars":
                return {"calendars": [{"id": "primary"}]}
            if tname in ("list_events", "search_events"):
                return {"events": [{"id": "ev_1"}]}
            if tname == "create_event":
                return {"id": "ev_tmp_1"}
            if tname == "list_recent_files":
                return {"files": list(recent_files)}
            if tname == "search_files":
                q = str(args.get("query") or "")
                if "owner !=" in q:
                    return {"files": list(owner_ne_files if owner_ne_files is not None else [])}
                return {"files": list(shared_files if shared_files is not None else recent_files)}
            if tname == "create_file":
                return {"id": "file_tmp_1"}
            if tname == "copy_file":
                return {"id": "file_tmp_copy_1"}
            return {"ok": True}

        def handler(method, url, headers, body):
            if method == "DELETE":
                state["rest_deletes"].append(url)
                return 204, {}, b""
            rid = body.get("id", 1)
            prod = "gmail" if "gmailmcp" in url else ("calendar" if "calendarmcp" in url else ("drive" if "drivemcp" in url else "people"))
            if body.get("method") == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": catalog[prod]}}).encode()
            params = body["params"]
            tname = params["name"]
            args = params.get("arguments") or {}
            key = (prod, tname)

            if prod == "drive":
                fid = str(args.get("fileId") or "")
                if tname == "read_file_content":
                    state["read_fids"].append(fid)
                    err_mode = state["read_error_mode"].get("mode")
                    if err_mode == "permanent":
                        return 200, {"content-type": "application/json"}, json.dumps({
                            "jsonrpc": "2.0", "id": rid,
                            "result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": "Permission denied reading this Drive file."}]},
                        }).encode()
                    if err_mode == "transient":
                        return 503, {"content-type": "application/json"}, json.dumps({"error": {"code": 503, "message": "Service unavailable"}}).encode()
                    if fid in unreadable_ids:
                        return 200, {"content-type": "application/json"}, json.dumps({
                            "jsonrpc": "2.0", "id": rid,
                            "result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": "Cannot read content of unsupported file type."}]},
                        }).encode()
                elif tname == "get_file_metadata":
                    state["meta_fids"].append(fid)
                elif tname == "copy_file":
                    state["copy_fids"].append(fid)
                    if fid in folder_or_shortcut_ids:
                        return 200, {"content-type": "application/json"}, json.dumps({
                            "jsonrpc": "2.0", "id": rid,
                            "result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": "Folders cannot be copied."}]},
                        }).encode()

            if "inputResponses" in params:
                ch = ((params["inputResponses"]["approval_choice"].get("content") or {}).get("approval_choice"))
                if ch == "ALLOW_TOOL_ALWAYS":
                    state["allowed"].add(key)
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": _ok_body(prod, tname, args)}}).encode()

            # Mirror real Google Drive MCP: file-level tools only prompt on externally owned files.
            should_prompt = key in prompting_tools and key not in state["allowed"]
            if should_prompt and prod == "drive" and tname in ("get_file_metadata", "get_file_permissions", "read_file_content"):
                should_prompt = str(args.get("fileId") or "") in external_ids
            if should_prompt:
                return 200, {"content-type": "application/json"}, json.dumps({
                    "jsonrpc": "2.0", "id": rid,
                    "result": _make_input_required_result(
                        message=f"Allow {tname}?",
                        enum_vals=["ALLOW_ONCE", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"],
                        enum_names=["Allow once", "Always allow this tool", "Don't allow"],
                        request_state=f"rs_{prod}_{tname}",
                    ),
                }).encode()
            return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": _ok_body(prod, tname, args)}}).encode()

        self.handler_fn = handler
        return state

    def test_full_access_drive_skips_unreadable_first_external_for_readable_doc(self) -> None:
        # First external items are a Drawing, folder, and trashed Doc, with a Sheet and Doc beside them.
        state = self._setup_drive_only_full_access_handler(
            recent_files=[
                {"id": "ext_drawing_1", "mimeType": "application/vnd.google-apps.drawing", "owner": "bob@other.example"},
                {"id": "ext_folder_1", "mimeType": "application/vnd.google-apps.folder", "owner": "bob@other.example"},
                {"id": "ext_trashed_doc", "mimeType": "application/vnd.google-apps.document", "owner": "bob@other.example", "trashed": True},
                {"id": "ext_sheet_1", "mimeType": "application/vnd.google-apps.spreadsheet", "owner": "bob@other.example"},
                {"id": "ext_doc_1", "mimeType": "application/vnd.google-apps.document", "owner": "bob@other.example"},
            ],
        )
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/preview", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        pv = json.loads(raw)
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/grant", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com", "preview_id": pv["preview_id"]})
        self.assertEqual(code, 200)
        gr = json.loads(raw)
        self.assertEqual(gr["status"], "granted")
        self.assertEqual(gr["errors"], [])
        self.assertTrue(gr["state"]["accounts"][0]["full_access_ready"])
        self.assertIn("drive:read_file_content", {g["key"] for g in gr["granted"]})
        # Skipped Drawing, folder, trashed Doc, and preferred Doc over Sheet.
        self.assertEqual(state["read_fids"], ["ext_doc_1", "ext_doc_1"])  # initial prompt + ALLOW_TOOL_ALWAYS replay
        # copy_file uses dry_fid rather than copying a collaborator's item.
        self.assertEqual(state["copy_fids"], ["file_tmp_1"])
        joined_dels = "\n".join(state["rest_deletes"])
        self.assertIn("file_tmp_1", joined_dels)
        self.assertIn("file_tmp_copy_1", joined_dels)

        # Shared Drive item without owner is recognized as external; self-owned Shared Drive item is not.
        meta_fid, ext_read, any_read = g_ws.GoogleWorkspaceService._pick_drive_probe_ids(
            [
                {
                    "files": [
                        {"id": "sd_own", "mimeType": "application/vnd.google-apps.document", "owner": "alex@example.com", "sharedDriveId": "0A1"},
                        {"id": "sd_ext", "mimeType": "application/vnd.google-apps.document", "sharedDriveId": "0A1"},
                    ]
                }
            ],
            "alex@example.com",
        )
        self.assertEqual(ext_read, "sd_ext")
        self.assertEqual(meta_fid, "sd_ext")
        self.assertEqual(any_read, "sd_own")

    def test_full_access_drive_only_unreadable_items_uses_temp_file_and_cleans_up(self) -> None:
        state = self._setup_drive_only_full_access_handler(
            recent_files=[
                {"id": "ext_drawing_1", "mimeType": "application/vnd.google-apps.drawing", "owner": "bob@other.example"},
                {"id": "ext_folder_1", "mimeType": "application/vnd.google-apps.folder", "owner": "bob@other.example"},
                {"id": "ext_form_1", "mimeType": "application/vnd.google-apps.form", "owner": "bob@other.example"},
                {"id": "ext_shortcut_1", "mimeType": "application/vnd.google-apps.shortcut", "owner": "bob@other.example"},
                {"id": "own_pdf_1", "mimeType": "application/pdf", "owner": "alex@example.com"},
                {"id": "ext_png_1", "mimeType": "image/png", "owner": "bob@other.example"},
                {"id": "own_mp4_1", "mimeType": "video/mp4", "owner": "alex@example.com"},
                {"id": "ext_trashed_doc", "mimeType": "application/vnd.google-apps.document", "owner": "bob@other.example", "trashed": True},
            ],
        )
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/preview", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        pv = json.loads(raw)
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/grant", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com", "preview_id": pv["preview_id"]})
        self.assertEqual(code, 200)
        gr = json.loads(raw)
        self.assertEqual(gr["status"], "granted")
        self.assertEqual(gr["errors"], [])
        self.assertTrue(gr["state"]["accounts"][0]["full_access_ready"])
        # Metadata still probed an external item to earn ALLOW_TOOL_ALWAYS.
        self.assertEqual(state["meta_fids"][0], "ext_drawing_1")
        # read_file_content skipped every unreadable item and read dry_fid instead.
        self.assertEqual(state["read_fids"], ["file_tmp_1"])
        self.assertEqual(state["copy_fids"], ["file_tmp_1"])
        joined_dels = "\n".join(state["rest_deletes"])
        self.assertIn("file_tmp_1", joined_dels)
        self.assertIn("file_tmp_copy_1", joined_dels)

    def test_full_access_drive_empty_drive_finishes_in_one_tap_and_cleans_up(self) -> None:
        state = self._setup_drive_only_full_access_handler(recent_files=[], shared_files=[], owner_ne_files=[])
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/preview", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        pv = json.loads(raw)
        self.assertEqual(pv["status"], "needs_approval")
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/grant", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com", "preview_id": pv["preview_id"]})
        self.assertEqual(code, 200)
        gr = json.loads(raw)
        self.assertEqual(gr["status"], "granted")
        self.assertEqual(gr["errors"], [])
        self.assertTrue(gr["state"]["accounts"][0]["full_access_ready"])
        self.assertEqual(state["meta_fids"], ["file_tmp_1"])
        self.assertEqual(state["read_fids"], ["file_tmp_1"])
        self.assertEqual(state["copy_fids"], ["file_tmp_1"])
        joined_dels = "\n".join(state["rest_deletes"])
        self.assertIn("file_tmp_1", joined_dels)
        self.assertIn("file_tmp_copy_1", joined_dels)

    def test_full_access_drive_genuine_read_error_stays_partial_with_truthful_message_and_retries(self) -> None:
        err_mode: dict[str, Any] = {"mode": "permanent"}
        state = self._setup_drive_only_full_access_handler(
            recent_files=[
                {"id": "ext_doc_1", "mimeType": "application/vnd.google-apps.document", "owner": "bob@other.example"},
            ],
            read_error_mode=err_mode,
        )
        # 1. Non-transient Google refusal on read_file_content stays partial and does NOT call it temporary.
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/grant", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        gr_perm = json.loads(raw)
        self.assertEqual(gr_perm["status"], "partial")
        self.assertFalse(gr_perm["state"]["accounts"][0]["full_access_ready"])
        self.assertIn("drive:read_file_content", {e["tool"] for e in gr_perm["errors"]})
        self.assertNotIn("temporary Google error", gr_perm["message"])
        self.assertIn("Read Drive files", gr_perm["message"])
        joined_dels = "\n".join(state["rest_deletes"])
        self.assertIn("file_tmp_1", joined_dels)
        self.assertIn("file_tmp_copy_1", joined_dels)

        # 2. Genuine transient Google 503 outage stays partial and truthfully calls it a temporary Google error.
        err_mode["mode"] = "transient"
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/grant", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        gr_tmp = json.loads(raw)
        self.assertEqual(gr_tmp["status"], "partial")
        self.assertFalse(gr_tmp["state"]["accounts"][0]["full_access_ready"])
        self.assertIn("temporary Google error", gr_tmp["message"])

        # 3. Once Google recovers, retrying finishes cleanly and marks full_access_ready=True.
        err_mode["mode"] = None
        code, _, raw = _http_call("POST", f"{self.base}/account/full-access/grant", headers={"X-Loam-Google-Confirm": "owner"}, body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        gr_ok = json.loads(raw)
        self.assertEqual(gr_ok["status"], "granted")
        self.assertEqual(gr_ok["errors"], [])
        self.assertTrue(gr_ok["state"]["accounts"][0]["full_access_ready"])


class _FakeLoamCardsGateway:
    """In-memory test double mirroring Loam's `/v1/plugin-cards/google` gateway contract."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cards: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.resolutions: list[dict[str, Any]] = []
        self.deleted_ids: list[str] = []
        self.fail_next = False
        self._seq = 0
        self.server = self._start()
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/v1/plugin-cards/google"

    def _start(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        gw = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_body(self) -> dict[str, Any]:
                n = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(n) if n else b"{}"
                return json.loads(raw.decode("utf-8") or "{}")

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                prefix = "/v1/plugin-cards/google"
                if path == prefix:
                    with gw.lock:
                        self._send(200, {"cards": list(gw.cards.values())})
                    return
                if path.startswith(prefix + "/"):
                    cid = path[len(prefix) + 1 :]
                    with gw.lock:
                        c = gw.cards.get(cid)
                    if not c:
                        self._send(404, {"error": "not found"})
                    else:
                        self._send(200, {"card": c})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                body = self._read_body()
                with gw.lock:
                    gw.requests.append(("POST", path, body))
                    if gw.fail_next:
                        self._send(503, {"error": "gateway unavailable"})
                        return
                prefix = "/v1/plugin-cards/google"
                if path == prefix:
                    # Enforce Loam's strict host-only `send` validation!
                    send_list = body.get("send") or []
                    for entry in send_list:
                        if str(entry).startswith("/"):
                            self._send(400, {"error": f"Invalid host in send: {entry!r}"})
                            return
                    with gw.lock:
                        ext_id = body.get("external_id")
                        existing = next(
                            (c for c in gw.cards.values() if c["status"] == "pending" and ext_id and c.get("external_id") == ext_id),
                            None,
                        )
                        if existing is not None:
                            existing.update(
                                {
                                    "title": body.get("title", existing["title"]),
                                    "kicker": body.get("kicker", existing.get("kicker", "")),
                                    "html": body.get("html", existing["html"]),
                                    "thread_id": body.get("thread_id", existing.get("thread_id")),
                                    "persona": body.get("persona", existing.get("persona")),
                                    "resume": body.get("resume", existing.get("resume")),
                                }
                            )
                            self._send(201, {"card": dict(existing)})
                            return
                        gw._seq += 1
                        cid = f"pc-{gw._seq:012x}"
                        card = {
                            "id": cid,
                            "plugin": "google",
                            "external_id": ext_id,
                            "thread_id": body.get("thread_id"),
                            "persona": body.get("persona"),
                            "title": body.get("title") or "",
                            "kicker": body.get("kicker") or "",
                            "html": body.get("html") or "",
                            "send": send_list,
                            "settings_path": body.get("settings_path"),
                            "notify": body.get("notify"),
                            "resume": body.get("resume"),
                            "status": "pending",
                        }
                        gw.cards[cid] = card
                        self._send(201, {"card": dict(card)})
                    return
                if path.startswith(prefix + "/") and path.endswith("/resolve"):
                    cid = path[len(prefix) + 1 : -len("/resolve")]
                    status = str(body.get("status") or "answered")
                    if status not in ("answered", "cancelled", "expired"):
                        self._send(400, {"error": "`status` must be answered, cancelled, or expired."})
                        return
                    with gw.lock:
                        card = gw.cards.get(cid)
                        if not card:
                            self._send(404, {"error": "not found"})
                            return
                        if card["status"] != "pending":
                            self._send(409, {"error": "already resolved"})
                            return
                        card["status"] = status
                        msg_id = f"m_{gw._seq}" if (card.get("thread_id") and body.get("post_receipt") and status == "answered") else None
                        card["resolution"] = {
                            "status": status,
                            "summary": body.get("summary") or "",
                            "kind": body.get("kind") or "resolve",
                            **({"message_id": msg_id} if msg_id else {}),
                        }
                        woke = bool(card.get("thread_id") and body.get("wake") and status == "answered")
                        gw.resolutions.append({"card_id": cid, "payload": body, "woke": woke, "message_id": msg_id})
                        self._send(200, {"ok": True, "card": dict(card), "woke": woke, **({"message": {"id": msg_id}} if msg_id else {})})
                    return
                self._send(404, {"error": "not found"})

            def do_PATCH(self) -> None:
                path = self.path.split("?", 1)[0]
                body = self._read_body()
                prefix = "/v1/plugin-cards/google/"
                if path.startswith(prefix):
                    cid = path[len(prefix) :]
                    with gw.lock:
                        gw.requests.append(("PATCH", path, body))
                        card = gw.cards.get(cid)
                        if not card:
                            self._send(404, {"error": "not found"})
                            return
                        card.update({k: v for k, v in body.items() if k in ("html", "title", "kicker")})
                        self._send(200, {"card": dict(card)})
                    return
                self._send(404, {"error": "not found"})

            def do_DELETE(self) -> None:
                path = self.path.split("?", 1)[0]
                prefix = "/v1/plugin-cards/google/"
                if path.startswith(prefix):
                    cid = path[len(prefix) :]
                    with gw.lock:
                        gw.requests.append(("DELETE", path, None))
                        gw.deleted_ids.append(cid)
                        gw.cards.pop(cid, None)
                    self._send(200, {"deleted": True, "id": cid})
                    return
                self._send(404, {"error": "not found"})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestGoogleInlineCardsAndAutoResume(unittest.TestCase):
    """Comprehensive tests for google 1.4.0 inline cards, Settings sync, security, and auto-resume."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.priv = Path(self.tmp.name)
        self.gw = _FakeLoamCardsGateway()
        self.notifications: list[tuple[str, str]] = []
        self.notify_ev = threading.Event()
        (self.priv / "tokens.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "default_account": "sub_owner",
                    "next_order": 2,
                    "accounts": {
                        "sub_owner": {
                            "sub": "sub_owner",
                            "email": "alex@example.com",
                            "name": "Alex",
                            "status": "connected",
                            "mode": "hosted_relay",
                            "access_token": "ya29.super-secret-oauth-token",
                            "refresh_token": "1//super-secret-refresh-token",
                            "expires_at": 4_000_000_000,
                            "scope": (
                                "openid email profile "
                                "https://www.googleapis.com/auth/gmail.modify "
                                "https://www.googleapis.com/auth/calendar "
                                "https://www.googleapis.com/auth/drive "
                                "https://www.googleapis.com/auth/contacts"
                            ),
                            "services": ["gmail", "calendar", "drive", "contacts"],
                            "added_order": 1,
                            "connected_at": "2026-12-03T00:00:00Z",
                            "updated_at": "2026-12-03T00:00:00Z",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

        def _fake_auth_http(method, url, *, headers=None, json_body=None, form_body=None, timeout_s=20.0):
            return 200, {}

        self.auth = g_auth.GoogleAuthManager(self.priv, http_fn=_fake_auth_http)
        self.quota = g_quota.QuotaTracker(self.priv, debounce_s=0.0)

        def _on_notify(summary: str, by: str) -> None:
            self.notifications.append((summary, by))
            self.notify_ev.set()

        self.actions = g_actions.HeldActionStore(self.priv, notifier=_on_notify)
        self.cards_client = g_cards.LoamCardsClient(self.gw.url)
        self.mcp_handler = None
        self.exec_calls: list[tuple[str, str]] = []

        def fake_raw_http(method, url, headers, body, timeout_s=30.0):
            if self.mcp_handler is not None:
                res = self.mcp_handler(method, url, headers, body)
                if res is not None:
                    return res
            if "gmail.googleapis.com/gmail/v1/users/me/drafts/send" in url:
                self.exec_calls.append(("gmail_rest_send", url))
                return 200, {"content-type": "application/json"}, json.dumps({"id": "sent_msg_1"}).encode()
            if method == "DELETE" and "gmail.googleapis.com/gmail/v1/users/me/drafts/" in url:
                self.exec_calls.append(("gmail_rest_delete_draft", url))
                return 204, {}, b""
            if "www.googleapis.com/drive/v3/files/" in url and "/permissions" in url:
                self.exec_calls.append(("drive_share", url))
                return 200, {"content-type": "application/json"}, json.dumps({"id": "perm_1", "role": "reader"}).encode()
            parsed = json.loads(body.decode("utf-8")) if body else {}
            rid = parsed.get("id", 1)
            m = parsed.get("method")
            if m == "tools/list":
                if "gmailmcp" in url:
                    tools = [
                        {"name": "search_threads", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "pageSize": {"type": "integer"}}}},
                        {"name": "trash_thread", "inputSchema": {"type": "object", "properties": {"threadId": {"type": "string"}}}},
                        {"name": "create_draft", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}}},
                        {"name": "send_message", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}}},
                    ]
                elif "calendarmcp" in url:
                    tools = [
                        {"name": "respond_to_event", "inputSchema": {"type": "object", "properties": {"eventId": {"type": "string"}, "responseStatus": {"type": "string"}}}},
                        {"name": "create_event", "inputSchema": {"type": "object", "properties": {"summary": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}, "attendees": {"type": "array"}}}},
                        {"name": "delete_event", "inputSchema": {"type": "object", "properties": {"eventId": {"type": "string"}}}},
                    ]
                else:
                    tools = [{"name": "trash_file", "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}}}}]
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}}).encode()
            params = parsed.get("params") or {}
            tname = params.get("name", "")
            self.exec_calls.append(("mcp", tname))
            if tname == "create_draft":
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"id": "draft_42"}}}).encode()
            if tname in ("send_message", "respond_to_event", "create_event"):
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"ok": True, "tool": tname}}}).encode()
            return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"ok": True}}}).encode()

        self.ws = g_ws.GoogleWorkspaceService(
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            cards=self.cards_client,
            http_raw_fn=fake_raw_http,
        )
        self.srv = g_main.make_google_server(
            "127.0.0.1",
            0,
            private_dir=self.priv,
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            cards=self.cards_client,
            workspace=self.ws,
        )
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.tmp.cleanup()

    def test_google_mcp_forwards_thread_session_agent_and_omits_when_unset(self) -> None:
        # 1. With LOAM_THREAD_ID + LOAM_SESSION_ID + LOAM_AGENT set -> creates inline card in that thread
        env_thread = dict(os.environ)
        env_thread["LOAM_PLUGIN_URL"] = self.base
        env_thread["LOAM_AGENT"] = "clay"
        env_thread["LOAM_THREAD_ID"] = "t-abc12345"
        env_thread["LOAM_SESSION_ID"] = "sess-999"
        req_lines = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "drive_propose_share",
                            "arguments": {"file_id": "f1", "file_name": "Roadmap.md", "email": "alice@example.com", "role": "reader"},
                        },
                    }
                ),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, str(GOOGLE_PLUGIN_DIR / "tools" / "google_mcp.py")],
            input=req_lines,
            capture_output=True,
            text=True,
            env=env_thread,
            timeout=15,
            check=True,
        )
        msgs = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual(msgs[0]["result"]["serverInfo"]["version"], "1.6.1")
        payload = json.loads(msgs[1]["result"]["content"][0]["text"])
        self.assertTrue(payload["inline_card"])
        self.assertTrue(payload["card_id"].startswith("pc-"))
        self.assertIn("inline approval card", payload["message"].lower())
        self.assertIn("do not tell the owner to open settings", payload["message"].lower())
        self.assertEqual(self.gw.cards[payload["card_id"]]["thread_id"], "t-abc12345")
        self.assertEqual(self.gw.cards[payload["card_id"]]["persona"], "clay")
        self.assertEqual(self.gw.cards[payload["card_id"]]["settings_path"], "/plugins/google")
        self.assertIsNotNone(self.gw.cards[payload["card_id"]]["resume"])
        # No double push: cards gateway notified, local notifier stayed silent!
        self.assertTrue(self.gw.cards[payload["card_id"]]["notify"])
        self.assertEqual(self.notifications, [])

        # 2. Without LOAM_THREAD_ID (unattended wake/cron/job) -> omits thread_id and resume, mirrors to Settings Notifications
        env_unattended = dict(os.environ)
        env_unattended["LOAM_PLUGIN_URL"] = self.base
        env_unattended["LOAM_AGENT"] = "clay"
        env_unattended.pop("LOAM_THREAD_ID", None)
        env_unattended.pop("LOAM_SESSION_ID", None)
        proc2 = subprocess.run(
            [sys.executable, str(GOOGLE_PLUGIN_DIR / "tools" / "google_mcp.py")],
            input=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "calendar_propose_rsvp",
                        "arguments": {"event_id": "ev1", "event_summary": "Sync", "response": "accepted"},
                    },
                }
            ) + "\n",
            capture_output=True,
            text=True,
            env=env_unattended,
            timeout=15,
            check=True,
        )
        payload2 = json.loads(json.loads(proc2.stdout.strip())["result"]["content"][0]["text"])
        self.assertFalse(payload2["inline_card"])
        self.assertIn("Settings › Connections › Google", payload2["message"])
        cid2 = payload2["card_id"]
        self.assertIsNone(self.gw.cards[cid2]["thread_id"])
        self.assertIsNone(self.gw.cards[cid2]["resume"])

    def test_confirmation_and_speaking_cards_lifecycle_security_and_no_leaks(self) -> None:
        secret_state = "OPAQUE_REQUEST_STATE_SECRET_XYZ_987654"
        allowed_tools: set[str] = set()

        def mcp_handler(method, url, headers, body):
            if not body or "gmailmcp" not in url:
                return None
            doc = json.loads(body.decode("utf-8"))
            if doc.get("method") != "tools/call":
                return None
            params = doc["params"]
            tname = params["name"]
            if tname not in ("search_threads", "trash_thread"):
                return None
            if "inputResponses" in params:
                ch_obj = params["inputResponses"]["approval_choice"]
                if ch_obj.get("action") == "decline":
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": doc["id"], "result": {"isError": True, "content": [{"type": "text", "text": "declined"}]}}).encode()
                choice = (ch_obj.get("content") or {}).get("approval_choice")
                if choice == "ALLOW_TOOL_ALWAYS":
                    allowed_tools.add(tname)
                if choice == "DENY_ONCE":
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": doc["id"], "result": {"isError": True, "content": [{"type": "text", "text": "UserDeniedAction"}]}}).encode()
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": doc["id"], "result": {"resultType": "complete", "structuredContent": {"threads": [{"id": "th_1"}]}}}).encode()
            if tname in allowed_tools:
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": doc["id"], "result": {"resultType": "complete", "structuredContent": {"threads": [{"id": "th_1"}]}}}).encode()
            vals = ["ALLOW_ONCE", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"] if tname == "search_threads" else ["ALLOW_ONCE", "DENY_ONCE"]
            names = ["Allow once", "Always allow this tool", "Don't allow"] if tname == "search_threads" else ["Allow once", "Don't allow"]
            return 200, {"content-type": "application/json"}, json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": doc["id"],
                    "result": _make_input_required_result(
                        message="Allow **Loam** to access your Gmail?",
                        enum_vals=vals,
                        enum_names=names,
                        request_state=secret_state,
                    ),
                }
            ).encode()

        self.mcp_handler = mcp_handler

        # 1. Google confirmation in thread -> creates inline card, dedupes on repeat call
        r1 = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:alice"}, agent="clay", thread_id="t-1")
        self.assertTrue(r1["needs_confirmation"])
        self.assertTrue(r1["inline_card"])
        cid1 = r1["card_id"]
        aid1 = r1["action_id"]
        card_html = self.gw.cards[cid1]["html"]
        # Security: zero tokens, zero requestState, zero raw enum constants in card HTML!
        for forbidden in (
            secret_state,
            "ya29.super-secret-oauth-token",
            "1//super-secret-refresh-token",
            "ALLOW_ONCE",
            "ALLOW_TOOL_ONCE",
            "ALLOW_TOOL_ALWAYS",
            "DENY_ONCE",
        ):
            self.assertNotIn(forbidden, card_html)
        self.assertIn("Always allow", card_html)
        self.assertIn("Allow once", card_html)
        self.assertIn("Decline", card_html)
        self.assertIn("min-height:44px", card_html)
        self.assertEqual(self.gw.cards[cid1]["kicker"], "GMAIL · CONFIRMATION")

        # Dedupe identical confirmation -> same action_id & same card_id!
        r1_dup = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:alice"}, agent="clay", thread_id="t-1")
        self.assertEqual(r1_dup["action_id"], aid1)
        self.assertEqual(r1_dup["card_id"], cid1)

        # Second confirmation in same (account, product) suppresses duplicate push notification!
        r2 = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:bob"}, agent="clay", thread_id="t-1")
        self.assertFalse(self.gw.cards[r2["card_id"]]["notify"])

        # Security: direct loopback / agent calls to /approve and /dismiss are strictly 403!
        for bad_headers in (
            {},
            {"X-Loam-Google-Confirm": "owner"},  # spoofed on bare loopback without Origin or X-Forwarded-Prefix!
            {**OWNER_BROWSER_HEADERS, "X-Loam-Agent": "clay"},  # agent header present!
            {**OWNER_BROWSER_HEADERS, "Sec-Fetch-Site": "cross-site"},
        ):
            code_a, _, _ = _http_call("POST", f"{self.base}/actions/{aid1}/approve", headers=bad_headers, body={"choice_index": 0})
            self.assertEqual(code_a, 403, f"approve should reject headers={bad_headers!r}")
            code_d, _, _ = _http_call("POST", f"{self.base}/actions/{aid1}/dismiss", headers=bad_headers, body={})
            self.assertEqual(code_d, 403, f"dismiss should reject headers={bad_headers!r}")

        # Approve via choice_index=1 (ALLOW_TOOL_ALWAYS) -> resolves card, wakes agent, clears covered card r2!
        code, _, raw = _http_call(
            "POST",
            f"{self.base}/actions/{aid1}/approve",
            headers=OWNER_BROWSER_HEADERS,
            body={"choice_index": 1},
        )
        self.assertEqual(code, 200)
        ans = json.loads(raw)
        self.assertTrue(ans["ok"])
        self.assertTrue(ans["resolved"])
        self.assertTrue(ans["woke"])
        self.assertEqual(ans["card"]["status"], "answered")
        self.assertEqual(ans["cleared_count"], 1)
        # Covered confirmation r2's Loam card was deleted (zero orphans)!
        self.assertIn(r2["card_id"], self.gw.deleted_ids)
        # Verify private resume_prompt tells agent to retry without leaking secrets
        last_res = self.gw.resolutions[-1]
        self.assertEqual(last_res["payload"]["status"], "answered")
        self.assertTrue(last_res["payload"]["post_receipt"])
        self.assertTrue(last_res["payload"]["wake"])
        self.assertIn("gmail_search_threads", last_res["payload"]["resume_prompt"])
        self.assertNotIn(secret_state, last_res["payload"]["resume_prompt"])

        # 2. Speaking-for-owner actions: gmail_send, calendar_rsvp, calendar_invite, drive_share
        s_mail = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Hi", "body": "Checking in"},
            agent="clay",
            thread_id="t-1",
        )
        self.assertTrue(s_mail["inline_card"])
        self.assertIn("Send email", self.gw.cards[s_mail["card_id"]]["html"])
        code, _, raw = _http_call("POST", f"{self.base}/actions/{s_mail['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        mail_ans = json.loads(raw)
        self.assertTrue(mail_ans["resolved"])
        self.assertTrue(mail_ans["woke"])
        self.assertIn("without proposing it again", self.gw.resolutions[-1]["payload"]["resume_prompt"])

        # Decline speaking-for-owner action (calendar_invite) -> resolves with receipt + decline resume_prompt
        s_inv = self.ws.dispatch_agent_tool(
            "calendar_propose_invite",
            {"summary": "Lunch", "start": "2026-12-10T12:00:00Z", "end": "2026-12-10T13:00:00Z", "attendees": ["bob@example.com"]},
            agent="clay",
            thread_id="t-1",
        )
        self.assertTrue(s_inv["inline_card"])
        code, _, raw = _http_call("POST", f"{self.base}/actions/{s_inv['action']['id']}/dismiss", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        inv_ans = json.loads(raw)
        self.assertTrue(inv_ans["dismissed"])
        self.assertTrue(inv_ans["resolved"])
        self.assertTrue(inv_ans["woke"])
        self.assertIn("declined", self.gw.resolutions[-1]["payload"]["resume_prompt"].lower())

        # 3. Lifecycle cleanup: google_cancel_pending_action, retire_action, and /disconnect delete Loam cards
        s_rsvp = self.ws.dispatch_agent_tool(
            "calendar_propose_rsvp",
            {"event_id": "e1", "event_summary": "Standup", "response": "accepted"},
            agent="clay",
            thread_id="t-1",
        )
        res_before = len(self.gw.resolutions)
        self.ws.dispatch_agent_tool("google_cancel_pending_action", {"action_id": s_rsvp["action"]["id"]}, agent="clay")
        self.assertIn(s_rsvp["card_id"], self.gw.deleted_ids)
        self.assertEqual(len(self.gw.resolutions), res_before)  # Agent cancel never wakes!

        r_trash = self.ws.dispatch_agent_tool("gmail_trash", {"thread_id": "t_9"}, agent="clay", thread_id="t-1")
        self.assertTrue(self.ws.retire_action(r_trash["action_id"]))
        self.assertIn(r_trash["card_id"], self.gw.deleted_ids)

        s_share = self.ws.dispatch_agent_tool(
            "drive_propose_share",
            {"file_id": "f9", "file_name": "Spec.md", "email": "bob@example.com", "role": "writer"},
            agent="clay",
            thread_id="t-1",
        )
        code, _, _ = _http_call("POST", f"{self.base}/disconnect", body={"account": "alex@example.com"})
        self.assertEqual(code, 200)
        self.assertIn(s_share["card_id"], self.gw.deleted_ids)

    def test_concurrent_double_tap_safety_and_graceful_fallback(self) -> None:
        # Slow upstream send so two concurrent approve requests overlap
        entered = threading.Event()
        release = threading.Event()
        send_count = {"n": 0}

        def slow_send_handler(method, url, headers, body):
            if body and "gmailmcp" in url:
                doc = json.loads(body.decode("utf-8"))
                if doc.get("method") == "tools/call" and doc["params"]["name"] == "send_message":
                    send_count["n"] += 1
                    entered.set()
                    release.wait(timeout=5.0)
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": doc["id"], "result": {"resultType": "complete", "structuredContent": {"sent": True}}}).encode()
            return None

        self.mcp_handler = slow_send_handler
        prop = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Once", "body": "Do not double-send"},
            agent="clay",
            thread_id="t-double",
        )
        aid = prop["action"]["id"]

        results: list[tuple[int, str]] = []

        def _tap() -> None:
            c, _, raw = _http_call("POST", f"{self.base}/actions/{aid}/approve", headers=OWNER_BROWSER_HEADERS, body={})
            results.append((c, raw))

        t1 = threading.Thread(target=_tap)
        t1.start()
        self.assertTrue(entered.wait(timeout=3.0))
        t2 = threading.Thread(target=_tap)
        t2.start()
        t2.join(timeout=3.0)
        release.set()
        t1.join(timeout=3.0)

        codes = sorted(c for c, _ in results)
        self.assertEqual(codes, [200, 409])
        self.assertEqual(send_count["n"], 1)

        # Graceful fallback when LOAM_PLUGIN_CARDS_URL is unreachable -> degrades to Settings & single fallback push!
        self.mcp_handler = None
        self.gw.fail_next = True
        self.notify_ev.clear()
        prop_fb = self.ws.dispatch_agent_tool(
            "drive_propose_share",
            {"file_id": "f2", "file_name": "Fallback.md", "email": "bob@example.com", "role": "reader"},
            agent="clay",
            thread_id="t-fallback",
        )
        self.assertTrue(prop_fb["ok"])
        self.assertTrue(prop_fb["held"])
        self.assertFalse(prop_fb["inline_card"])
        self.assertIn("Settings › Connections › Google", prop_fb["message"])
        self.assertTrue(self.notify_ev.wait(timeout=2.0))
        self.assertEqual(len(self.notifications), 1)

    def test_settings_setup_skips_notifications_and_deny_choice_resolves(self) -> None:
        def mcp_handler(method, url, headers, body):
            if not body or "gmailmcp" not in url:
                return None
            doc = json.loads(body.decode("utf-8"))
            if doc.get("method") != "tools/call":
                return None
            params = doc["params"]
            tname = params["name"]
            if "inputResponses" in params:
                ch = (params["inputResponses"]["approval_choice"].get("content") or {}).get("approval_choice")
                if ch == "DENY_ONCE":
                    return 200, {"content-type": "application/json"}, json.dumps({
                        "jsonrpc": "2.0",
                        "id": doc["id"],
                        "result": {
                            "resultType": "complete",
                            "isError": True,
                            "content": [{"type": "text", "text": "Action canceled. The user declined the confirmation request."}],
                            "_meta": {"google.com/error": {"code": 400, "status": "FAILED_PRECONDITION", "details": [{"reason": "UserDeniedAction"}]}},
                        },
                    }).encode()
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": doc["id"], "result": {"resultType": "complete", "structuredContent": {"threads": []}}}).encode()
            if tname in ("search_threads", "trash_thread"):
                vals = ["ALLOW_ONCE", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"] if tname == "search_threads" else ["ALLOW_ONCE", "DENY_ONCE"]
                names = ["Allow once", "Always allow this tool", "Don't allow"] if tname == "search_threads" else ["Allow once", "Don't allow"]
                return 200, {"content-type": "application/json"}, json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": doc["id"],
                        "result": _make_input_required_result(
                            message=f"Allow {tname}?",
                            enum_vals=vals,
                            enum_names=names,
                            request_state="rs_setup_secret",
                        ),
                    }
                ).encode()
            return None

        self.mcp_handler = mcp_handler

        # Settings-initiated read-setup must NOT post to LOAM_PLUGIN_CARDS_URL (no Notifications spam!)
        cards_before = len(self.gw.cards)
        code, _, raw = _http_call(
            "POST",
            f"{self.base}/gmail/setup-read",
            headers={"X-Loam-Google-Confirm": "owner"},
            body={"account": "alex@example.com"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["status"], "input_required")
        self.assertEqual(len(self.gw.cards), cards_before)

        # Answering a thread confirmation with DENY_ONCE via choice_index resolves & wakes with decline prompt
        r = self.ws.dispatch_agent_tool("gmail_trash", {"thread_id": "t_deny"}, agent="clay", thread_id="t-deny")
        self.assertTrue(r["inline_card"])
        code, _, raw = _http_call(
            "POST",
            f"{self.base}/actions/{r['action_id']}/approve",
            headers=OWNER_BROWSER_HEADERS,
            body={"choice_index": 1},  # DENY_ONCE
        )
        self.assertEqual(code, 200)
        ans = json.loads(raw)
        self.assertTrue(ans["denied"])
        self.assertTrue(ans["resolved"])
        self.assertTrue(ans["woke"])
        self.assertEqual(self.gw.resolutions[-1]["payload"]["kind"], "declined")
        self.assertIn("declined", self.gw.resolutions[-1]["payload"]["resume_prompt"].lower())


class TestGoogleCalendarDlpResilience(unittest.TestCase):
    """Calendar list/search resilience when Google rejects a window for DLP / grounding policies."""

    def setUp(self) -> None:
        from datetime import datetime, timezone

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pdir = self.root / "private"
        self.hdir = self.root / "hosted"
        self.pdir.mkdir(parents=True, exist_ok=True)
        self.hdir.mkdir(parents=True, exist_ok=True)
        # Pin fake clock to 2026-12-15T00:00:00Z for deterministic default 7-day windows.
        self.now_ts = datetime(2026, 12, 15, 0, 0, 0, tzinfo=timezone.utc).timestamp()

        (self.pdir / "tokens.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "default_account": "sub_dlp_1",
                    "accounts": {
                        "sub_dlp_1": {
                            "sub": "sub_dlp_1",
                            "email": "alex@example.com",
                            "name": "Alex",
                            "access_token": "tok_dlp_1",
                            "refresh_token": "ref_dlp_1",
                            "expires_at": self.now_ts + 3600,
                            "scope": "openid email https://www.googleapis.com/auth/calendar",
                            "services": ["calendar"],
                            "added_order": 1,
                            "connected_at": "2026-12-05T00:00:00Z",
                            "updated_at": "2026-12-05T00:00:00Z",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        self.auth = g_auth.GoogleAuthManager(
            self.pdir,
            clock=lambda: self.now_ts,
        )
        self.actions = g_actions.HeldActionStore(self.pdir, clock=lambda: self.now_ts)
        self.quota = g_quota.QuotaTracker(self.pdir, clock=lambda: self.now_ts, debounce_s=0.0)

        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.calendar_schema = [
            {
                "name": "list_events",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "calendarId": {"type": "string"},
                        "startTime": {"type": "string"},
                        "endTime": {"type": "string"},
                        "fullText": {"type": "string"},
                        "pageSize": {"type": "integer"},
                        "pageToken": {"type": "string"},
                        "timeZone": {"type": "string"},
                    },
                },
            },
            {
                "name": "search_events",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "pageSize": {"type": "integer"},
                        "pageToken": {"type": "string"},
                    },
                },
            },
        ]
        self.dlp_windows: list[tuple[str, str]] = [("2026-12-18T14:00:00Z", "2026-12-18T15:00:00Z")]
        self.events: list[dict[str, Any]] = [
            {
                "id": "ev_dec15",
                "summary": "ARENA [2W]",
                "start": {"dateTime": "2026-12-15T17:00:00Z"},
                "end": {"dateTime": "2026-12-15T18:30:00Z"},
            },
            {
                "id": "ev_dec17",
                "summary": "Design sync",
                "start": {"dateTime": "2026-12-17T10:00:00Z"},
                "end": {"dateTime": "2026-12-17T11:00:00Z"},
            },
            {
                "id": "ev_cross_boundary",
                "summary": "Late night sync",
                "start": {"dateTime": "2026-12-19T23:30:00Z"},
                "end": {"dateTime": "2026-12-20T00:30:00Z"},
            },
            {
                "id": "ev_dec21",
                "summary": "Weekly review sync",
                "start": {"dateTime": "2026-12-21T16:00:00Z"},
                "end": {"dateTime": "2026-12-21T17:00:00Z"},
            },
        ]
        self.override_handler: Any = None

        def _parse_iso(val: str) -> datetime:
            return datetime.fromisoformat(val)

        def fake_http(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float = 30.0):
            doc = json.loads((body or b"{}").decode("utf-8"))
            rid = doc.get("id")
            if doc.get("method") == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps(
                    {"jsonrpc": "2.0", "id": rid, "result": {"tools": self.calendar_schema}}
                ).encode()
            params = doc.get("params") or {}
            tname = str(params.get("name") or "")
            targs = dict(params.get("arguments") or {})
            self.calls.append((tname, targs))
            if self.override_handler is not None:
                res = self.override_handler(tname, targs, rid)
                if res is not None:
                    return res

            if tname == "list_events":
                # Simulate Google's defaults: startTime=now, endTime=startTime+7d.
                s_raw = targs.get("startTime") or "2026-12-15T00:00:00Z"
                s_dt = _parse_iso(s_raw)
                if targs.get("endTime"):
                    e_dt = _parse_iso(targs["endTime"])
                else:
                    from datetime import timedelta
                    e_dt = s_dt + timedelta(days=7)
                # Reject any window overlapping a DLP-restricted span.
                for ds, de in self.dlp_windows:
                    if s_dt < _parse_iso(de) and e_dt > _parse_iso(ds):
                        return 200, {"content-type": "application/json"}, json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": rid,
                                "result": {
                                    "resultType": "complete",
                                    "isError": True,
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": "Cannot complete request because one or more events are restricted by DLP or grounding policies.",
                                        }
                                    ],
                                },
                            }
                        ).encode()
                q = str(targs.get("fullText") or "").strip().lower()
                matched = []
                for ev in self.events:
                    ev_s = _parse_iso(ev["start"]["dateTime"])
                    ev_e = _parse_iso(ev["end"]["dateTime"])
                    if not (ev_s < e_dt and ev_e > s_dt):
                        continue
                    if q and q not in str(ev.get("summary") or "").lower():
                        continue
                    matched.append(ev)
                payload: dict[str, Any] = {
                    "accessRole": "owner",
                    "summary": "Alex Rivera (Personal)",
                    "timeZone": "America/Los_Angeles",
                    "updated": "2026-12-05T03:53:31Z",
                }
                # Match Google's real behavior: omit `events` key when empty.
                if matched:
                    payload["events"] = matched
                return 200, {"content-type": "application/json"}, json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {"resultType": "complete", "structuredContent": payload},
                    }
                ).encode()

            if tname == "search_events":
                return 200, {"content-type": "application/json"}, json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "resultType": "complete",
                            "isError": True,
                            "content": [
                                {
                                    "type": "text",
                                    "text": "Cannot complete request because one or more events are restricted by DLP or grounding policies.",
                                }
                            ],
                        },
                    }
                ).encode()

            raise AssertionError(f"Unexpected upstream tool {tname!r}")

        self.ws = g_ws.GoogleWorkspaceService(
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            http_raw_fn=fake_http,
            clock=lambda: self.now_ts,
        )

    def test_list_events_splits_on_dlp_and_zero_overhead_on_ordinary_calls(self) -> None:
        # 1. Ordinary non-overlapping call makes exactly 1 upstream request with zero partial metadata.
        ok = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-15T00:00:00Z", "time_max": "2026-12-18T00:00:00Z"},
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(len(self.calls), 1)
        self.assertNotIn("partial", ok)
        self.assertNotIn("withheld_spans", ok)
        self.assertNotIn("warning", ok)
        self.assertEqual([e["id"] for e in ok["result"]["events"]], ["ev_dec15", "ev_dec17"])

        # 2. Overlapping 7-day window splits down to 1 day, deduplicates boundary-crossing events,
        # preserves calendar metadata, returns all readable events, and names the withheld span.
        self.calls.clear()
        res = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-15T00:00:00Z", "time_max": "2026-12-22T00:00:00Z"},
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["partial"])
        self.assertEqual(res["account"], "alex@example.com")
        self.assertEqual(res["result"]["summary"], "Alex Rivera (Personal)")
        self.assertEqual(res["result"]["timeZone"], "America/Los_Angeles")
        self.assertEqual(
            [e["id"] for e in res["result"]["events"]],
            ["ev_dec15", "ev_dec17", "ev_cross_boundary", "ev_dec21"],
        )
        self.assertEqual(len(res["withheld_spans"]), 1)
        self.assertEqual(res["withheld_spans"][0]["start"], "2026-12-18T13:30:00Z")
        self.assertEqual(res["withheld_spans"][0]["end"], "2026-12-18T15:00:00Z")
        self.assertEqual(res["withheld_spans"][0]["reason"], "dlp_or_grounding_policy")
        self.assertIn("2026-12-18T13:30:00Z", res["warning"])
        self.assertIn("2026-12-18T15:00:00Z", res["warning"])
        # 1 initial + 16 split calls for a 7-day window narrowed to 90m around 14:00-15:00.
        self.assertEqual(len(self.calls), 17)

        # 3. Peer plugin service seam (`/service/call` calendar_list_events) inherits identical recovery.
        self.calls.clear()
        svc_res = self.ws.dispatch_service_call(
            "calendar_list_events",
            {"time_min": "2026-12-15T00:00:00Z", "time_max": "2026-12-22T00:00:00Z"},
            caller="People",
        )
        self.assertTrue(svc_res["ok"])
        self.assertTrue(svc_res["partial"])
        self.assertEqual(len(svc_res["result"]["events"]), 4)
        self.assertEqual(svc_res["withheld_spans"][0]["start"], "2026-12-18T13:30:00Z")

    def test_list_events_default_window_single_day_and_quota_cap(self) -> None:
        # 1. Omitted time_min/time_max derives Google's default [now, now+7d] on DLP error.
        res_default = self.ws.dispatch_agent_tool("calendar_list_events", {})
        self.assertTrue(res_default["ok"])
        self.assertTrue(res_default["partial"])
        self.assertEqual(
            [e["id"] for e in res_default["result"]["events"]],
            ["ev_dec15", "ev_dec17", "ev_cross_boundary", "ev_dec21"],
        )
        self.assertEqual(res_default["withheld_spans"][0]["start"], "2026-12-18T13:30:00Z")
        self.assertEqual(res_default["withheld_spans"][0]["end"], "2026-12-18T15:00:00Z")

        # 2. A 1-day failing window splits down to ~1 hour around the restricted event.
        self.calls.clear()
        res_day = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-18T00:00:00Z", "time_max": "2026-12-19T00:00:00Z"},
        )
        self.assertTrue(res_day["ok"])
        self.assertTrue(res_day["partial"])
        self.assertEqual(len(self.calls), 11)
        self.assertEqual(res_day["result"]["events"], [])
        self.assertEqual(res_day["withheld_spans"][0]["start"], "2026-12-18T13:30:00Z")
        self.assertEqual(res_day["withheld_spans"][0]["end"], "2026-12-18T15:00:00Z")
        self.assertIn("all other events in the requested window are included", res_day["warning"])

        # 2b. A <= 1 hour failing window makes 0 extra calls.
        self.calls.clear()
        res_hour = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-18T14:00:00Z", "time_max": "2026-12-18T15:00:00Z"},
        )
        self.assertTrue(res_hour["ok"])
        self.assertTrue(res_hour["partial"])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(res_hour["withheld_spans"][0]["start"], "2026-12-18T14:00:00Z")
        self.assertEqual(res_hour["withheld_spans"][0]["end"], "2026-12-18T15:00:00Z")
        self.assertIn("no events could be returned", res_hour["warning"])

        # 2c. An all-day restricted event merges contiguous failing sub-spans back into the full day.
        self.calls.clear()
        self.dlp_windows = [("2026-12-18T00:00:00Z", "2026-12-19T00:00:00Z")]
        res_all_day = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-18T00:00:00Z", "time_max": "2026-12-19T00:00:00Z"},
        )
        self.assertTrue(res_all_day["ok"])
        self.assertTrue(res_all_day["partial"])
        self.assertLessEqual(len(self.calls), 1 + g_ws.CALENDAR_DLP_MAX_EXTRA_CALLS)
        self.assertEqual(len(res_all_day["withheld_spans"]), 1)
        self.assertEqual(res_all_day["withheld_spans"][0]["start"], "2026-12-18T00:00:00Z")
        self.assertEqual(res_all_day["withheld_spans"][0]["end"], "2026-12-19T00:00:00Z")

        # 3. Every day restricted across 30 days hits the hard extra-call cap and merges spans.
        self.calls.clear()
        self.dlp_windows = [("2026-12-01T00:00:00Z", "2026-12-31T00:00:00Z")]
        res_all = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-01T00:00:00Z", "time_max": "2026-12-31T00:00:00Z"},
        )
        self.assertTrue(res_all["ok"])
        self.assertTrue(res_all["partial"])
        self.assertLessEqual(len(self.calls), 1 + g_ws.CALENDAR_DLP_MAX_EXTRA_CALLS)
        self.assertEqual(len(res_all["withheld_spans"]), 1)
        self.assertEqual(res_all["withheld_spans"][0]["start"], "2026-12-01T00:00:00Z")
        self.assertEqual(res_all["withheld_spans"][0]["end"], "2026-12-31T00:00:00Z")

    def test_search_events_and_non_dlp_errors(self) -> None:
        # 1. Windowed calendar_search_events routes via list_events(fullText=...) and splits cleanly on DLP.
        res_search = self.ws.dispatch_agent_tool(
            "calendar_search_events",
            {
                "query": "sync",
                "time_min": "2026-12-15T00:00:00Z",
                "time_max": "2026-12-22T00:00:00Z",
            },
        )
        self.assertTrue(res_search["ok"])
        self.assertTrue(res_search["partial"])
        self.assertEqual(
            [e["id"] for e in res_search["result"]["events"]],
            ["ev_dec17", "ev_cross_boundary", "ev_dec21"],
        )
        self.assertEqual(res_search["withheld_spans"][0]["start"], "2026-12-18T13:30:00Z")
        self.assertEqual(res_search["withheld_spans"][0]["end"], "2026-12-18T15:00:00Z")
        self.assertTrue(all(args.get("fullText") == "sync" for _, args in self.calls))

        # 2. Unwindowed primary calendar_search_events hitting DLP raises clear actionable error in 1 call.
        self.calls.clear()
        with self.assertRaises(g_ws.GoogleToolError) as ctx:
            self.ws.dispatch_agent_tool("calendar_search_events", {"query": "sync"})
        self.assertEqual(ctx.exception.code, "dlp_restricted")
        self.assertIn("time_min", str(ctx.exception))
        self.assertIn("time_max", str(ctx.exception))
        self.assertEqual(len(self.calls), 1)

        # 3. Non-DLP errors (e.g. 503 service_unavailable or 429 quota) are NEVER retried as DLP.
        self.calls.clear()

        def fail_503(tname: str, targs: dict[str, Any], rid: Any):
            return 200, {"content-type": "application/json"}, json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "resultType": "complete",
                        "isError": True,
                        "content": [{"type": "text", "text": "Service is currently unavailable."}],
                    },
                }
            ).encode()

        self.override_handler = fail_503
        with self.assertRaises(g_ws.GoogleToolError) as ctx_503:
            self.ws.dispatch_agent_tool(
                "calendar_list_events",
                {"time_min": "2026-12-15T00:00:00Z", "time_max": "2026-12-22T00:00:00Z"},
            )
        self.assertEqual(ctx_503.exception.code, "service_unavailable")
        self.assertEqual(len(self.calls), 1)

        # 4. Elicitation `input_required` is NEVER misclassified as DLP.
        self.calls.clear()

        def prompt_elic(tname: str, targs: dict[str, Any], rid: Any):
            return 200, {"content-type": "application/json"}, json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": _make_input_required_result(
                        message="Allow reading events (DLP policy check)?",
                        request_state="rs_dlp_prompt",
                    ),
                }
            ).encode()

        self.override_handler = prompt_elic
        r_prompt = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-15T00:00:00Z", "time_max": "2026-12-22T00:00:00Z"},
            hold_confirmation=False,
        )
        self.assertTrue(r_prompt["needs_confirmation"])
        self.assertEqual(len(self.calls), 1)

    def test_multiple_withheld_spans_merging_and_offset_timestamps(self) -> None:
        # 1. Two non-adjacent restricted days stay separate and ordered; adjacent days merge.
        self.dlp_windows = [
            ("2026-12-16T10:00:00Z", "2026-12-16T11:00:00Z"),
            ("2026-12-18T14:00:00Z", "2026-12-18T15:00:00Z"),
            ("2026-12-19T09:00:00Z", "2026-12-19T10:00:00Z"),
        ]
        res = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-15T00:00:00Z", "time_max": "2026-12-22T00:00:00Z"},
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["partial"])
        self.assertEqual(
            [(sp["start"], sp["end"]) for sp in res["withheld_spans"]],
            [
                ("2026-12-16T09:00:00Z", "2026-12-16T12:00:00Z"),
                ("2026-12-18T12:00:00Z", "2026-12-18T18:00:00Z"),
                ("2026-12-19T06:00:00Z", "2026-12-19T12:00:00Z"),
            ],
        )
        self.assertEqual([e["id"] for e in res["result"]["events"]], ["ev_dec15", "ev_dec17", "ev_cross_boundary", "ev_dec21"])

        # 2. Offset timestamps (-08:00) preserve the caller's offset formatting.
        self.calls.clear()
        self.dlp_windows = [("2026-12-18T14:00:00Z", "2026-12-18T15:00:00Z")]
        res_off = self.ws.dispatch_agent_tool(
            "calendar_list_events",
            {"time_min": "2026-12-15T00:00:00-08:00", "time_max": "2026-12-22T00:00:00-08:00"},
        )
        self.assertTrue(res_off["ok"])
        self.assertTrue(res_off["partial"])
        self.assertEqual(res_off["withheld_spans"][0]["start"], "2026-12-18T06:00:00-08:00")
        self.assertEqual(res_off["withheld_spans"][0]["end"], "2026-12-18T07:30:00-08:00")


class TestGoogleGmailSearchEpochAndAttachments(unittest.TestCase):
    """Tests for google 1.5.0: Gmail search_threads hydration, epoch query translation, and private attachments."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.pdir = root / "private"
        self.hdir = root / "hosted"
        self.att_dir = root / "attachments"
        self.pdir.mkdir(parents=True)
        self.hdir.mkdir(parents=True)
        # Fixed reference time: 2026-12-10T12:30:00Z
        self.now_ts = 1796905800.0

        (self.pdir / "tokens.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "default_account": "sub_gm_1",
                    "accounts": {
                        "sub_gm_1": {
                            "sub": "sub_gm_1",
                            "email": "alex@example.com",
                            "name": "Alex",
                            "access_token": "tok_gm_1",
                            "refresh_token": "ref_gm_1",
                            "expires_at": self.now_ts + 3600,
                            "scope": "openid email https://www.googleapis.com/auth/gmail.modify",
                            "services": ["gmail"],
                            "added_order": 1,
                            "connected_at": "2026-12-05T00:00:00Z",
                            "updated_at": "2026-12-05T00:00:00Z",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        self.auth = g_auth.GoogleAuthManager(self.pdir, clock=lambda: self.now_ts)
        self.actions = g_actions.HeldActionStore(self.pdir, clock=lambda: self.now_ts)
        self.quota = g_quota.QuotaTracker(self.pdir, clock=lambda: self.now_ts, debounce_s=0.0)

        self.mcp_calls: list[tuple[str, dict[str, Any]]] = []
        self.rest_calls: list[tuple[str, str]] = []
        self.prompt_get_thread = False
        self.prompt_get_message = False
        self.search_returns_empty_dict = False
        self.fail_get_thread_503_once = False
        self.fail_get_thread_always = False

        # Multi-message thread matching the real Dec 9/10 bug:
        # upstream search_threads returns messageCount=1 and only msg_1 (no date/snippet).
        self.threads_db: dict[str, dict[str, Any]] = {
            "th_multi": {
                "id": "th_multi",
                "messageCount": 4,
                "viewUrl": "https://mail.google.com/mail/u/0/#inbox/th_multi",
                "messages": [
                    {
                        "id": "msg_1",
                        "threadId": "th_multi",
                        "sender": "zarrin@tryflio.ai",
                        "toRecipients": ["alex@example.com"],
                        "subject": "Please Review and Sign",
                        "date": "2026-12-09T03:48:33Z",
                        "internalDate": "1796788113000",
                        "snippet": "Hi Alex, attached is the agreement.",
                        "labelIds": ["INBOX"],
                    },
                    {
                        "id": "msg_2",
                        "threadId": "th_multi",
                        "sender": "alex@example.com",
                        "toRecipients": ["zarrin@tryflio.ai"],
                        "subject": "Re: Please Review and Sign",
                        "date": "2026-12-09T19:27:56Z",
                        "internalDate": "1796844476000",
                        "snippet": "Thanks for sending this over.",
                        "labelIds": ["SENT"],
                    },
                    {
                        "id": "msg_3",
                        "threadId": "th_multi",
                        "sender": "zarrin@tryflio.ai",
                        "toRecipients": ["alex@example.com"],
                        "subject": "Re: Please Review and Sign",
                        "date": "2026-12-09T20:16:25Z",
                        "internalDate": "1796847385000",
                        "snippet": "Thank you for being direct.",
                        "labelIds": ["INBOX"],
                    },
                    {
                        "id": "msg_4",
                        "threadId": "th_multi",
                        "sender": "alex@example.com",
                        "toRecipients": ["zarrin@tryflio.ai"],
                        "subject": "Re: Please Review and Sign",
                        "date": "2026-12-09T21:32:11Z",
                        "internalDate": "1796851931000",
                        "snippet": "Thanks for your reply.",
                        "labelIds": ["SENT"],
                    },
                ],
            },
            # Older thread inside the <1h rounding buffer before 1796758200 (2026-12-08T19:30:00Z):
            # 2026-12-08T19:15:00Z -> internalDate 1796757300000 (< 1796758200000)
            "th_older_edge": {
                "id": "th_older_edge",
                "messageCount": 1,
                "messages": [
                    {
                        "id": "msg_old",
                        "threadId": "th_older_edge",
                        "sender": "alice@example.com",
                        "subject": "Earlier note",
                        "date": "2026-12-08T19:15:00Z",
                        "internalDate": "1796757300000",
                        "snippet": "Sent 15m before the epoch cutoff.",
                        "labelIds": ["INBOX"],
                    }
                ],
            },
        }

        self.pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
        self.csv_bytes = b"col1,col2\nhello,world\n"
        self.messages_db: dict[str, dict[str, Any]] = {
            "msg_with_pdf": {
                "id": "msg_with_pdf",
                "threadId": "th_multi",
                "sender": "zarrin@tryflio.ai",
                "subject": "Please Review and Sign",
                "plaintextBody": "See attached.",
                "attachments": [
                    {
                        "id": "att_pdf_1",
                        "filename": "Flio AI Agreement .pdf",
                        "mimeType": "application/pdf",
                        "partId": "1",
                    }
                ],
                "attachmentIds": ["att_pdf_1"],
            },
            "msg_multi_att": {
                "id": "msg_multi_att",
                "threadId": "th_multi",
                "sender": "bob@example.com",
                "subject": "Two files",
                "plaintextBody": "Two attachments.",
                "attachments": [
                    {"id": "att_pdf_1", "filename": "report.pdf", "mimeType": "application/pdf", "partId": "1"},
                    {"id": "att_csv_2", "filename": "data.csv", "mimeType": "text/csv", "partId": "2"},
                ],
                "attachmentIds": ["att_pdf_1", "att_csv_2"],
            },
            "msg_no_att": {
                "id": "msg_no_att",
                "threadId": "th_multi",
                "sender": "bob@example.com",
                "subject": "Plain",
                "plaintextBody": "No files.",
            },
        }
        self.att_payloads: dict[str, bytes] = {
            "att_pdf_1": self.pdf_bytes,
            "att_csv_2": self.csv_bytes,
        }

        self.gmail_schema = [
            {
                "name": "search_threads",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "pageSize": {"type": "integer"},
                        "pageToken": {"type": "string"},
                        "includeTrash": {"type": "boolean"},
                        "view": {"type": "string"},
                    },
                },
            },
            {
                "name": "get_thread",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "threadId": {"type": "string"},
                        "messageFormat": {"type": "string"},
                    },
                },
            },
            {
                "name": "get_message",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "messageId": {"type": "string"},
                        "messageFormat": {"type": "string"},
                    },
                },
            },
        ]

        def fake_http(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float = 30.0):
            if "gmail.googleapis.com" in url:
                self.rest_calls.append((method, url))
                att_id = url.rsplit("/attachments/", 1)[-1]
                raw_b = self.att_payloads.get(att_id)
                if raw_b is None:
                    return 404, {"content-type": "application/json"}, json.dumps({"error": {"message": "Not found"}}).encode()
                b64 = base64.urlsafe_b64encode(raw_b).decode("ascii").rstrip("=")
                return 200, {"content-type": "application/json"}, json.dumps({"size": len(raw_b), "data": b64}).encode()

            rpc = json.loads((body or b"{}").decode("utf-8"))
            rid = rpc.get("id")
            if rpc.get("method") == "tools/list":
                return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": self.gmail_schema}}).encode()
            params = rpc.get("params") or {}
            tname = params.get("name")
            targs = params.get("arguments") or {}
            self.mcp_calls.append((tname, targs))

            if tname == "search_threads":
                if self.search_returns_empty_dict:
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {}}}).encode()
                # Simulate upstream gmailmcp bug: epoch queries silently return {}!
                q = str(targs.get("query") or "")
                if re.search(r"\b(?:after|before|newer|older):\d{9,13}\b", q):
                    return 200, {"content-type": "application/json"}, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {}}}).encode()
                view = str(targs.get("view") or "")
                if view == "THREAD_VIEW_IDS_ONLY":
                    th_list = [{"id": "th_multi"}, {"id": "th_older_edge"}]
                else:
                    # Simulate upstream bug: messageCount=1 + only oldest message without date/snippet
                    th_list = [
                        {
                            "id": "th_multi",
                            "messageCount": 1,
                            "messages": [
                                {
                                    "id": "msg_1",
                                    "sender": "zarrin@tryflio.ai",
                                    "subject": "Please Review and Sign",
                                    "threadId": "th_multi",
                                    "toRecipients": ["alex@example.com"],
                                }
                            ],
                        },
                        {
                            "id": "th_older_edge",
                            "messageCount": 1,
                            "messages": [
                                {
                                    "id": "msg_old",
                                    "sender": "alice@example.com",
                                    "subject": "Earlier note",
                                    "threadId": "th_older_edge",
                                }
                            ],
                        },
                    ]
                return 200, {"content-type": "application/json"}, json.dumps(
                    {"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"resultCountEstimate": str(len(th_list)), "threads": th_list}}}
                ).encode()

            if tname == "get_thread":
                if self.fail_get_thread_503_once:
                    self.fail_get_thread_503_once = False
                    return 200, {"content-type": "application/json"}, json.dumps(
                        {"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": "Service is currently unavailable."}]}}
                    ).encode()
                if self.fail_get_thread_always:
                    return 200, {"content-type": "application/json"}, json.dumps(
                        {"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": "Requested entity was not found."}]}}
                    ).encode()
                if self.prompt_get_thread:
                    return 200, {"content-type": "application/json"}, json.dumps(
                        {"jsonrpc": "2.0", "id": rid, "result": _make_input_required_result(message="Allow reading threads?", request_state="rs_gt")}
                    ).encode()
                tid = str(targs.get("threadId") or "")
                fmt = str(targs.get("messageFormat") or "PLAIN_TEXT")
                th = json.loads(json.dumps(self.threads_db[tid]))
                if fmt == "METADATA_ONLY":
                    for m in th["messages"]:
                        m.pop("subject", None)
                        m.pop("snippet", None)
                return 200, {"content-type": "application/json"}, json.dumps(
                    {"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": th}}
                ).encode()

            if tname == "get_message":
                if self.prompt_get_message:
                    return 200, {"content-type": "application/json"}, json.dumps(
                        {"jsonrpc": "2.0", "id": rid, "result": _make_input_required_result(message="Allow reading messages?", request_state="rs_gm")}
                    ).encode()
                mid = str(targs.get("messageId") or "")
                msg = self.messages_db.get(mid)
                if not msg:
                    return 200, {"content-type": "application/json"}, json.dumps(
                        {"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "isError": True, "content": [{"type": "text", "text": "Not found"}]}}
                    ).encode()
                return 200, {"content-type": "application/json"}, json.dumps(
                    {"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": msg}}
                ).encode()

            return 404, {"content-type": "application/json"}, b"{}"

        self.ws = g_ws.GoogleWorkspaceService(
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            http_raw_fn=fake_http,
            clock=lambda: self.now_ts,
            attachment_dir=self.att_dir,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_search_threads_hydrates_real_count_latest_reply_and_respects_views(self) -> None:
        # 1. Default search hydrates via get_thread(MINIMAL) and replaces buggy count=1 / msg_1 with count=4 / msg_4.
        res = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:zarrin@tryflio.ai", "max_results": 5})
        self.assertTrue(res["ok"])
        threads = res["result"]["threads"]
        th = threads[0]
        self.assertEqual(th["id"], "th_multi")
        self.assertEqual(th["messageCount"], 4)
        self.assertEqual(th["viewUrl"], "https://mail.google.com/mail/u/0/#inbox/th_multi")
        self.assertEqual(th["latestMessage"]["id"], "msg_4")
        self.assertEqual(th["latestMessage"]["sender"], "alex@example.com")
        self.assertEqual(th["latestMessage"]["date"], "2026-12-09T21:32:11Z")
        self.assertEqual(th["latestMessage"]["snippet"], "Thanks for your reply.")
        self.assertEqual(th["messages"], [th["latestMessage"]])
        self.assertEqual(th["matchedMessageId"], "msg_1")
        gt_calls = [args for name, args in self.mcp_calls if name == "get_thread"]
        self.assertEqual(len(gt_calls), 2)
        self.assertTrue(all(c["messageFormat"] == "MINIMAL" for c in gt_calls))

        # 2. THREAD_VIEW_IDS_ONLY skips get_thread completely (1 upstream call).
        self.mcp_calls.clear()
        res_ids = self.ws.dispatch_agent_tool(
            "gmail_search_threads",
            {"query": "in:inbox", "view": "THREAD_VIEW_IDS_ONLY"},
        )
        self.assertEqual([name for name, _ in self.mcp_calls], ["search_threads"])
        self.assertEqual([t["id"] for t in res_ids["result"]["threads"]], ["th_multi", "th_older_edge"])

        # 3. THREAD_VIEW_METADATA_ONLY hydrates via METADATA_ONLY and preserves upstream subject.
        self.mcp_calls.clear()
        res_meta = self.ws.dispatch_agent_tool(
            "gmail_search_threads",
            {"query": "from:zarrin@tryflio.ai", "view": "THREAD_VIEW_METADATA_ONLY"},
        )
        gt_meta = [args for name, args in self.mcp_calls if name == "get_thread"]
        self.assertTrue(all(c["messageFormat"] == "METADATA_ONLY" for c in gt_meta))
        self.assertEqual(res_meta["result"]["threads"][0]["messageCount"], 4)
        self.assertEqual(res_meta["result"]["threads"][0]["latestMessage"]["id"], "msg_4")
        self.assertEqual(res_meta["result"]["threads"][0]["latestMessage"]["subject"], "Please Review and Sign")

        # 4. If get_thread needs confirmation, search_threads degrades cleanly without crashing or creating cards.
        self.mcp_calls.clear()
        self.prompt_get_thread = True
        res_unconfirmed = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:zarrin@tryflio.ai"})
        self.assertTrue(res_unconfirmed["ok"])
        self.assertEqual(res_unconfirmed["enrichment_skipped"], "confirmation_required")
        self.assertIn("gmail_get_thread", res_unconfirmed["warning"])
        self.assertFalse(res_unconfirmed["result"]["threads"][0]["enriched"])
        self.assertEqual(self.actions.list_pending(), [])
        self.prompt_get_thread = False

        # 4b. Transient 503 during get_thread hydration retries once and succeeds; persistent error emits warning.
        self.fail_get_thread_503_once = True
        res_retry = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:zarrin@tryflio.ai"})
        self.assertEqual(res_retry["result"]["threads"][0]["messageCount"], 4)
        self.assertNotIn("warning", res_retry)

        self.fail_get_thread_always = True
        res_err = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:zarrin@tryflio.ai"})
        self.assertFalse(res_err["result"]["threads"][0]["enriched"])
        self.assertIn("Could not hydrate", res_err["warning"])
        self.fail_get_thread_always = False

        # 5. Tool description plainly documents real messageCount + latestMessage + THREAD_VIEW_IDS_ONLY.
        st_tool = next(t for t in g_mcp.TOOLS if t["name"] == "gmail_search_threads")
        self.assertIn("messageCount", st_tool["description"])
        self.assertIn("latestMessage", st_tool["description"])
        self.assertIn("THREAD_VIEW_IDS_ONLY", st_tool["inputSchema"]["properties"]["view"]["description"])

    def test_epoch_date_query_translation_exact_filter_and_validation(self) -> None:
        # 1. after:1796758200 (41h before now_ts=1796905800) translates to newer_than:41h and exact-filters out th_older_edge!
        res = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "after:1796758200", "max_results": 5})
        self.assertTrue(res["ok"])
        self.assertEqual(res["query_translated"], "newer_than:41h")
        st_args = next(args for name, args in self.mcp_calls if name == "search_threads")
        self.assertEqual(st_args["query"], "newer_than:41h")
        self.assertEqual([t["id"] for t in res["result"]["threads"]], ["th_multi"])
        self.assertEqual(res["result"]["threads"][0]["messageCount"], 4)

        # 2. before:<epoch> translates to timezone-safe YYYY/MM/DD (+2d) and filters to earliest_ms < before_ms.
        self.mcp_calls.clear()
        res_before = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "before:1796758200", "max_results": 5})
        self.assertEqual(res_before["query_translated"], "before:2026/12/10")
        self.assertEqual([t["id"] for t in res_before["result"]["threads"]], ["th_older_edge"])

        # 3. Pure translator edge cases: >30d epoch, 13-digit ms, ISO-8601, quotes untouched, OR approximate, invalid digits error.
        tr_old = g_ws._translate_gmail_epoch_query("from:alice after:1700000000", now_ts=self.now_ts)
        self.assertTrue(tr_old["translated"])
        self.assertEqual(tr_old["query"], "from:alice after:2023/11/13")
        self.assertEqual(tr_old["after_ms"], 1700000000000)

        tr_ms = g_ws._translate_gmail_epoch_query("newer:1796758200000", now_ts=self.now_ts)
        self.assertEqual(tr_ms["query"], "newer_than:41h")
        self.assertEqual(tr_ms["after_ms"], 1796758200000)

        tr_iso = g_ws._translate_gmail_epoch_query("after:2026-12-08T19:30:00Z", now_ts=self.now_ts)
        self.assertEqual(tr_iso["query"], "newer_than:41h")
        self.assertEqual(tr_iso["after_ms"], 1796758200000)

        tr_quoted = g_ws._translate_gmail_epoch_query('subject:"after:1796758200" after:2026/12/08', now_ts=self.now_ts)
        self.assertFalse(tr_quoted["translated"])
        self.assertEqual(tr_quoted["query"], 'subject:"after:1796758200" after:2026/12/08')

        tr_or = g_ws._translate_gmail_epoch_query("from:a OR after:1796758200", now_ts=self.now_ts)
        self.assertTrue(tr_or["translated"])
        self.assertTrue(tr_or["approximate"])
        self.assertIsNone(tr_or["after_ms"])

        with self.assertRaises(g_ws.GoogleToolError) as bad_ctx:
            self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "after:12345"})
        self.assertEqual(bad_ctx.exception.code, "invalid_query")
        self.assertEqual(bad_ctx.exception.status, 400)

        # 4. Empty upstream `{}` normalizes cleanly to `{"threads": []}`.
        self.search_returns_empty_dict = True
        res_empty = self.ws.dispatch_agent_tool("gmail_search_threads", {"query": "from:nobody@example.com"})
        self.assertEqual(res_empty["result"], {"threads": []})

    def test_get_attachment_mcp_first_private_temp_and_guards(self) -> None:
        # 0. Tool registered in google_mcp.TOOLS with account param.
        att_tool = next(t for t in g_mcp.TOOLS if t["name"] == "gmail_get_attachment")
        self.assertIn("message_id", att_tool["inputSchema"]["properties"])
        self.assertIn("account", att_tool["inputSchema"]["properties"])

        # 1. MCP elicitation blocks REST download (zero REST calls when get_message prompts!).
        self.prompt_get_message = True
        held = self.ws.dispatch_agent_tool(
            "gmail_get_attachment",
            {"message_id": "msg_with_pdf"},
            hold_confirmation=False,
        )
        self.assertTrue(held["needs_confirmation"])
        self.assertEqual(self.rest_calls, [])
        self.prompt_get_message = False

        # 2. Seed an expired file (>24h old) to verify automatic pruning on download.
        self.att_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        stale_file = self.att_dir / "old_stale.pdf"
        stale_file.write_bytes(b"old")
        old_mtime = self.now_ts - (25 * 3600)
        os.utime(stale_file, (old_mtime, old_mtime))

        # 3. Single-attachment message auto-selects when selector omitted, writes 0600 file in 0700 dir.
        res_pdf = self.ws.dispatch_agent_tool("gmail_get_attachment", {"message_id": "msg_with_pdf"})
        self.assertTrue(res_pdf["ok"])
        info = res_pdf["result"]
        p = Path(info["path"])
        self.assertTrue(p.is_file())
        self.assertEqual(p.read_bytes(), self.pdf_bytes)
        self.assertEqual(info["size_bytes"], len(self.pdf_bytes))
        self.assertEqual(info["mime_type"], "application/pdf")
        self.assertTrue(p.name.endswith(".pdf"))
        self.assertNotIn("text_content", info)
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.att_dir.stat().st_mode), 0o700)
        self.assertFalse(stale_file.exists())

        # 4. Multi-attachment message: missing selector raises 400 listing options; filename & part_id work; CSV gets text_content.
        with self.assertRaises(g_ws.GoogleToolError) as multi_ctx:
            self.ws.dispatch_agent_tool("gmail_get_attachment", {"message_id": "msg_multi_att"})
        self.assertEqual(multi_ctx.exception.code, "missing_argument")
        self.assertIn("report.pdf", str(multi_ctx.exception))
        self.assertIn("data.csv", str(multi_ctx.exception))

        res_csv = self.ws.dispatch_agent_tool(
            "gmail_get_attachment",
            {"message_id": "msg_multi_att", "filename": "DATA.CSV"},
        )
        self.assertEqual(res_csv["result"]["text_content"], "col1,col2\nhello,world\n")
        self.assertEqual(Path(res_csv["result"]["path"]).read_bytes(), self.csv_bytes)

        res_part = self.ws.dispatch_agent_tool(
            "gmail_get_attachment",
            {"message_id": "msg_multi_att", "part_id": "1"},
        )
        self.assertEqual(Path(res_part["result"]["path"]).read_bytes(), self.pdf_bytes)

        # 5. Unverified/unknown attachment_id is refused (404) BEFORE any REST call.
        self.rest_calls.clear()
        with self.assertRaises(g_ws.GoogleToolError) as nf_ctx:
            self.ws.dispatch_agent_tool(
                "gmail_get_attachment",
                {"message_id": "msg_with_pdf", "attachment_id": "att_forged"},
            )
        self.assertEqual(nf_ctx.exception.code, "attachment_not_found")
        self.assertEqual(self.rest_calls, [])

        # 6. Message with no attachments raises 404.
        with self.assertRaises(g_ws.GoogleToolError) as none_ctx:
            self.ws.dispatch_agent_tool("gmail_get_attachment", {"message_id": "msg_no_att"})
        self.assertEqual(none_ctx.exception.code, "attachment_not_found")

        # 7. Refuses symlinked attachment directory and any directory inside the vault.
        link_dir = Path(self.tmp.name) / "link_att"
        link_dir.symlink_to(self.att_dir)
        self.ws._attachment_dir = link_dir
        with self.assertRaises(g_ws.GoogleToolError) as sym_ctx:
            self.ws.dispatch_agent_tool("gmail_get_attachment", {"message_id": "msg_with_pdf"})
        self.assertEqual(sym_ctx.exception.code, "unsafe_attachment_dir")

        vault_sub = Path(self.tmp.name) / "fake_vault" / "attachments"
        with unittest.mock.patch.dict(os.environ, {"LOAM_VAULT": str(Path(self.tmp.name) / "fake_vault")}):
            self.ws._attachment_dir = vault_sub
            with self.assertRaises(g_ws.GoogleToolError) as v_ctx:
                self.ws.dispatch_agent_tool("gmail_get_attachment", {"message_id": "msg_with_pdf"})
            self.assertEqual(v_ctx.exception.code, "unsafe_attachment_dir")


class TestGoogleGmailCompanionDraftLifecycle(unittest.TestCase):
    """Tests for google 1.5.2: companion Gmail draft cleanup on approve, cancel/dismiss/expire, failed send, and manual drafts."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.pdir = root / "private"
        self.hdir = root / "hosted"
        self.pdir.mkdir(parents=True)
        self.hdir.mkdir(parents=True)
        self.now_ts = 1797160000.0

        (self.pdir / "tokens.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "default_account": "sub_primary",
                    "accounts": {
                        "sub_primary": {
                            "sub": "sub_primary",
                            "email": "primary@example.com",
                            "name": "Primary",
                            "access_token": "tok_primary",
                            "refresh_token": "ref_primary",
                            "expires_at": self.now_ts + 365 * 86400,
                            "scope": "openid email https://www.googleapis.com/auth/gmail.modify",
                            "services": ["gmail"],
                            "added_order": 1,
                            "connected_at": "2026-12-05T00:00:00Z",
                            "updated_at": "2026-12-05T00:00:00Z",
                        },
                        "sub_second": {
                            "sub": "sub_second",
                            "email": "second@example.com",
                            "name": "Second",
                            "access_token": "tok_second",
                            "refresh_token": "ref_second",
                            "expires_at": self.now_ts + 365 * 86400,
                            "scope": "openid email https://www.googleapis.com/auth/gmail.modify",
                            "services": ["gmail"],
                            "added_order": 2,
                            "connected_at": "2026-12-05T00:00:00Z",
                            "updated_at": "2026-12-05T00:00:00Z",
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        self.gw = _FakeLoamCardsGateway()
        self.cards = g_cards.LoamCardsClient(self.gw.url)
        self.auth = g_auth.GoogleAuthManager(self.pdir, clock=lambda: self.now_ts)
        self.actions = g_actions.HeldActionStore(self.pdir, clock=lambda: self.now_ts)
        self.quota = g_quota.QuotaTracker(self.pdir, clock=lambda: self.now_ts, debounce_s=0.0)

        self.draft_seq = 0
        self.drafts: dict[str, dict[str, Any]] = {}
        self.sent_messages: list[dict[str, Any]] = []
        self.rest_deletes: list[tuple[str, str, int]] = []
        self.rest_draft_sends: list[str] = []
        self.prompt_send_rounds = 0
        self.fail_send_mode: str | None = None

        live_gmail_tools = [
            {
                "name": "create_draft",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "to": {"type": "array", "items": {"type": "string"}},
                        "cc": {"type": "array", "items": {"type": "string"}},
                        "bcc": {"type": "array", "items": {"type": "string"}},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                        "replyToMessageId": {"type": "string"},
                    },
                },
            },
            {
                "name": "send_message",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "to": {"type": "array", "items": {"type": "string"}},
                        "cc": {"type": "array", "items": {"type": "string"}},
                        "bcc": {"type": "array", "items": {"type": "string"}},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                        "draftId": {"type": "string"},
                        "replyThreadId": {"type": "string"},
                        "replyToMessageId": {"type": "string"},
                    },
                },
            },
            {
                "name": "reply",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "messageId": {"type": "string"},
                        "body": {"type": "string"},
                        "to": {"type": "array", "items": {"type": "string"}},
                        "cc": {"type": "array", "items": {"type": "string"}},
                        "bcc": {"type": "array", "items": {"type": "string"}},
                        "replyAll": {"type": "boolean"},
                    },
                },
            },
            {
                "name": "forward",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "messageId": {"type": "string"},
                        "forwardText": {"type": "string"},
                        "to": {"type": "array", "items": {"type": "string"}},
                        "cc": {"type": "array", "items": {"type": "string"}},
                        "bcc": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
        ]

        def fake_http(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float = 30.0):
            auth_hdr = headers.get("Authorization", "")
            if url.startswith("https://gmail.googleapis.com/gmail/v1/users/me/drafts/send") and method == "POST":
                doc = json.loads(body.decode("utf-8")) if body else {}
                did = str(doc.get("id") or "")
                self.rest_draft_sends.append(did)
                self.drafts.pop(did, None)
                return 200, {"content-type": "application/json"}, json.dumps({"id": f"msg_from_{did}"}).encode()
            if method == "DELETE" and url.startswith("https://gmail.googleapis.com/gmail/v1/users/me/drafts/"):
                did = urllib.parse.unquote(url.rsplit("/", 1)[-1])
                existed = self.drafts.pop(did, None) is not None
                code = 204 if existed else 404
                self.rest_deletes.append((did, auth_hdr, code))
                return code, {"content-type": "application/json"}, b"" if code == 204 else b'{"error":{"message":"Not Found"}}'

            parsed = json.loads(body.decode("utf-8")) if body else {}
            rid = parsed.get("id", 1)
            m = parsed.get("method")
            if m == "tools/list":
                return (
                    200,
                    {"content-type": "application/json"},
                    json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": live_gmail_tools}}).encode(),
                )
            params = parsed.get("params") or {}
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            meta = params.get("_meta") or {}
            in_resp = meta.get("inputResponses") or {}

            if tname == "create_draft":
                self.draft_seq += 1
                did = f"r_draft_{self.draft_seq}"
                self.drafts[did] = {"id": did, "args": dict(targs), "auth": auth_hdr}
                return (
                    200,
                    {"content-type": "application/json"},
                    json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"id": did}}}).encode(),
                )

            if tname in ("send_message", "reply", "forward"):
                # Handle decline / deny response
                for v in in_resp.values():
                    if isinstance(v, dict) and v.get("action") == "decline":
                        return (
                            200,
                            {"content-type": "application/json"},
                            json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "User declined the confirmation request."}]}}).encode(),
                        )
                    content = v.get("content") if isinstance(v, dict) else {}
                    if isinstance(content, dict) and any(str(cv).upper().startswith("DENY") for cv in content.values()):
                        return (
                            200,
                            {"content-type": "application/json"},
                            json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "User declined the confirmation request."}]}}).encode(),
                        )

                if self.prompt_send_rounds > 0:
                    self.prompt_send_rounds -= 1
                    return (
                        200,
                        {"content-type": "application/json"},
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": rid,
                                "result": _make_input_required_result(
                                    message=f"Confirm {tname}?",
                                    request_state=f"rs_{tname}_{self.prompt_send_rounds}",
                                    enum_vals=["ALLOW_ONCE", "DENY_ONCE"],
                                    enum_names=["Allow once", "Don't allow"],
                                ),
                            }
                        ).encode(),
                    )

                if self.fail_send_mode == "service_unavailable":
                    return (
                        503,
                        {"content-type": "application/json"},
                        b'{"error":{"message":"Service temporarily unavailable"}}',
                    )
                if self.fail_send_mode == "mcp_error":
                    return (
                        200,
                        {"content-type": "application/json"},
                        json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "Invalid recipient address"}]}}).encode(),
                    )
                if self.fail_send_mode == "admin_policy_block":
                    return (
                        200,
                        {"content-type": "application/json"},
                        json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "Your administrator has blocked third-party agents from performing this action."}]}}).encode(),
                    )

                if tname == "send_message" and targs.get("draftId"):
                    did = str(targs["draftId"])
                    if did not in self.drafts:
                        return (
                            200,
                            {"content-type": "application/json"},
                            json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": f"Draft {did} not found"}]}}).encode(),
                        )
                    consumed = self.drafts.pop(did)
                    self.sent_messages.append({"tool": "send_message", "draftId": did, "draft_args": consumed["args"], "auth": auth_hdr})
                    return (
                        200,
                        {"content-type": "application/json"},
                        json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"id": f"sent_{did}", "threadId": "th_sent"}}}).encode(),
                    )

                self.sent_messages.append({"tool": tname, "args": dict(targs), "auth": auth_hdr})
                return (
                    200,
                    {"content-type": "application/json"},
                    json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "structuredContent": {"id": f"sent_{len(self.sent_messages)}", "threadId": "th_sent"}}}).encode(),
                )

            return 404, {"content-type": "application/json"}, b'{"error":"not_found"}'

        self.ws = g_ws.GoogleWorkspaceService(
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            cards=self.cards,
            http_raw_fn=fake_http,
            clock=lambda: self.now_ts,
        )
        self.srv = g_main.make_google_server(
            "127.0.0.1",
            0,
            private_dir=self.pdir,
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            cards=self.cards,
            workspace=self.ws,
        )
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.tmp.cleanup()

    def test_approve_send_reply_forward_leaves_no_companion_draft(self) -> None:
        # 1. Standard gmail_send: sends the companion draft via send_message(draftId=...) — zero orphan, zero redundant REST delete.
        p_send = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Hello", "body": "Checking in"},
            agent="nora",
        )
        did_send = p_send["action"]["draft_id"]
        self.assertIn(did_send, self.drafts)
        code, _, raw = _http_call("POST", f"{self.base}/actions/{p_send['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["executed"])
        self.assertEqual(self.drafts, {})
        self.assertEqual(self.sent_messages[-1]["draftId"], did_send)
        self.assertEqual(self.rest_deletes, [])

        # 2. Thread-only gmail_send (thread_id without message_id): sends with replyThreadId and deletes companion draft.
        p_th = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Re: Hi", "body": "Threaded note", "thread_id": "th_99"},
            agent="nora",
        )
        did_th = p_th["action"]["draft_id"]
        self.assertIn(did_th, self.drafts)
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p_th['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertEqual(self.drafts, {})
        self.assertEqual(self.sent_messages[-1]["args"].get("replyThreadId"), "th_99")
        self.assertEqual(self.rest_deletes[-1][0], did_th)

        # 3. Direct gmail_reply on second account: sends via native `reply` (preserving threading) and deletes companion draft with second account token.
        p_rep = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "msg_abc", "to": "alice@example.com", "subject": "Re: Plan", "body": "Sounds good!", "account": "second@example.com"},
            agent="nora",
        )
        did_rep = p_rep["action"]["draft_id"]
        self.assertIn(did_rep, self.drafts)
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p_rep['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertEqual(self.drafts, {})
        self.assertEqual(self.sent_messages[-1]["tool"], "reply")
        self.assertEqual(self.sent_messages[-1]["args"]["messageId"], "msg_abc")
        self.assertEqual(self.sent_messages[-1]["auth"], "Bearer tok_second")
        self.assertEqual(self.rest_deletes[-1], (did_rep, "Bearer tok_second", 204))

        # 4. Two-stage gmail_reply with Google MCP confirmation + re-prompt round: draft stays until final replay succeeds, then deleted!
        self.prompt_send_rounds = 2
        p_rep2 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "msg_xyz", "body": "Confirmed reply", "account": "second@example.com"},
            agent="nora",
        )
        did_rep2 = p_rep2["action"]["draft_id"]
        self.assertIn(did_rep2, self.drafts)
        # Stage 1 approve -> replaced by google_confirmation; companion draft MUST still exist.
        code, _, raw1 = _http_call("POST", f"{self.base}/actions/{p_rep2['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        d1 = json.loads(raw1)
        self.assertTrue(d1["needs_confirmation"])
        self.assertIn(did_rep2, self.drafts)
        conf_id = d1["action_id"]
        # Stage 2 first click -> re-prompted in place; companion draft MUST still exist.
        code, _, raw2 = _http_call("POST", f"{self.base}/actions/{conf_id}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw2)["reprompted"])
        self.assertIn(did_rep2, self.drafts)
        # Stage 2 second click -> reply succeeds -> companion draft deleted!
        code, _, raw3 = _http_call("POST", f"{self.base}/actions/{conf_id}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw3)["executed"])
        self.assertEqual(self.drafts, {})
        self.assertEqual(self.rest_deletes[-1], (did_rep2, "Bearer tok_second", 204))

        # 5. gmail_forward: sends via native `forward` (with forwardText) and deletes companion draft.
        p_fwd = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "forward", "message_id": "msg_fwd_1", "to": "carol@example.com", "body": "Passing this along"},
            agent="nora",
        )
        did_fwd = p_fwd["action"]["draft_id"]
        self.assertIn(did_fwd, self.drafts)
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p_fwd['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertEqual(self.drafts, {})
        self.assertEqual(self.sent_messages[-1]["tool"], "forward")
        self.assertEqual(self.sent_messages[-1]["args"]["messageId"], "msg_fwd_1")
        self.assertEqual(self.sent_messages[-1]["args"]["forwardText"], "Passing this along")
        self.assertEqual(self.rest_deletes[-1][0], did_fwd)
        # 5b. Two-stage gmail_send with draftId confirmation: sends draft directly on replay with zero redundant REST delete.
        self.prompt_send_rounds = 1
        deletes_before = len(self.rest_deletes)
        p_send2 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Two stage", "body": "Confirm send"},
            agent="nora",
        )
        did_send2 = p_send2["action"]["draft_id"]
        self.assertIn(did_send2, self.drafts)
        code, _, raw_s1 = _http_call("POST", f"{self.base}/actions/{p_send2['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        conf_s2 = json.loads(raw_s1)["action_id"]
        self.assertIn(did_send2, self.drafts)
        code, _, raw_s2 = _http_call("POST", f"{self.base}/actions/{conf_s2}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw_s2)["executed"])
        self.assertEqual(self.drafts, {})
        self.assertEqual(self.sent_messages[-1]["draftId"], did_send2)
        self.assertEqual(len(self.rest_deletes), deletes_before)

        # Quota tracked for Gmail calls including companion draft cleanup.
        self.assertGreater(self.quota.today()["products"]["gmail"]["requests"], 0)

    def test_cancel_dismiss_deny_retire_and_expire_remove_companion_draft(self) -> None:
        # 1. Agent cancel (google_cancel_pending_action) removes companion draft.
        p1 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "m1", "body": "Cancel me"},
            agent="nora",
        )
        d1 = p1["action"]["draft_id"]
        self.assertIn(d1, self.drafts)
        c1 = self.ws.dispatch_agent_tool("google_cancel_pending_action", {"action_id": p1["action"]["id"]})
        self.assertTrue(c1["removed"])
        self.assertNotIn(d1, self.drafts)

        # 2. Owner dismiss (/actions/<id>/dismiss) removes companion draft.
        p2 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Hi", "body": "Dismiss me"},
            agent="nora",
        )
        d2 = p2["action"]["draft_id"]
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p2['action']['id']}/dismiss", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertNotIn(d2, self.drafts)

        # 3. Two-stage confirmation: owner DENY_ONCE removes companion draft.
        self.prompt_send_rounds = 1
        p3 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "m3", "body": "Deny me"},
            agent="nora",
        )
        d3 = p3["action"]["draft_id"]
        code, _, raw = _http_call("POST", f"{self.base}/actions/{p3['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        conf3 = json.loads(raw)["action_id"]
        self.assertIn(d3, self.drafts)
        code, _, raw_deny = _http_call("POST", f"{self.base}/actions/{conf3}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "DENY_ONCE"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw_deny)["denied"])
        self.assertNotIn(d3, self.drafts)

        # 4. Two-stage confirmation: agent cancel (retire_action) removes companion draft.
        self.prompt_send_rounds = 1
        p4 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "send", "to": "bob@example.com", "subject": "Hi", "body": "Retire me"},
            agent="nora",
        )
        d4 = p4["action"]["draft_id"]
        code, _, raw = _http_call("POST", f"{self.base}/actions/{p4['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        conf4 = json.loads(raw)["action_id"]
        self.assertIn(d4, self.drafts)
        c4 = self.ws.dispatch_agent_tool("google_cancel_pending_action", {"action_id": conf4})
        self.assertTrue(c4["removed"])
        self.assertNotIn(d4, self.drafts)

        # 5. Expiration: held send expires after 7 days -> companion draft AND card removed.
        p5 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "m5", "body": "Expire me"},
            agent="nora",
            thread_id="th_exp",
        )
        d5 = p5["action"]["draft_id"]
        cid5 = p5.get("card_id")
        self.assertIn(d5, self.drafts)
        self.assertTrue(cid5 and cid5 in self.gw.cards)
        self.now_ts += g_actions.ACTION_TTL_S + 5.0
        self.assertEqual(self.actions.list_pending(), [])
        self.assertNotIn(d5, self.drafts)
        self.assertNotIn(cid5, self.gw.cards)

        # 6. Expiration: stage-2 google_confirmation expires after 24h -> companion draft removed.
        self.prompt_send_rounds = 1
        p6 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "m6", "body": "Expire confirm"},
            agent="nora",
        )
        d6 = p6["action"]["draft_id"]
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p6['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertIn(d6, self.drafts)
        self.now_ts += g_actions.CONFIRMATION_TTL_S + 5.0
        self.assertEqual(self.actions.prune_expired(), 1)
        self.assertNotIn(d6, self.drafts)

        # 7. Manually deleted draft (404 on DELETE) does not break approve or dismiss.
        p7 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "m7", "body": "Already deleted draft"},
            agent="nora",
        )
        d7 = p7["action"]["draft_id"]
        self.drafts.pop(d7)
        code, _, raw7 = _http_call("POST", f"{self.base}/actions/{p7['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw7)["executed"])
        self.assertEqual(self.rest_deletes[-1][0], d7)
        self.assertEqual(self.rest_deletes[-1][2], 404)

    def test_failed_send_preserves_companion_draft_and_never_bypasses_error(self) -> None:
        # 1. Stage-1 send failure (503 service unavailable) keeps held action AND keeps companion draft!
        p1 = self.ws.dispatch_agent_tool(
            "gmail_propose_send",
            {"kind": "reply", "message_id": "m_fail_1", "body": "Important reply"},
            agent="nora",
        )
        d1 = p1["action"]["draft_id"]
        self.fail_send_mode = "service_unavailable"
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p1['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 503)
        self.assertIn(d1, self.drafts)
        self.assertEqual(self.rest_draft_sends, [])
        self.assertEqual(self.rest_deletes, [])
        self.assertEqual(len(self.actions.list_pending()), 1)

        # 2. Stage-1 MCP tool error (400 invalid recipient) keeps draft untouched (never falls back to drafts.send).
        self.fail_send_mode = "mcp_error"
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p1['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 400)
        self.assertIn(d1, self.drafts)
        self.assertEqual(self.rest_draft_sends, [])
        self.assertEqual(self.rest_deletes, [])

        # 3. Stage-2 confirmation failure (mcp_error AND admin_policy_block) keeps companion draft untouched!
        self.fail_send_mode = None
        self.prompt_send_rounds = 1
        code, _, raw = _http_call("POST", f"{self.base}/actions/{p1['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        conf_id = json.loads(raw)["action_id"]
        self.assertIn(d1, self.drafts)

        self.fail_send_mode = "mcp_error"
        code, _, _ = _http_call("POST", f"{self.base}/actions/{conf_id}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 400)
        self.assertIn(d1, self.drafts)
        self.assertEqual(self.rest_deletes, [])

        self.fail_send_mode = "admin_policy_block"
        code, _, _ = _http_call("POST", f"{self.base}/actions/{conf_id}/approve", headers=OWNER_BROWSER_HEADERS, body={"choice": "ALLOW_ONCE"})
        self.assertEqual(code, 403)
        self.assertIn(d1, self.drafts)
        self.assertEqual(self.rest_deletes, [])

    def test_agent_created_drafts_via_gmail_create_draft_are_never_touched(self) -> None:
        # 1. Agent creates two drafts explicitly via gmail_create_draft.
        r1 = self.ws.dispatch_agent_tool(
            "gmail_create_draft",
            {"to": "friend@example.com", "subject": "Keep me", "body": "Intentional draft 1"},
            agent="nora",
        )
        manual_1 = r1["result"]["id"]
        r2 = self.ws.dispatch_agent_tool(
            "gmail_create_draft",
            {"to": "friend@example.com", "subject": "Propose later", "body": "Intentional draft 2"},
            agent="nora",
        )
        manual_2 = r2["result"]["id"]
        self.assertIn(manual_1, self.drafts)
        self.assertIn(manual_2, self.drafts)

        # 2. Passing manual_2 as explicit draft_id to gmail_propose_send and dismissing MUST NOT delete manual_2!
        p_dis = self.ws.dispatch_agent_tool("gmail_propose_send", {"kind": "send", "draft_id": manual_2}, agent="nora")
        code, _, _ = _http_call("POST", f"{self.base}/actions/{p_dis['action']['id']}/dismiss", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertIn(manual_2, self.drafts)
        self.assertIn(manual_1, self.drafts)
        self.assertEqual(self.rest_deletes, [])

        # 3. Passing manual_2 and cancelling MUST NOT delete manual_2!
        p_can = self.ws.dispatch_agent_tool("gmail_propose_send", {"kind": "send", "draft_id": manual_2}, agent="nora")
        self.ws.dispatch_agent_tool("google_cancel_pending_action", {"action_id": p_can["action"]["id"]})
        self.assertIn(manual_2, self.drafts)
        self.assertEqual(self.rest_deletes, [])

        # 4. Passing manual_2 and letting it expire MUST NOT delete manual_2!
        self.ws.dispatch_agent_tool("gmail_propose_send", {"kind": "send", "draft_id": manual_2}, agent="nora")
        self.now_ts += g_actions.ACTION_TTL_S + 5.0
        self.assertEqual(self.actions.prune_expired(), 1)
        self.assertIn(manual_2, self.drafts)
        self.assertEqual(self.rest_deletes, [])

        # 5. Passing manual_2 and approving sends manual_2 itself, while manual_1 stays completely untouched!
        p_ok = self.ws.dispatch_agent_tool("gmail_propose_send", {"kind": "send", "draft_id": manual_2}, agent="nora")
        code, _, raw_ok = _http_call("POST", f"{self.base}/actions/{p_ok['action']['id']}/approve", headers=OWNER_BROWSER_HEADERS, body={})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw_ok)["executed"])
        self.assertEqual(self.sent_messages[-1]["draftId"], manual_2)
        self.assertNotIn(manual_2, self.drafts)
        self.assertIn(manual_1, self.drafts)
        self.assertEqual(self.rest_deletes, [])


if __name__ == "__main__":
    unittest.main()


class TestSelfHostedDirectClient(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.priv = self.root / "private"
        self.priv.mkdir()
        self.now = 1_800_000_000.0
        self.google_calls: list[tuple[str, str, dict[str, str]]] = []

        def fake_http(method: str, url: str, *, headers=None, json_body=None, form_body=None, timeout_s=20.0):
            self.google_calls.append((method, url, dict(form_body or {})))
            if url == g_auth.GOOGLE_TOKEN_URI:
                if (form_body or {}).get("grant_type") == "authorization_code":
                    return 200, {
                        "access_token": "ya29.direct-access-1",
                        "refresh_token": "1//direct-refresh-1",
                        "expires_in": 3600,
                        "scope": "openid email https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/calendar",
                    }
                if (form_body or {}).get("grant_type") == "refresh_token":
                    return 200, {
                        "access_token": "ya29.direct-access-2",
                        "expires_in": 3600,
                    }
            if url == g_auth.GOOGLE_USERINFO_URI:
                return 200, {"sub": "sub_self_1", "email": "self@example.org", "name": "Self Owner"}
            if url == g_auth.GOOGLE_REVOKE_URI:
                return 200, {}
            return 404, {"error": "unexpected"}

        self.auth = g_auth.GoogleAuthManager(self.priv, http_fn=fake_http, clock=lambda: self.now)
        self.actions = g_actions.HeldActionStore(self.priv, clock=lambda: self.now, notifier=None)
        self.quota = g_quota.QuotaTracker(self.priv, clock=lambda: self.now)
        self.ws = g_ws.GoogleWorkspaceService(auth=self.auth, actions=self.actions, quota=self.quota)
        self.srv = g_main.make_google_server(
            "127.0.0.1",
            0,
            private_dir=self.priv,
            auth=self.auth,
            actions=self.actions,
            quota=self.quota,
            workspace=self.ws,
        )
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.port}"
        self.owner_headers = {
            "X-Loam-Google-Confirm": "owner",
            "X-Forwarded-Prefix": "/x/google",
            "Origin": "https://self.example.org",
            "Sec-Fetch-Site": "same-origin",
        }

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._tmp.cleanup()

    def test_save_connect_refresh_and_remove_direct_client(self) -> None:
        # 1. Starts unconfigured with relay_configured=False
        code, _, raw = _http_call("GET", f"{self.base}/status")
        self.assertEqual(code, 200)
        st = json.loads(raw)
        self.assertEqual(st["status"], "not_configured")
        self.assertIs(st["relay_configured"], False)
        self.assertEqual(st["direct_client"], {"configured": False})

        # 2. Direct /direct-client without owner headers is refused (403)
        code, _, _ = _http_call("POST", f"{self.base}/direct-client", body={"client_json": SAMPLE_CLIENT_JSON})
        self.assertEqual(code, 403)

        # 3. Desktop app client JSON is rejected clearly
        desktop_json = json.dumps({"installed": {"client_id": "abc", "client_secret": "xyz"}})
        code, _, raw = _http_call(
            "POST", f"{self.base}/direct-client", headers=self.owner_headers, body={"client_json": desktop_json}
        )
        self.assertEqual(code, 400)
        self.assertEqual(json.loads(raw)["code"], "wrong_client_type")

        # 4. Non-Google auth_uri/token_uri is rejected
        bad_host = json.dumps({
            "web": {
                "client_id": "abc.apps.googleusercontent.com",
                "client_secret": "sec-123",
                "token_uri": "https://evil.example.net/token",
            }
        })
        code, _, _ = _http_call(
            "POST", f"{self.base}/direct-client", headers=self.owner_headers, body={"client_json": bad_host}
        )
        self.assertEqual(code, 400)

        # 5. Valid Web client JSON saves with 0600, never leaks client_secret, and switches to direct_byo
        code, _, raw = _http_call(
            "POST", f"{self.base}/direct-client", headers=self.owner_headers, body={"client_json": SAMPLE_CLIENT_JSON}
        )
        self.assertEqual(code, 200)
        self.assertNotIn("GOCSPX-relay-secret-never-on-box", raw)
        saved = json.loads(raw)
        self.assertTrue(saved["direct_client"]["configured"])
        self.assertEqual(saved["direct_client"]["project_id"], "demo-google-project")
        self.assertEqual(saved["state"]["status"], "disconnected")
        self.assertEqual(saved["state"]["mode"], "direct_byo")
        cpath = self.priv / "direct_client.json"
        self.assertTrue(cpath.is_file())
        self.assertEqual(stat.S_IMODE(cpath.stat().st_mode), 0o600)

        # 6. Full OAuth connect -> callback (even with loopback Host) -> exchange -> refresh -> disconnect
        code, _, raw = _http_call(
            "POST", f"{self.base}/connect/start", headers={"Origin": "https://self.example.org"}, body={}
        )
        self.assertEqual(code, 200)
        auth_url = json.loads(raw)["auth_url"]
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(auth_url).query)
        self.assertEqual(qs["redirect_uri"], ["https://self.example.org/x/google/oauth/callback"])
        nonce = qs["state"][0]

        # Callback hits loopback server without Origin header — exchange MUST still use https://self.example.org!
        code, hdrs, _ = _http_call(
            "GET", f"{self.base}/oauth/callback?code=direct_code_1&state={urllib.parse.quote(nonce)}"
        )
        self.assertEqual(code, 302)
        self.assertIn("loam_google_return=connected", hdrs["location"])
        token_posts = [f for _, u, f in self.google_calls if u == g_auth.GOOGLE_TOKEN_URI]
        self.assertEqual(token_posts[0]["redirect_uri"], "https://self.example.org/x/google/oauth/callback")

        # Refresh works directly against Google
        self.now += 4000
        tok = self.auth.get_valid_access_token()
        self.assertEqual(tok, "ya29.direct-access-2")

        # Remove client JSON works (owner-only)
        code, _, _ = _http_call("POST", f"{self.base}/direct-client/remove", body={})
        self.assertEqual(code, 403)
        code, _, raw = _http_call("POST", f"{self.base}/direct-client/remove", headers=self.owner_headers, body={})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["removed"])
        self.assertFalse(cpath.exists())

    def test_relay_mode_refuses_direct_client_writes_and_pins_relay_host(self) -> None:
        (self.priv / "box.token").write_text("box-tok-1\n", encoding="utf-8")
        # Non-allowed relay host in relay.json is ignored in favor of default join.myloam.space
        (self.priv / "relay.json").write_text(json.dumps({"relay_url": "https://evil.example.net"}), encoding="utf-8")
        self.assertEqual(self.auth.relay_backend.relay_url(), g_auth.DEFAULT_RELAY_URL)
        # Saving direct client while relay is configured is refused with 409
        code, _, raw = _http_call(
            "POST", f"{self.base}/direct-client", headers=self.owner_headers, body={"client_json": SAMPLE_CLIENT_JSON}
        )
        self.assertEqual(code, 409)
        self.assertEqual(json.loads(raw)["code"], "relay_active")
