#!/usr/bin/env python3
"""Google tools for Loam agents: lightweight pure-stdlib stdio MCP server
(JSON-RPC 2.0, newline-delimited, threaded tool dispatch, ~7 MB PSS at rest).

Calls the `google` plugin server on loopback (`LOAM_PLUGIN_URL`), transparently
waking it on demand through Loam's plugin gateway. Never reads tokens directly,
never imports heavy libraries, and never exposes direct send/reply/forward/RSVP/share
calls without owner approval.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.error
import urllib.request
from typing import Any

PROTOCOL = "2025-06-18"
URL = (os.environ.get("LOAM_PLUGIN_URL") or "").rstrip("/")
AGENT = os.environ.get("LOAM_AGENT") or os.environ.get("LOAM_LANE") or "agent"

_OUT_LOCK = threading.Lock()
_WORKERS_LOCK = threading.Lock()
_WORKERS: set[threading.Thread] = set()

_ACCOUNT_PROP: dict[str, Any] = {
    "type": "string",
    "description": "Account email (default if omitted).",
}


_CONFIRM_HINT = " May need owner OK; retry after."


def _tool(
    name: str,
    description: str,
    properties: dict[str, Any] | None = None,
    required: list[str] | None = None,
    *,
    confirmable: bool = True,
) -> dict[str, Any]:
    props: dict[str, Any] = dict(properties or {})
    props.setdefault("account", _ACCOUNT_PROP)
    desc = description
    if confirmable and "retry" not in desc.lower():
        desc = f"{desc}{_CONFIRM_HINT}"
    schema: dict[str, Any] = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return {"name": name, "description": desc, "inputSchema": schema}


TOOLS: list[dict[str, Any]] = [
    # Status & pending approvals
    _tool(
        "google_status",
        "List connected Google accounts, default account, per-service state, pending approvals, and today's quota.",
        confirmable=False,
    ),
    _tool(
        "google_list_pending_actions",
        "List held Google actions and confirmation prompts awaiting owner approval.",
        confirmable=False,
    ),
    _tool(
        "google_cancel_pending_action",
        "Withdraw a pending held action or confirmation prompt before approval.",
        {"action_id": {"type": "string", "description": "Pending action ID (e.g. 'ga_...')."}},
        ["action_id"],
        confirmable=False,
    ),
    # Gmail (MCP-backed; drafts and held sends only)
    _tool(
        "gmail_search_threads",
        "Search Gmail threads; returns real messageCount & latestMessage (date, sender, snippet).",
        {
            "query": {
                "type": "string",
                "description": "Gmail search query (supports newer_than:7d, after:YYYY/MM/DD, and after:<unix_epoch>).",
            },
            "max_results": {"type": "integer", "description": "Max threads (default 10; keep small)."},
            "page_token": {"type": "string"},
            "include_trash": {"type": "boolean", "description": "Include threads in Trash."},
            "view": {
                "type": "string",
                "enum": [
                    "THREAD_VIEW_MINIMAL",
                    "THREAD_VIEW_METADATA_ONLY",
                    "THREAD_VIEW_IDS_ONLY",
                    "THREAD_VIEW_SUMMARY",
                ],
                "description": "Optional thread verbosity ('THREAD_VIEW_IDS_ONLY' skips per-thread hydration).",
            },
        },
    ),
    _tool(
        "gmail_get_thread",
        "Read a Gmail thread by thread_id.",
        {
            "thread_id": {"type": "string"},
            "format": {
                "type": "string",
                "description": "'plain_text', 'full', 'metadata', or 'minimal' (or MCP enum).",
            },
        },
        ["thread_id"],
    ),
    _tool(
        "gmail_get_message",
        "Read a Gmail message by message_id.",
        {
            "message_id": {"type": "string"},
            "format": {
                "type": "string",
                "description": "'plain_text', 'full', 'metadata', 'minimal', or 'raw'.",
            },
        },
        ["message_id"],
    ),
    _tool(
        "gmail_get_attachment",
        "Save a Gmail attachment (PDF, text, image) to a private temp path outside the vault.",
        {
            "message_id": {"type": "string", "description": "Gmail message ID containing the attachment."},
            "attachment_id": {"type": "string", "description": "Attachment ID from message.attachments[].id."},
            "filename": {"type": "string", "description": "Attachment filename (alternative to attachment_id)."},
            "part_id": {"type": "string", "description": "MIME partId from message.attachments[].partId."},
        },
        ["message_id"],
    ),
    _tool("gmail_list_labels", "List Gmail labels."),
    _tool(
        "gmail_create_label",
        "Create a Gmail label.",
        {"name": {"type": "string", "description": "Label display name."}},
        ["name"],
    ),
    _tool(
        "gmail_delete_label",
        "Delete a Gmail label by label_id (unavailable when Google MCP omits it).",
        {"label_id": {"type": "string"}},
        ["label_id"],
    ),
    _tool(
        "gmail_modify_labels",
        "Add or remove Gmail labels on a thread or message.",
        {
            "thread_id": {"type": "string"},
            "message_id": {"type": "string"},
            "add_labels": {"type": "array", "items": {"type": "string"}},
            "remove_labels": {"type": "array", "items": {"type": "string"}},
        },
    ),
    _tool(
        "gmail_archive",
        "Archive a Gmail thread or message.",
        {"thread_id": {"type": "string"}, "message_id": {"type": "string"}},
    ),
    _tool(
        "gmail_trash",
        "Move a Gmail message or thread to Trash.",
        {"message_id": {"type": "string"}, "thread_id": {"type": "string"}},
    ),
    _tool(
        "gmail_untrash",
        "Restore a Gmail message or thread from Trash.",
        {"message_id": {"type": "string"}, "thread_id": {"type": "string"}},
    ),
    _tool(
        "gmail_mark_spam",
        "Mark a Gmail message or thread as spam.",
        {"message_id": {"type": "string"}, "thread_id": {"type": "string"}},
    ),
    _tool(
        "gmail_list_filters",
        "List Gmail filters.",
        {"max_results": {"type": "integer"}, "page_token": {"type": "string"}},
    ),
    _tool(
        "gmail_create_filter",
        "Create a Gmail filter.",
        {
            "criteria": {"type": "object", "description": "Match criteria (from, subject, query)."},
            "action": {"type": "object", "description": "Label/archive actions (addLabelIds, removeLabelIds)."},
        },
        ["criteria", "action"],
    ),
    _tool(
        "gmail_list_drafts",
        "List Gmail drafts.",
        {"max_results": {"type": "integer"}, "page_token": {"type": "string"}, "query": {"type": "string"}},
    ),
    _tool(
        "gmail_get_draft",
        "Read a Gmail draft by draft_id.",
        {
            "draft_id": {"type": "string"},
            "format": {"type": "string", "description": "'plain_text', 'full', 'metadata', 'minimal', or 'raw'."},
        },
        ["draft_id"],
    ),
    _tool(
        "gmail_create_draft",
        "Create a Gmail draft without sending.",
        {
            "to": {"type": "string", "description": "Recipient email(s)."},
            "subject": {"type": "string"},
            "body": {"type": "string"},
            "cc": {"type": "string"},
            "bcc": {"type": "string"},
            "reply_to_message_id": {"type": "string", "description": "Message ID being replied to."},
            "in_reply_to": {"type": "string", "description": "Alias for reply_to_message_id."},
        },
        ["body"],
    ),
    _tool(
        "gmail_update_draft",
        "Update a Gmail draft without sending.",
        {
            "draft_id": {"type": "string"},
            "to": {"type": "string"},
            "subject": {"type": "string"},
            "body": {"type": "string"},
            "cc": {"type": "string"},
            "bcc": {"type": "string"},
        },
        ["draft_id"],
    ),
    _tool(
        "gmail_propose_send",
        "Hold an email send/reply/forward for owner approval (also saves a draft).",
        {
            "kind": {"type": "string", "enum": ["send", "reply", "forward"]},
            "to": {"type": "string"},
            "subject": {"type": "string"},
            "body": {"type": "string"},
            "cc": {"type": "string"},
            "bcc": {"type": "string"},
            "thread_id": {"type": "string"},
            "message_id": {"type": "string"},
            "draft_id": {"type": "string"},
        },
        confirmable=False,
    ),
    # Calendar (MCP-backed; own events direct; RSVP & external invites held)
    _tool(
        "calendar_list_calendars",
        "List Google Calendars.",
        {"max_results": {"type": "integer"}, "page_token": {"type": "string"}},
    ),
    _tool(
        "calendar_list_events",
        "List events from a Google Calendar.",
        {
            "calendar_id": {"type": "string", "description": "Default 'primary'."},
            "time_min": {"type": "string", "description": "RFC3339 start time."},
            "time_max": {"type": "string", "description": "RFC3339 end time."},
            "time_zone": {"type": "string", "description": "IANA timezone name."},
            "max_results": {"type": "integer", "description": "Default 20."},
            "page_token": {"type": "string"},
        },
    ),
    _tool(
        "calendar_search_events",
        "Search Google Calendar events by text.",
        {
            "query": {"type": "string"},
            "calendar_id": {"type": "string", "description": "Optional; non-primary uses list_events fullText."},
            "time_min": {"type": "string", "description": "Optional RFC3339 start (uses list_events fullText)."},
            "time_max": {"type": "string", "description": "Optional RFC3339 end (uses list_events fullText)."},
            "max_results": {"type": "integer"},
            "page_token": {"type": "string"},
        },
        ["query"],
    ),
    _tool(
        "calendar_get_event",
        "Get a single Google Calendar event.",
        {"event_id": {"type": "string"}, "calendar_id": {"type": "string"}},
        ["event_id"],
    ),
    _tool(
        "calendar_suggest_time",
        "Find open meeting times across attendees.",
        {
            "attendees": {"type": "array", "items": {"type": "string"}, "description": "Attendee emails."},
            "duration_minutes": {"type": "integer"},
            "time_min": {"type": "string", "description": "ISO 8601 window start."},
            "time_max": {"type": "string", "description": "ISO 8601 window end."},
            "time_zone": {"type": "string"},
        },
        ["attendees", "time_min", "time_max"],
    ),
    _tool(
        "calendar_create_event",
        "Create a personal calendar event (no external guests; use calendar_propose_invite).",
        {
            "summary": {"type": "string"},
            "start": {"type": "string", "description": "ISO 8601 or YYYY-MM-DD."},
            "end": {"type": "string", "description": "ISO 8601 or YYYY-MM-DD."},
            "all_day": {"type": "boolean"},
            "description": {"type": "string"},
            "location": {"type": "string"},
            "calendar_id": {"type": "string"},
            "time_zone": {"type": "string"},
        },
        ["summary", "start", "end"],
    ),
    _tool(
        "calendar_update_event",
        "Update a personal calendar event (no external attendees).",
        {
            "event_id": {"type": "string"},
            "calendar_id": {"type": "string"},
            "summary": {"type": "string"},
            "start": {"type": "string"},
            "end": {"type": "string"},
            "all_day": {"type": "boolean"},
            "description": {"type": "string"},
            "location": {"type": "string"},
            "time_zone": {"type": "string"},
        },
        ["event_id"],
    ),
    _tool(
        "calendar_delete_event",
        "Delete an event from the calendar.",
        {"event_id": {"type": "string"}, "calendar_id": {"type": "string"}},
        ["event_id"],
    ),
    _tool(
        "calendar_propose_rsvp",
        "Hold a calendar RSVP (accept/decline/tentative) for owner approval.",
        {
            "event_id": {"type": "string"},
            "response": {"type": "string", "enum": ["accepted", "declined", "tentative"]},
            "calendar_id": {"type": "string"},
            "event_summary": {"type": "string"},
            "comment": {"type": "string"},
        },
        ["event_id", "response"],
        confirmable=False,
    ),
    _tool(
        "calendar_propose_invite",
        "Hold a calendar event with external attendees for owner approval.",
        {
            "summary": {"type": "string"},
            "start": {"type": "string"},
            "end": {"type": "string"},
            "attendees": {"type": "array", "items": {"type": "string"}},
            "location": {"type": "string"},
            "description": {"type": "string"},
            "calendar_id": {"type": "string"},
            "time_zone": {"type": "string"},
        },
        ["summary", "start", "end", "attendees"],
        confirmable=False,
    ),
    # Drive (MCP-backed; sharing is held)
    _tool(
        "drive_search_files",
        "Search Google Drive files.",
        {
            "query": {"type": "string"},
            "max_results": {"type": "integer", "description": "Default 15."},
            "page_token": {"type": "string"},
        },
    ),
    _tool(
        "drive_list_recent",
        "List recent Google Drive files.",
        {"max_results": {"type": "integer", "description": "Default 15."}, "page_token": {"type": "string"}},
    ),
    _tool(
        "drive_get_metadata",
        "Get Google Drive file metadata.",
        {"file_id": {"type": "string"}, "include_permissions": {"type": "boolean"}},
        ["file_id"],
    ),
    _tool(
        "drive_read_file",
        "Read a Google Drive file's text/Markdown content.",
        {"file_id": {"type": "string"}},
        ["file_id"],
    ),
    _tool(
        "drive_create_file",
        "Create a file in Google Drive.",
        {
            "name": {"type": "string"},
            "content": {"type": "string"},
            "mime_type": {"type": "string"},
            "parent_id": {"type": "string"},
        },
        ["name"],
    ),
    _tool(
        "drive_update_file",
        "Update a Google Drive file's content (new revision) or metadata.",
        {
            "file_id": {"type": "string"},
            "name": {"type": "string"},
            "description": {"type": "string"},
            "content": {"type": "string"},
            "mime_type": {"type": "string"},
            "etag": {"type": "string"},
        },
        ["file_id"],
    ),
    _tool(
        "drive_copy_file",
        "Copy a Google Drive file.",
        {"file_id": {"type": "string"}, "name": {"type": "string"}, "parent_id": {"type": "string"}},
        ["file_id"],
    ),
    _tool(
        "drive_trash_file",
        "Move a Google Drive file to Trash.",
        {"file_id": {"type": "string"}},
        ["file_id"],
    ),
    _tool(
        "drive_propose_share",
        "Hold sharing a Drive file for owner approval.",
        {
            "file_id": {"type": "string"},
            "file_name": {"type": "string"},
            "email": {"type": "string", "description": "Recipient email."},
            "role": {"type": "string", "enum": ["reader", "commenter", "writer"]},
            "send_notification": {"type": "boolean"},
            "message": {"type": "string"},
        },
        ["file_id", "email"],
        confirmable=False,
    ),
    # Contacts (read via People MCP; create/update via People REST)
    _tool(
        "contacts_search",
        "Search Google Contacts.",
        {"query": {"type": "string"}, "max_results": {"type": "integer"}},
        ["query"],
    ),
    _tool("contacts_get_profile", "Get the signed-in Google profile."),
    _tool(
        "contacts_search_directory",
        "Search Google Workspace directory people.",
        {"query": {"type": "string"}, "max_results": {"type": "integer"}, "page_token": {"type": "string"}},
        ["query"],
    ),
    _tool(
        "contacts_create",
        "Create a Google Contact.",
        {
            "given_name": {"type": "string"},
            "family_name": {"type": "string"},
            "email": {"type": "string"},
            "phone": {"type": "string"},
            "organization": {"type": "string"},
            "title": {"type": "string"},
            "notes": {"type": "string"},
        },
        confirmable=False,
    ),
    _tool(
        "contacts_update",
        "Update a Google Contact by resource_name (e.g. 'people/c12345').",
        {
            "resource_name": {"type": "string"},
            "etag": {"type": "string"},
            "given_name": {"type": "string"},
            "family_name": {"type": "string"},
            "email": {"type": "string"},
            "phone": {"type": "string"},
            "organization": {"type": "string"},
            "title": {"type": "string"},
            "notes": {"type": "string"},
        },
        ["resource_name"],
        confirmable=False,
    ),
]


def _write(obj: dict[str, Any]) -> None:
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with _OUT_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def _call_plugin_server(tool: str, arguments: dict[str, Any]) -> tuple[bool, Any]:
    base = (os.environ.get("LOAM_PLUGIN_URL") or URL or "").rstrip("/")
    if not base:
        return False, "Google plugin server URL (LOAM_PLUGIN_URL) is not set. Ensure the Google plugin is enabled."
    agent = (os.environ.get("LOAM_AGENT") or os.environ.get("LOAM_LANE") or AGENT or "agent").strip() or "agent"
    thread_id = (os.environ.get("LOAM_THREAD_ID") or "").strip()
    session_id = (os.environ.get("LOAM_SESSION_ID") or "").strip()
    payload: dict[str, Any] = {"tool": tool, "arguments": arguments, "agent": agent}
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Loam-Agent": agent,
    }
    if thread_id:
        payload["thread_id"] = thread_id
        headers["X-Loam-Thread-Id"] = thread_id
    if session_id:
        payload["session_id"] = session_id
        headers["X-Loam-Session-Id"] = session_id
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/mcp/call",
        data=body,
        method="POST",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            return True, json.loads(raw) if raw.strip() else {"ok": True}
    except urllib.error.HTTPError as exc:
        raw = exc.read(512 * 1024).decode("utf-8", errors="replace")
        try:
            err = json.loads(raw)
            msg = err.get("error") or raw
        except ValueError:
            msg = raw or f"HTTP {exc.code}"
        return False, str(msg)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, f"Could not reach the Google plugin server on this Loam: {exc}"


def _handle_tool_call(req_id: Any, params: dict[str, Any]) -> None:
    name = str(params.get("name") or "")
    arguments = params.get("arguments")
    if not isinstance(arguments, dict):
        arguments = {}
    ok, data = _call_plugin_server(name, arguments)
    if ok:
        text = json.dumps(data, indent=2, ensure_ascii=False) if not isinstance(data, str) else data
        _write({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text}]}})
    else:
        _write(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(data)}]},
            }
        )


def handle_message(msg: dict[str, Any]) -> None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        proto = params.get("protocolVersion") if isinstance(params.get("protocolVersion"), str) else PROTOCOL
        _write(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "loam-google", "version": "1.6.0"},
                },
            }
        )
        return
    if method in ("notifications/initialized", "notifications/cancelled"):
        return
    if method == "ping":
        _write({"jsonrpc": "2.0", "id": req_id, "result": {}})
        return
    if method == "tools/list":
        _write({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        return
    if method == "tools/call":
        def _run() -> None:
            try:
                _handle_tool_call(req_id, params)
            finally:
                with _WORKERS_LOCK:
                    _WORKERS.discard(threading.current_thread())

        t = threading.Thread(target=_run, daemon=True)
        with _WORKERS_LOCK:
            _WORKERS.add(t)
        t.start()
        return
    if req_id is not None:
        _write(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        )


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict):
            handle_message(msg)
    with _WORKERS_LOCK:
        pending = list(_WORKERS)
    for t in pending:
        t.join(timeout=65.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
