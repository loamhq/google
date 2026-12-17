"""Google Workspace MCP proxy client + guarded tool dispatcher + People/Drive REST helpers.

Architecture:
  - Prefers Google's official remote Workspace MCP servers over Streamable HTTP:
      * Gmail:    https://gmailmcp.googleapis.com/mcp/v1
      * Calendar: https://calendarmcp.googleapis.com/mcp/v1
      * Drive:    https://drivemcp.googleapis.com/mcp/v1
      * People:   https://people.googleapis.com/mcp/v1
  - Supports multiple connected Google accounts per box with isolated per-account
    MCP sessions, optional `account` email on every tool (defaulting to the
    owner's chosen default account), and account-bound held approvals.
  - Uses People REST (`people.googleapis.com/v1`) for `contacts_create` and
    `contacts_update` because People MCP is read-only.
  - Enforces Loam's speaking-for-owner boundary in code: agents can NEVER
    directly invoke `send_message`, `reply`, `forward`, `respond_to_event`,
    `share_file`, or external calendar invitations. They create drafts or queue
    held actions (`actions.HeldActionStore`) that execute ONLY when the owner
    explicitly clicks Approve in Settings › Connections › Google.
  - Extracts real Google error messages from both REST `error.message` and
    Workspace MCP HTTP 403 JSON-RPC `result.content[0].text` (`isError: true`)
    so disabled MCP APIs surface plain words + the exact enable link to both
    agents and the Settings UI.
  - Keeps calls lean (in-memory `tools/list` cache with 1-hour TTL, sensible
    default `max_results`), records shared per-product daily counts in
    `QuotaTracker`, and turns Google `429` / `RESOURCE_EXHAUSTED` responses into
    plain-words throttling messages.
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import email.message
import hashlib
import json
import math
import mimetypes
import os
import re
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo

from actions import HeldActionStore
from auth import (
    FULL_ACCESS_CORE_TOOLS,
    GoogleAuthError,
    GoogleAuthManager,
    GoogleReconnectRequired,
    READ_SETUP_TOOLS,
)
from loam_cards_client import (
    LoamCardsClient,
    build_resolution_payload,
    clean_choice_label,
    normalize_persona_slug,
)
from quota import QuotaTracker

MCP_PROTOCOL_VERSION = "2026-07-28"
MCP_CLIENT_INFO: dict[str, str] = {"name": "Loam", "version": "1.5.0"}
MCP_CLIENT_CAPABILITIES: dict[str, Any] = {"elicitation": {"form": {}}}
TOOLS_CACHE_TTL_S = 3600.0
HEALTH_OK_TTL_S = 300.0
HEALTH_ERR_TTL_S = 60.0
REPLAY_CACHE_TTL_S = 300.0
REPLAY_CACHE_MAX_ENTRIES = 100
PREVIEW_SESSION_TTL_S = 600.0
PREVIEW_SESSION_MAX = 20

# Gmail search_threads hydration & attachment download limits.
# Upstream gmailmcp search_threads currently returns messageCount=1 with only the
# oldest matching message (and omits date/snippet); hydrating via get_thread fixes
# that cleanly while capping extra calls per search to protect shared daily quota.
GMAIL_SEARCH_ENRICH_MAX = 25
GMAIL_SEARCH_ENRICH_WORKERS = 5
GMAIL_ATTACHMENT_MAX_BYTES = 25 * 1024 * 1024
GMAIL_ATTACHMENT_HTTP_MAX_BYTES = 36 * 1024 * 1024
GMAIL_ATTACHMENT_TEXT_PREVIEW_MAX = 64 * 1024
GMAIL_ATTACHMENT_TTL_S = 24 * 3600

# Bounded bisection settings when Calendar MCP rejects a window due to DLP / grounding policies.
# Ordinary calls make 1 request with zero overhead; recovery splits failing spans down to ~1 hour
# and caps total extra requests so shared daily quota stays protected.
CALENDAR_DLP_MIN_SPAN_S = 3600
CALENDAR_DLP_MAX_DEPTH = 10
CALENDAR_DLP_MAX_EXTRA_CALLS = 24
_CALENDAR_START_KEYS: tuple[str, ...] = ("time_min", "timeMin", "start_time", "startTime", "start")
_CALENDAR_END_KEYS: tuple[str, ...] = ("time_max", "timeMax", "end_time", "endTime", "end")
_CALENDAR_PAGE_KEYS: tuple[str, ...] = ("page_token", "pageToken")

# Plain-English labels for every upstream Workspace MCP tool called by our wrapper
# (never expose raw snake_case tool names or enum codes in owner-facing copy).
FULL_ACCESS_TOOL_LABELS: dict[str, str] = {
    "gmail:search_threads": "Search Gmail",
    "gmail:get_thread": "Read email threads",
    "gmail:get_message": "Read email messages",
    "gmail:list_labels": "List Gmail labels",
    "gmail:list_filters": "List Gmail filters",
    "gmail:list_drafts": "List Gmail drafts",
    "gmail:get_draft": "Read Gmail drafts",
    "gmail:create_draft": "Save Gmail drafts",
    "gmail:update_draft": "Update Gmail drafts",
    "gmail:create_label": "Create Gmail labels",
    "gmail:create_filter": "Create Gmail filters",
    "gmail:label_thread": "Label email threads",
    "gmail:unlabel_thread": "Archive or unlabel email threads",
    "gmail:label_message": "Label email messages",
    "gmail:unlabel_message": "Archive or unlabel email messages",
    "gmail:update_message_labels": "Update labels on emails",
    "gmail:trash_thread": "Move email threads to Trash",
    "gmail:trash_message": "Move emails to Trash",
    "gmail:untrash_thread": "Restore email threads from Trash",
    "gmail:untrash_message": "Restore emails from Trash",
    "gmail:mark_thread_spam": "Mark email threads as spam",
    "gmail:mark_message_spam": "Mark emails as spam",
    "calendar:list_calendars": "List your calendars",
    "calendar:list_events": "Read calendar events",
    "calendar:search_events": "Search calendar events",
    "calendar:get_event": "Read a calendar event",
    "calendar:suggest_time": "Check open meeting times",
    "calendar:create_event": "Create personal calendar events",
    "calendar:update_event": "Update personal calendar events",
    "calendar:delete_event": "Delete calendar events",
    "drive:list_recent_files": "List recent Drive files",
    "drive:search_files": "Search Google Drive",
    "drive:get_file_metadata": "Check Drive file details",
    "drive:get_file_permissions": "Check Drive sharing details",
    "drive:read_file_content": "Read Drive files",
    "drive:create_file": "Create Drive files",
    "drive:update_file": "Update Drive file details",
    "drive:upload_file_revision": "Update Drive file contents",
    "drive:copy_file": "Copy Drive files",
    "drive:trash_file": "Move Drive files to Trash",
    "people:get_user_profile": "Read your Google profile",
    "people:search_contacts": "Search your contacts",
    "people:search_directory_people": "Search your directory",
}

# Destructive/trash actions where Google enforces per-call ALLOW_ONCE/DENY_ONCE
# (never offers ALLOW_TOOL_ALWAYS). Kept out of full_access_ready resets.
PER_CALL_ONLY_TOOL_KEYS: frozenset[str] = frozenset(
    {
        "calendar:delete_event",
        "drive:trash_file",
        "gmail:trash_thread",
        "gmail:trash_message",
    }
)

# Wrapper write tools that cannot be probed without mutating real user messages
# (Google resolves IDs before evaluating elicitation, so invalid IDs return 400).
UNPROBEABLE_WRITE_TOOL_KEYS: tuple[str, ...] = (
    "gmail:trash_thread",
    "gmail:trash_message",
    "gmail:untrash_thread",
    "gmail:untrash_message",
    "gmail:mark_thread_spam",
    "gmail:mark_message_spam",
)

DRY_CALENDAR_START = "2035-06-15T10:00:00Z"
DRY_CALENDAR_END = "2035-06-15T10:15:00Z"

# Strictly read-only upstream MCP tools that are safe to auto-retry when the
# owner grants `ALLOW_TOOL_ALWAYS` (mutating tools are retired locally instead
# so nothing ever executes twice).
SAFE_RETRY_UPSTREAM_TOOLS = frozenset(
    {
        "search_threads",
        "get_thread",
        "get_message",
        "list_labels",
        "list_filters",
        "list_drafts",
        "get_draft",
        "list_calendars",
        "list_events",
        "search_events",
        "get_event",
        "suggest_time",
        "search_files",
        "list_recent_files",
        "get_file_metadata",
        "get_file_permissions",
        "read_file_content",
        "download_file_content",
        "search_contacts",
        "get_user_profile",
        "search_directory_people",
    }
)

# Drive MIME types `read_file_content` can read (folders, Drawings, Forms,
# shortcuts, PDFs, images, and videos fail deterministically).
DRIVE_PREFERRED_READ_MIMES: frozenset[str] = frozenset(
    {
        "application/vnd.google-apps.document",
        "text/plain",
        "text/markdown",
    }
)
DRIVE_READABLE_MIMES: frozenset[str] = DRIVE_PREFERRED_READ_MIMES | frozenset(
    {
        "application/vnd.google-apps.spreadsheet",
        "application/vnd.google-apps.presentation",
        "application/json",
        "application/xml",
    }
)
# Error codes during full-access checks that are genuinely transient/retryable.
TRANSIENT_FULL_ACCESS_ERROR_CODES: frozenset[str] = frozenset(
    {
        "service_unavailable",
        "google_unreachable",
        "quota_throttled",
        "invalid_mcp_response",
        "http_500",
        "http_502",
        "http_503",
        "http_504",
    }
)

SETUP_STEP_DEFINITIONS: tuple[dict[str, str], ...] = (
    {
        "key": "gmail:search_threads",
        "product": "gmail",
        "product_short": "Gmail",
        "upstream_tool": "search_threads",
        "legacy_step": "search_threads",
        "summary": "Let agents search your Gmail",
        "action_phrase": "search your Gmail",
    },
    {
        "key": "gmail:get_thread",
        "product": "gmail",
        "product_short": "Gmail",
        "upstream_tool": "get_thread",
        "legacy_step": "get_thread",
        "summary": "Let agents read email threads",
        "action_phrase": "read email threads",
    },
    {
        "key": "calendar:list_events",
        "product": "calendar",
        "product_short": "Calendar",
        "upstream_tool": "list_events",
        "legacy_step": "list_events",
        "summary": "Let agents read your calendar events",
        "action_phrase": "read your calendar events",
    },
    {
        "key": "calendar:search_events",
        "product": "calendar",
        "product_short": "Calendar",
        "upstream_tool": "search_events",
        "legacy_step": "search_events",
        "summary": "Let agents search your calendar",
        "action_phrase": "search your calendar",
    },
)


def build_mcp_meta() -> dict[str, Any]:
    """Build per-request stateless MCP 2026-07-28 capability metadata for Google Workspace."""
    return {
        "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientInfo": dict(MCP_CLIENT_INFO),
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
    }

DEFAULT_MCP_ENDPOINTS: dict[str, str] = {
    "gmail": "https://gmailmcp.googleapis.com/mcp/v1",
    "calendar": "https://calendarmcp.googleapis.com/mcp/v1",
    "drive": "https://drivemcp.googleapis.com/mcp/v1",
    "people": "https://people.googleapis.com/mcp/v1",
}

PEOPLE_REST_BASE = "https://people.googleapis.com/v1"
GMAIL_REST_BASE = "https://gmail.googleapis.com/gmail/v1"
CALENDAR_REST_BASE = "https://www.googleapis.com/calendar/v3"
DRIVE_REST_BASE = "https://www.googleapis.com/drive/v3"

PRODUCT_LABELS = {
    "gmail": "Gmail",
    "calendar": "Google Calendar",
    "drive": "Google Drive",
    "people": "Google Contacts",
}
PRODUCT_TO_SERVICE = {
    "gmail": "gmail",
    "calendar": "calendar",
    "drive": "drive",
    "people": "contacts",
}
SERVICE_TO_PRODUCT = {v: k for k, v in PRODUCT_TO_SERVICE.items()}

# Lightweight read-only tools used ONLY when `tools/list` returns an empty-body 403
# (Google's ESF proxy returns `{"result":{"tools":[...]}}` with HTTP 403 on `tools/list`
# when an MCP API is disabled, and returns the exact enable URL on `tools/call`).
PROBE_TOOLS: dict[str, tuple[str, dict[str, Any]]] = {
    "gmail": ("list_labels", {}),
    "calendar": ("list_calendars", {}),
    "drive": ("list_recent_files", {}),
    "people": ("get_user_profile", {}),
}

ENABLE_URL_RE = re.compile(r"https://console\.(?:developers\.|cloud\.)google\.com/[^\s)\"'>]+")
API_NAME_RE = re.compile(r"^([A-Za-z0-9 ]+?(?:MCP )?API)\s+(?:has not been used|is disabled)", re.IGNORECASE)

# Upstream Workspace MCP tools that speak for the owner — NEVER callable by agents directly.
SPEAKING_FOR_OWNER_TOOLS = frozenset(
    {
        "send_message",
        "send_email",
        "send_draft",
        "reply",
        "reply_message",
        "reply_to_message",
        "forward",
        "forward_message",
        "respond_to_event",
        "share_file",
        "create_permission",
        "add_permission",
        "update_permission",
        "request_access",
    }
)


class GoogleToolError(Exception):
    """Tool execution error safe to return to an agent or browser."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "google_error",
        status: int = 400,
        details: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.status = status
        self.details = details or {}


class GoogleInputRequiredError(GoogleToolError):
    """Raised when Google Workspace MCP pauses a call with `resultType: "input_required"`."""

    def __init__(
        self,
        *,
        product: str,
        upstream_tool: str,
        mapped_args: dict[str, Any],
        request_state: Any,
        elicitation: dict[str, Any],
        allow_speaking_for_owner: bool = False,
    ):
        msg = str(elicitation.get("message") or "Google requested user confirmation.")
        super().__init__(msg, code="confirmation_required", status=202, details=elicitation)
        self.product = product
        self.upstream_tool = upstream_tool
        self.mapped_args = json.loads(json.dumps(mapped_args))
        self.request_state = request_state
        self.elicitation = elicitation
        self.allow_speaking_for_owner = allow_speaking_for_owner


class GoogleQuotaError(GoogleToolError):
    """Raised when Google throttles requests (`429` or `RESOURCE_EXHAUSTED`)."""

    def __init__(self, product: str, detail: str = ""):
        label = PRODUCT_LABELS.get(product, product.capitalize())
        msg = (
            f"Google is throttling {label} requests right now. "
            "Loam's shared Google project may have reached Google's Standard tier limit "
            "(5,000 requests/day per product across hosted Loams) or a per-minute burst limit. "
            "Wait a bit and try again, or let your host know if this keeps happening."
        )
        if detail:
            msg = f"{msg} ({detail[:140]})"
        super().__init__(msg, code="quota_throttled", status=429)


def default_raw_http(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout_s: float = 30.0,
    *,
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, resp.read(max_bytes)
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return exc.code, resp_headers, exc.read(512 * 1024)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GoogleToolError(
            "Could not reach Google right now. Please try again in a moment.",
            code="google_unreachable",
            status=502,
        ) from exc


_GMAIL_QUOTED_SEGMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"')
_GMAIL_DATE_OP_RE = re.compile(
    r"(?P<prefix>^|[\s(])(?P<neg>-?)(?P<op>after|newer|before|older):(?P<val>[^\s()]+)",
    re.IGNORECASE,
)
_GMAIL_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)
_GMAIL_DISJUNCTION_RE = re.compile(r"(?:\bOR\b|[{}])")
_GMAIL_TEXT_MIME_EXACT = frozenset(
    {
        "application/json",
        "application/ld+json",
        "application/xml",
        "application/xhtml+xml",
        "application/javascript",
        "application/x-yaml",
        "application/yaml",
        "application/toml",
        "application/csv",
        "application/rtf",
    }
)
_GMAIL_TEXT_EXTENSIONS = frozenset(
    {".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".toml", ".log", ".ics", ".vcf", ".html", ".htm"}
)


def _translate_gmail_epoch_query(query: str, *, now_ts: float) -> dict[str, Any]:
    """Translate Unix epoch / ISO-8601 `after:`/`before:`/`newer:`/`older:` filters for Gmail MCP.

    Upstream `gmailmcp.googleapis.com` silently returns `{}` on `after:<epoch>` and
    `before:<epoch>` instead of matching or erroring. This rewrites epoch/ISO bounds
    to Gmail MCP-native operators (`newer_than:Nh` or `YYYY/MM/DD` widened safely across
    all timezones) and returns exact `(after_ms, before_ms)` bounds for post-filtering.
    """
    raw = str(query or "")
    if not raw.strip():
        return {"query": raw, "translated": False, "after_ms": None, "before_ms": None, "approximate": False}

    # Split into alternating (is_quoted, segment) slices so quoted literals are never altered.
    segments: list[tuple[bool, str]] = []
    pos = 0
    for m in _GMAIL_QUOTED_SEGMENT_RE.finditer(raw):
        if m.start() > pos:
            segments.append((False, raw[pos : m.start()]))
        segments.append((True, m.group(0)))
        pos = m.end()
    if pos < len(raw):
        segments.append((False, raw[pos:]))

    unquoted_joined = " ".join(seg for is_q, seg in segments if not is_q)
    has_disjunction = bool(_GMAIL_DISJUNCTION_RE.search(unquoted_joined))

    translated = False
    approximate = False
    after_ms: int | None = None
    before_ms: int | None = None

    def _replace_match(m: re.Match[str]) -> str:
        nonlocal translated, approximate, after_ms, before_ms
        prefix = m.group("prefix")
        neg = m.group("neg")
        op = m.group("op")
        op_low = op.lower()
        val = m.group("val")

        epoch_s: float | None = None
        if val.isdigit():
            num = int(val)
            if 9 <= len(val) <= 10 and 100_000_000 <= num <= 9_999_999_999:
                epoch_s = float(num)
            elif 12 <= len(val) <= 13 and 100_000_000_000 <= num <= 9_999_999_999_999:
                epoch_s = num / 1000.0
            else:
                raise GoogleToolError(
                    (
                        f"Invalid Gmail date filter '{op}:{val}'. "
                        "Use YYYY/MM/DD (e.g. 'after:2026/12/08'), a relative duration ('newer_than:24h'), "
                        "or a Unix epoch timestamp in seconds (e.g. 'after:1796758200')."
                    ),
                    code="invalid_query",
                    status=400,
                )
        elif _GMAIL_ISO_DATETIME_RE.fullmatch(val):
            try:
                iso_str = val[:-1] + "+00:00" if val.endswith(("Z", "z")) else val
                dt_iso = datetime.fromisoformat(iso_str)
                if dt_iso.tzinfo is None:
                    dt_iso = dt_iso.replace(tzinfo=timezone.utc)
                epoch_s = dt_iso.timestamp()
            except ValueError as exc:
                raise GoogleToolError(
                    (
                        f"Invalid Gmail date filter '{op}:{val}'. "
                        "Use YYYY/MM/DD, 'newer_than:24h', or a Unix epoch timestamp in seconds."
                    ),
                    code="invalid_query",
                    status=400,
                ) from exc
        else:
            return m.group(0)

        translated = True
        epoch_ms = int(round(epoch_s * 1000))
        dt_utc = datetime.fromtimestamp(epoch_s, tz=timezone.utc)

        if op_low in ("after", "newer"):
            if not neg and not has_disjunction:
                after_ms = epoch_ms if after_ms is None else max(after_ms, epoch_ms)
            else:
                approximate = True
            delta_s = now_ts - epoch_s
            if not neg and 0 <= delta_s <= 30 * 86400:
                hours = max(1, math.ceil(delta_s / 3600.0))
                return f"{prefix}newer_than:{hours}h"
            day_str = (dt_utc - timedelta(days=1)).strftime("%Y/%m/%d")
            return f"{prefix}{neg}{op_low}:{day_str}"

        # before / older
        if not neg and not has_disjunction:
            before_ms = epoch_ms if before_ms is None else min(before_ms, epoch_ms)
        else:
            approximate = True
        day_str = (dt_utc + timedelta(days=2)).strftime("%Y/%m/%d")
        return f"{prefix}{neg}{op_low}:{day_str}"

    out_parts: list[str] = []
    for is_q, seg in segments:
        if is_q:
            out_parts.append(seg)
        else:
            out_parts.append(_GMAIL_DATE_OP_RE.sub(_replace_match, seg))

    return {
        "query": "".join(out_parts),
        "translated": translated,
        "after_ms": after_ms,
        "before_ms": before_ms,
        "approximate": approximate,
    }


def _parse_gmail_message_ms(msg: dict[str, Any]) -> int | None:
    """Return message timestamp in epoch milliseconds from `internalDate` or RFC3339 `date`."""
    raw_internal = msg.get("internalDate")
    if raw_internal is not None and str(raw_internal).strip():
        with contextlib.suppress(ValueError, TypeError):
            val = int(str(raw_internal).strip())
            if val > 0:
                return val
    raw_date = str(msg.get("date") or "").strip()
    if raw_date:
        with contextlib.suppress(ValueError):
            iso = raw_date[:-1] + "+00:00" if raw_date.endswith(("Z", "z")) else raw_date
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(round(dt.timestamp() * 1000))
    return None


def _pick_latest_gmail_message(messages: list[Any]) -> dict[str, Any] | None:
    """Select the newest message from a Gmail thread's message list."""
    dicts = [m for m in messages if isinstance(m, dict)]
    if not dicts:
        return None
    best_idx = 0
    best_key: tuple[int, str, int] = (-1, "", -1)
    for idx, m in enumerate(dicts):
        ms = _parse_gmail_message_ms(m) or 0
        dt_str = str(m.get("date") or "")
        key = (ms, dt_str, idx)
        if key >= best_key:
            best_key = key
            best_idx = idx
    return dicts[best_idx]


def _default_attachment_dir() -> Path:
    env_dir = (os.environ.get("LOAM_GOOGLE_ATTACHMENTS_DIR") or "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(tempfile.gettempdir()) / f"loam-google-attachments-{os.getuid()}"


def _sanitize_attachment_filename(filename: str, mime_type: str = "") -> str:
    """Produce a safe basename for saving a Gmail attachment to private temp storage."""
    raw = str(filename or "").replace("\x00", "").strip()
    # Take only the final path component across both POSIX and Windows separators.
    base = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()
    stem, ext = os.path.splitext(base)
    clean_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    clean_ext = re.sub(r"[^A-Za-z0-9.]+", "", ext).lower()
    if clean_ext and not clean_ext.startswith("."):
        clean_ext = f".{clean_ext}"
    if len(clean_ext) > 16:
        clean_ext = ""
    if not clean_ext and mime_type:
        guessed = mimetypes.guess_extension(mime_type.split(";", 1)[0].strip().lower()) or ""
        if guessed == ".jpe":
            guessed = ".jpg"
        clean_ext = guessed
    if not clean_stem:
        clean_stem = "attachment"
    return f"{clean_stem[:96]}{clean_ext}"


def _is_text_attachment_mime(mime_type: str, filename: str) -> bool:
    mt = (mime_type or "").split(";", 1)[0].strip().lower()
    if mt.startswith("text/") or mt in _GMAIL_TEXT_MIME_EXACT:
        return True
    _, ext = os.path.splitext(str(filename or "").strip().lower())
    return ext in _GMAIL_TEXT_EXTENSIONS


def _looks_throttled(status: int, text: str) -> bool:
    if status == 429:
        return True
    low = (text or "").lower()
    if status == 403 and any(
        k in low
        for k in (
            "ratelimitexceeded",
            "userratelimitexceeded",
            "dailylimitexceeded",
            "quotaexceeded",
            "resource_exhausted",
            "too many requests",
        )
    ):
        return True
    return "resource_exhausted" in low or "quota exceeded" in low


def _looks_dlp_or_grounding_restricted(text: str, reason: str = "") -> bool:
    """Detect Google Calendar MCP's DLP / grounding policy refusal message."""
    low = (text or "").lower()
    r = (reason or "").strip().lower()
    if r in ("dlp_restricted", "grounding_policy", "data_protection_policy"):
        return True
    if "dlp or grounding polic" in low:
        return True
    if "restricted by dlp" in low or "restricted by grounding" in low:
        return True
    if "data protection policy" in low and ("event" in low or "restricted" in low):
        return True
    return False


def _is_calendar_dlp_error(exc: GoogleToolError) -> bool:
    if isinstance(exc, GoogleInputRequiredError):
        return False
    if exc.code == "dlp_restricted":
        return True
    details = exc.details if isinstance(exc.details, dict) else {}
    return _looks_dlp_or_grounding_restricted(str(exc), str(details.get("reason") or ""))


def _parse_calendar_iso(raw: Any) -> tuple[datetime, bool] | None:
    """Parse an ISO-8601 / RFC3339 calendar timestamp into `(dt, use_z)`."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    use_z = s.endswith(("Z", "z"))
    try:
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            return datetime.fromisoformat(f"{s}T00:00:00"), False
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt, use_z


def _format_calendar_iso(dt: datetime, *, use_z: bool = False) -> str:
    """Format a datetime into ISO-8601 / RFC3339 matching the caller's timezone style."""
    clean = dt.replace(microsecond=0)
    if clean.tzinfo is None:
        return clean.strftime("%Y-%m-%dT%H:%M:%S")
    if use_z and clean.utcoffset() == timedelta(0):
        return clean.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return clean.isoformat()


def _resolve_zoneinfo(tz_name: Any) -> Any:
    if not isinstance(tz_name, str) or not tz_name.strip():
        return None
    try:
        return ZoneInfo(tz_name.strip())
    except Exception:
        return None


def _resolve_calendar_window(args: dict[str, Any], now_ts: float) -> tuple[datetime, datetime, bool] | None:
    """Resolve effective `(start, end, use_z)` bounds after a Calendar `list_events` DLP refusal.

    Matches Google Calendar MCP `list_events` defaults (`startTime = now`, `endTime = startTime + 7d`).
    """
    raw_start = next((args[k] for k in _CALENDAR_START_KEYS if args.get(k) not in (None, "")), None)
    raw_end = next((args[k] for k in _CALENDAR_END_KEYS if args.get(k) not in (None, "")), None)
    tz_obj = _resolve_zoneinfo(args.get("time_zone") or args.get("timeZone"))

    start_parsed = _parse_calendar_iso(raw_start) if raw_start is not None else None
    end_parsed = _parse_calendar_iso(raw_end) if raw_end is not None else None
    if raw_start is not None and start_parsed is None:
        return None
    if raw_end is not None and end_parsed is None:
        return None

    if start_parsed is None and end_parsed is None:
        if tz_obj is not None:
            start_dt = datetime.fromtimestamp(now_ts, tz=tz_obj).replace(tzinfo=None, microsecond=0)
            use_z = False
        else:
            start_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc).replace(microsecond=0)
            use_z = True
        return start_dt, start_dt + timedelta(days=7), use_z

    if start_parsed is not None and end_parsed is None:
        start_dt, use_z = start_parsed
        return start_dt, start_dt + timedelta(days=7), use_z

    if start_parsed is None and end_parsed is not None:
        end_dt, use_z = end_parsed
        if end_dt.tzinfo is not None:
            start_dt = datetime.fromtimestamp(now_ts, tz=end_dt.tzinfo).replace(microsecond=0)
        elif tz_obj is not None:
            start_dt = datetime.fromtimestamp(now_ts, tz=tz_obj).replace(tzinfo=None, microsecond=0)
        else:
            start_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc).replace(tzinfo=None, microsecond=0)
        if end_dt <= start_dt:
            return None
        return start_dt, end_dt, use_z

    assert start_parsed is not None and end_parsed is not None
    start_dt, start_z = start_parsed
    end_dt, end_z = end_parsed
    use_z = start_z or end_z
    if (start_dt.tzinfo is None) != (end_dt.tzinfo is None):
        if start_dt.tzinfo is None:
            start_dt = start_dt.replace(tzinfo=tz_obj or end_dt.tzinfo or timezone.utc)
        if end_dt.tzinfo is None:
            end_dt = end_dt.replace(tzinfo=tz_obj or start_dt.tzinfo or timezone.utc)
    if end_dt <= start_dt:
        return None
    return start_dt, end_dt, use_z


def _split_calendar_window(
    start: datetime,
    end: datetime,
) -> tuple[tuple[datetime, datetime], tuple[datetime, datetime]]:
    """Split `[start, end]` into two contiguous halves, day-aligned when spanning >= 2 days."""
    span_s = (end - start).total_seconds()
    whole_days = int(span_s // 86400)
    if whole_days >= 2:
        mid = start + timedelta(days=whole_days // 2)
    else:
        mid = start + timedelta(seconds=int(span_s // 2))
    if mid <= start or mid >= end:
        mid = start + (end - start) / 2
    return (start, mid), (mid, end)


def _calendar_event_dedupe_key(ev: Any) -> str:
    if isinstance(ev, dict):
        eid = ev.get("id")
        if isinstance(eid, str) and eid.strip():
            return f"id:{eid.strip()}"
        return "json:" + json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "raw:" + json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _parse_sse_jsonrpc(raw_bytes: bytes, req_id: Any) -> dict[str, Any]:
    """Parse Streamable HTTP `text/event-stream` frames and return the matching JSON-RPC message."""
    text = raw_bytes.decode("utf-8", errors="replace")
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload or payload == "[DONE]":
            return
        with contextlib.suppress(ValueError):
            obj = json.loads(payload)
            if isinstance(obj, dict):
                messages.append(obj)

    for line in text.splitlines():
        if line == "":
            _flush()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    _flush()

    for msg in reversed(messages):
        if msg.get("id") == req_id and ("result" in msg or "error" in msg):
            return msg
    for msg in messages:
        if msg.get("method") == "elicitation/create":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": "elicitation_required: Google Workspace MCP requested interactive confirmation.",
                },
            }
    if messages:
        return messages[-1]
    raise GoogleToolError("Google Workspace MCP returned an empty event stream.", code="invalid_mcp_response", status=502)


def _snake_to_camel(name: str) -> str:
    parts = name.split("_")
    return parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:] if p)


def _camel_to_snake(name: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


# Friendly shorthands for Gmail MCP `messageFormat` enum.
GMAIL_FORMAT_MAP: dict[str, str] = {
    "full": "FULL_CONTENT",
    "full_content": "FULL_CONTENT",
    "metadata": "METADATA_ONLY",
    "metadata_only": "METADATA_ONLY",
    "minimal": "MINIMAL",
    "plain": "PLAIN_TEXT",
    "text": "PLAIN_TEXT",
    "plain_text": "PLAIN_TEXT",
    "raw": "RAW",
}

# Common alias groups so Loam's clean tool arguments align cleanly with Google's live MCP schemas.
ARG_ALIAS_GROUPS: tuple[tuple[str, ...], ...] = (
    ("query", "q", "search_query", "fullText", "filter"),
    ("max_results", "maxResults", "page_size", "pageSize", "limit"),
    ("page_token", "pageToken"),
    ("thread_id", "threadId", "replyThreadId", "id"),
    ("message_id", "messageId", "replyToMessageId", "id"),
    ("in_reply_to", "reply_to_message_id", "replyToMessageId", "inReplyTo"),
    ("draft_id", "draftId", "id"),
    ("label_id", "labelId", "id"),
    ("label_ids", "labelIds"),
    ("add_labels", "addLabelIds", "add_label_ids", "label_ids", "labelIds"),
    ("remove_labels", "removeLabelIds", "remove_label_ids"),
    ("format", "message_format", "messageFormat"),
    ("calendar_id", "calendarId"),
    ("event_id", "eventId", "id"),
    ("file_id", "fileId", "id"),
    ("parent_id", "parentId", "folder_id", "folderId", "parents"),
    ("start", "time_min", "timeMin", "start_time", "startTime"),
    ("end", "time_max", "timeMax", "end_time", "endTime"),
    ("all_day", "allDay"),
    ("time_zone", "timeZone"),
    ("duration_minutes", "durationMinutes"),
    ("attendees", "attendee_emails", "attendeeEmails"),
    ("include_trash", "includeTrash", "include_spam_trash", "includeSpamTrash"),
    ("to", "recipient", "recipients"),
    ("body", "text", "body_text", "forwardText", "content"),
    ("content", "textContent", "text_content"),
    ("response", "response_status", "responseStatus", "status"),
    ("comment", "response_comment", "responseComment"),
    ("mime_type", "mimeType", "contentMimeType", "content_mime_type"),
    ("name", "display_name", "displayName", "title", "file_name", "fileName"),
    ("summary", "title"),
)


def _normalize_gmail_format(val: Any) -> Any:
    if not isinstance(val, str):
        return val
    key = val.strip().lower()
    if key in GMAIL_FORMAT_MAP:
        return GMAIL_FORMAT_MAP[key]
    return val.strip()


def map_arguments_to_schema(args: dict[str, Any], schema: dict[str, Any] | None) -> dict[str, Any]:
    """Adapt Loam's normalized argument dict to match an upstream Google MCP tool's `inputSchema`.

    When `inputSchema.properties` is populated and `additionalProperties` is not
    explicitly `True`, unmapped keys that are absent from `properties` are dropped
    so Google's strict protobuf JSON parser never rejects stale wrapper fields
    (e.g. `single_events` on Calendar `list_events`).
    """
    props = (schema or {}).get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict) or not props:
        return {k: v for k, v in args.items() if v is not None}

    allow_extra = isinstance(schema, dict) and schema.get("additionalProperties") is True
    alias_lookup: dict[str, list[str]] = {}
    for grp in ARG_ALIAS_GROUPS:
        for name in grp:
            bucket = alias_lookup.setdefault(name, [])
            for other in grp:
                if other not in bucket:
                    bucket.append(other)

    mapped: dict[str, Any] = {}
    for k, v in args.items():
        if v is None:
            continue
        if k in props:
            target = k
        else:
            candidates = [_snake_to_camel(k), _camel_to_snake(k)]
            if k in alias_lookup:
                candidates.extend(alias_lookup[k])
            found = next((c for c in candidates if c in props), None)
            if found is None:
                if allow_extra:
                    target = k
                else:
                    continue
            else:
                target = found
        if target in mapped and k != target:
            continue
        prop_def = props.get(target) if isinstance(props.get(target), dict) else {}
        prop_type = prop_def.get("type")
        if target == "messageFormat":
            v = _normalize_gmail_format(v)
        if prop_type == "array" and isinstance(v, str):
            arr = (
                [item.strip() for item in v.split(",") if item.strip()]
                if target in ("to", "cc", "bcc", "recipients", "attendees", "attendeeEmails")
                else [v]
            )
            items_def = prop_def.get("items") if isinstance(prop_def.get("items"), dict) else {}
            if target in ("attendees", "addedAttendees") and items_def.get("type") != "string":
                mapped[target] = [{"email": item} for item in arr]
            else:
                mapped[target] = arr
        elif prop_type == "array" and isinstance(v, list):
            items_def = prop_def.get("items") if isinstance(prop_def.get("items"), dict) else {}
            if target in ("attendees", "addedAttendees") and items_def.get("type") != "string":
                mapped[target] = [
                    ({"email": str(x).strip()} if isinstance(x, str) else x)
                    for x in v
                    if (str(x).strip() if isinstance(x, str) else isinstance(x, dict))
                ]
            elif target in ("attendeeEmails", "addedAttendeeEmails"):
                mapped[target] = [
                    str(x.get("email") if isinstance(x, dict) else x).strip()
                    for x in v
                    if str(x.get("email") if isinstance(x, dict) else x).strip()
                ]
            else:
                mapped[target] = v
        elif prop_type == "string" and isinstance(v, list):
            mapped[target] = ", ".join(str(x) for x in v)
        else:
            mapped[target] = v
    return mapped


def _canonical_args_json(args: dict[str, Any]) -> str:
    return json.dumps(args or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_input_required(
    result: dict[str, Any],
    *,
    product: str,
    upstream_tool: str,
) -> dict[str, Any] | None:
    """Parse a 2026-07-28 MCP `input_required` form elicitation result without inventing choices."""
    if not isinstance(result, dict) or result.get("resultType") != "input_required":
        return None
    input_reqs = result.get("inputRequests")
    if not isinstance(input_reqs, dict) or not input_reqs:
        return None

    request_key: str | None = None
    elic_req: dict[str, Any] | None = None
    # Prefer `approval_choice` key when present, otherwise first form elicitation entry.
    ordered_keys = (
        ["approval_choice"] + [k for k in input_reqs if k != "approval_choice"]
        if "approval_choice" in input_reqs
        else list(input_reqs.keys())
    )
    for k in ordered_keys:
        cand = input_reqs.get(k)
        if not isinstance(cand, dict):
            continue
        cparams = cand.get("params") if isinstance(cand.get("params"), dict) else {}
        method = str(cand.get("method") or "")
        mode = str(cparams.get("mode") or "")
        if (method in ("", "elicitation/create")) and mode == "form":
            request_key = str(k)
            elic_req = cand
            break
    if request_key is None or elic_req is None:
        return None

    req_params = elic_req.get("params") if isinstance(elic_req.get("params"), dict) else {}
    req_schema = req_params.get("requestedSchema") if isinstance(req_params.get("requestedSchema"), dict) else {}
    props = req_schema.get("properties") if isinstance(req_schema.get("properties"), dict) else {}
    if not props:
        return None

    field_key = "approval_choice" if "approval_choice" in props else next(iter(props.keys()))
    field_schema = props.get(field_key)
    if not isinstance(field_schema, dict):
        return None

    options: list[dict[str, Any]] = []
    if isinstance(field_schema.get("enum"), list) and field_schema["enum"]:
        enum_vals = [str(v) for v in field_schema["enum"] if v is not None and str(v).strip()]
        raw_names = field_schema.get("enumNames") if isinstance(field_schema.get("enumNames"), list) else []
        for idx, val in enumerate(enum_vals):
            lbl = str(raw_names[idx]).strip() if idx < len(raw_names) and raw_names[idx] is not None and str(raw_names[idx]).strip() else val
            options.append(
                {
                    "value": val,
                    "label": lbl,
                    "is_deny": val.upper().startswith("DENY"),
                    "is_persistent": val.upper().endswith("_ALWAYS"),
                }
            )
    elif isinstance(field_schema.get("oneOf"), list) and field_schema["oneOf"]:
        for item in field_schema["oneOf"]:
            if not isinstance(item, dict) or item.get("const") is None:
                continue
            val = str(item["const"]).strip()
            if not val:
                continue
            lbl = str(item.get("title") or val).strip() or val
            options.append(
                {
                    "value": val,
                    "label": lbl,
                    "is_deny": val.upper().startswith("DENY"),
                    "is_persistent": val.upper().endswith("_ALWAYS"),
                }
            )
    if not options:
        return None

    meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
    req_meta = req_params.get("_meta") if isinstance(req_params.get("_meta"), dict) else {}
    meta_title = str(req_meta.get("title") or meta.get("title") or "").strip()
    message = str(req_params.get("message") or "").strip()
    question_title = str(field_schema.get("title") or "").strip()
    if not message:
        message = question_title or f"Google wants your confirmation before using {PRODUCT_LABELS.get(product, product)}."

    return {
        "request_key": request_key,
        "field_key": str(field_key),
        "product": product,
        "product_label": PRODUCT_LABELS.get(product, product.capitalize()),
        "upstream_tool": upstream_tool,
        "meta_title": meta_title,
        "message": message,
        "question_title": question_title,
        "options": options,
        "has_always_choice": any(o["is_persistent"] for o in options),
        "has_always_tool_choice": any(o["value"] == "ALLOW_TOOL_ALWAYS" for o in options),
    }


def _extract_google_mcp_error_meta(result: dict[str, Any]) -> dict[str, Any]:
    """Read optional `result._meta["google.com/error"]` metadata emitted by Google Workspace MCP."""
    meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
    gerr = meta.get("google.com/error")
    if not isinstance(gerr, dict):
        return {}
    reason = ""
    details = gerr.get("details")
    if isinstance(details, list):
        for item in details:
            if isinstance(item, dict) and item.get("reason"):
                reason = str(item["reason"]).strip()
                break
    return {
        "code": gerr.get("code"),
        "status": str(gerr.get("status") or "").strip(),
        "message": str(gerr.get("message") or "").strip(),
        "reason": reason,
    }


def _looks_service_unavailable(text: str, status_str: str = "") -> bool:
    if status_str.upper() == "UNAVAILABLE":
        return True
    low = (text or "").lower()
    return (
        "service is currently unavailable" in low
        or "temporarily unavailable" in low
        or "backend error" in low
    )


def _is_expired_request_state(exc: GoogleToolError) -> bool:
    """Detect Google MCP errors indicating an expired, invalid, or unbound `requestState`."""
    if exc.code in ("request_state_expired",):
        return True
    details = exc.details if isinstance(exc.details, dict) else {}
    reason = str(details.get("reason") or "").lower()
    status_str = str(details.get("status") or "").upper()
    low = str(exc).lower()
    if any(
        tok in reason
        for tok in ("expired", "requeststate", "request_state", "elicitation", "binding")
    ):
        return True
    if any(
        tok in low
        for tok in (
            "requeststate",
            "request state",
            "requestbinding",
            "request binding",
            "elicitation",
            "confirmation expired",
            "challenge expired",
            "prompt expired",
            "retry without inputresponses",
        )
    ):
        return True
    if status_str == "FAILED_PRECONDITION" and "expired" in low:
        return True
    if details.get("rpc_code") == -32602 and ("state" in low or "expired" in low or "elicitation" in low):
        return True
    return False


def _short_quote(val: Any, limit: int = 70) -> str:
    s = re.sub(r"\s+", " ", str(val or "").strip())
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    return s


def _describe_confirmation_call(
    tool: str,
    upstream_tool: str,
    raw_args: dict[str, Any],
    mapped_args: dict[str, Any],
    product: str,
) -> tuple[str, str, str]:
    """Return `(card_title, plain_summary, agent_verb_phrase)` for a Google confirmation prompt."""
    prod_label = PRODUCT_LABELS.get(product, product.capitalize())
    title = f"{prod_label} confirmation"
    a = {**mapped_args, **raw_args}
    q = _short_quote(a.get("query") or a.get("q") or a.get("fullText") or "")
    name = _short_quote(a.get("name") or a.get("displayName") or a.get("title") or "")
    ev_summary = _short_quote(a.get("summary") or "")
    to = _short_quote(a.get("to") if not isinstance(a.get("to"), list) else ", ".join(str(x) for x in a.get("to") or []))

    if tool == "gmail_last_exchange":
        raw_emails = a.get("emails")
        who = ""
        if isinstance(raw_emails, list) and raw_emails:
            who = _short_quote(raw_emails[0], 50)
        elif isinstance(raw_emails, str) and raw_emails.strip():
            who = _short_quote(raw_emails, 50)
        if who:
            return title, f"Read your last email with {who}", f"read your last email with {who}"
        return title, "Read your last email in Gmail", "read your last email in Gmail"

    t = tool or upstream_tool
    u = upstream_tool

    if t == "gmail_search_threads" or u == "search_threads":
        if q:
            return title, f"Search your inbox for “{q}”", f"search your inbox for “{q}”"
        return title, "Search your Gmail inbox", "search your Gmail"
    if t == "gmail_get_thread" or u == "get_thread":
        return title, "Read an email thread", "read this email"
    if t == "gmail_get_message" or u == "get_message":
        return title, "Read an email message", "read this email"
    if t == "gmail_list_labels" or u == "list_labels":
        return title, "List your Gmail labels", "list your Gmail labels"
    if t == "gmail_create_label" or u == "create_label":
        if name:
            return title, f"Create Gmail label “{name}”", f"create the Gmail label “{name}”"
        return title, "Create a Gmail label", "create a Gmail label"
    if t == "gmail_delete_label" or u == "delete_label":
        return title, "Delete a Gmail label", "delete this Gmail label"
    if t == "gmail_archive":
        return title, "Archive an email", "archive this email"
    if t == "gmail_modify_labels" or u in ("label_thread", "unlabel_thread", "label_message", "unlabel_message", "update_message_labels"):
        return title, "Change labels on an email", "change labels on this email"
    if t == "gmail_trash" or u in ("trash_thread", "trash_message"):
        return title, "Move an email to Trash", "move this email to Trash"
    if t == "gmail_untrash" or u in ("untrash_thread", "untrash_message"):
        return title, "Restore an email from Trash", "restore this email from Trash"
    if t == "gmail_mark_spam" or u in ("mark_thread_spam", "mark_message_spam"):
        return title, "Mark an email as spam", "mark this email as spam"
    if t == "gmail_list_filters" or u == "list_filters":
        return title, "List your Gmail filters", "list your Gmail filters"
    if t == "gmail_create_filter" or u == "create_filter":
        return title, "Create a Gmail filter", "create this Gmail filter"
    if t == "gmail_list_drafts" or u == "list_drafts":
        return title, "List your Gmail drafts", "list your Gmail drafts"
    if t == "gmail_get_draft" or u == "get_draft":
        return title, "Read a Gmail draft", "read this Gmail draft"
    if t == "gmail_create_draft" or u == "create_draft":
        if to:
            return title, f"Save a Gmail draft to {to}", f"save a Gmail draft to {to}"
        return title, "Save a Gmail draft", "save a Gmail draft"
    if t == "gmail_update_draft" or u == "update_draft":
        return title, "Update a Gmail draft", "update this Gmail draft"
    if u in ("send_message", "reply", "forward"):
        verb = {"send_message": "Send an email", "reply": "Reply to an email", "forward": "Forward an email"}[u]
        if to:
            return title, f"{verb} to {to}", f"{verb.lower()} to {to}"
        return title, verb, verb.lower()

    if t == "calendar_list_calendars" or u == "list_calendars":
        return title, "List your calendars", "list your calendars"
    if t == "calendar_list_events" or u == "list_events":
        if q:
            return title, f"Search your calendar for “{q}”", f"search your calendar for “{q}”"
        return title, "Read your calendar events", "read your calendar events"
    if t == "calendar_search_events" or u == "search_events":
        if q:
            return title, f"Search your calendar for “{q}”", f"search your calendar for “{q}”"
        return title, "Search your calendar", "search your calendar"
    if t == "calendar_get_event" or u == "get_event":
        return title, "Read a calendar event", "read this calendar event"
    if t == "calendar_suggest_time" or u == "suggest_time":
        return title, "Find open meeting times", "check open meeting times"
    if t == "calendar_create_event" or u == "create_event":
        if ev_summary:
            return title, f"Create calendar event “{ev_summary}”", f"create the calendar event “{ev_summary}”"
        return title, "Create a calendar event", "create this calendar event"
    if t == "calendar_update_event" or u == "update_event":
        return title, "Update a calendar event", "update this calendar event"
    if t == "calendar_delete_event" or u == "delete_event":
        return title, "Delete a calendar event", "delete this calendar event"
    if u == "respond_to_event":
        return title, "Respond to a calendar invite", "respond to this calendar invite"

    if t == "drive_search_files" or u == "search_files":
        if q:
            return title, f"Search Google Drive for “{q}”", f"search Google Drive for “{q}”"
        return title, "Search Google Drive", "search Google Drive"
    if t == "drive_list_recent" or u == "list_recent_files":
        return title, "List recent Google Drive files", "list recent Drive files"
    if t == "drive_get_metadata" or u in ("get_file_metadata", "get_file_permissions"):
        return title, "Check details of a Drive file", "check details of this Drive file"
    if t == "drive_read_file" or u in ("read_file_content", "download_file_content"):
        return title, "Read a Google Drive file", "read this Drive file"
    if t == "drive_create_file" or u == "create_file":
        if name:
            return title, f"Create Drive file “{name}”", f"create the Drive file “{name}”"
        return title, "Create a Google Drive file", "create this Drive file"
    if t == "drive_update_file" or u in ("update_file", "upload_file_revision"):
        return title, "Update a Google Drive file", "update this Drive file"
    if t == "drive_copy_file" or u == "copy_file":
        return title, "Copy a Google Drive file", "copy this Drive file"
    if t == "drive_trash_file" or u == "trash_file":
        return title, "Move a Drive file to Trash", "move this Drive file to Trash"

    if t == "contacts_search" or u == "search_contacts":
        if q:
            return title, f"Search your contacts for “{q}”", f"search your contacts for “{q}”"
        return title, "Search your contacts", "search your contacts"
    if t == "contacts_get_profile" or u == "get_user_profile":
        return title, "Read your Google profile", "read your Google profile"
    if t == "contacts_search_directory" or u == "search_directory_people":
        if q:
            return title, f"Search your directory for “{q}”", f"search your directory for “{q}”"
        return title, "Search your Workspace directory", "search your directory"

    pretty = upstream_tool.replace("_", " ").strip() or "this action"
    return title, f"Use {prod_label}: {pretty}", f"run {pretty} in {prod_label}"


class ReplayResultCache:
    """Short-lived, strictly in-memory cache of owner-confirmed MCP replay results.

    When the owner approves a Google confirmation card in Settings, Loam replays
    the call with `requestState` and caches the returned result briefly (5 min)
    so the agent's retry gets it at once without prompting Google a second time.
    Never written to disk or the vault; cleared on disconnect / session reset.
    """

    def __init__(
        self,
        *,
        ttl_s: float = REPLAY_CACHE_TTL_S,
        max_entries: int = REPLAY_CACHE_MAX_ENTRIES,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._ttl_s = max(5.0, float(ttl_s))
        self._max_entries = max(1, int(max_entries))
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str, str, str], tuple[float, dict[str, Any]]] = {}

    def _prune_locked(self, now: float) -> None:
        stale = [k for k, (exp, _) in self._entries.items() if exp <= now]
        for k in stale:
            self._entries.pop(k, None)
        if len(self._entries) > self._max_entries:
            oldest = sorted(self._entries.items(), key=lambda kv: kv[1][0])
            for k, _ in oldest[: len(self._entries) - self._max_entries]:
                self._entries.pop(k, None)

    def put(self, account_key: str, product: str, upstream_tool: str, mapped_args: dict[str, Any], value: dict[str, Any]) -> None:
        now = self._clock()
        key = (account_key, product, upstream_tool, _canonical_args_json(mapped_args))
        with self._lock:
            self._entries[key] = (now + self._ttl_s, json.loads(json.dumps(value)))
            self._prune_locked(now)

    def pop(self, account_key: str, product: str, upstream_tool: str, mapped_args: dict[str, Any]) -> dict[str, Any] | None:
        now = self._clock()
        key = (account_key, product, upstream_tool, _canonical_args_json(mapped_args))
        with self._lock:
            self._prune_locked(now)
            item = self._entries.pop(key, None)
            if item is None:
                return None
            exp, val = item
            if exp <= now:
                return None
            return json.loads(json.dumps(val))

    def clear(self, *, account_key: str | None = None) -> None:
        with self._lock:
            if account_key is None:
                self._entries.clear()
                return
            for k in [k for k in self._entries if k[0] == account_key]:
                self._entries.pop(k, None)


def _extract_mcp_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    if isinstance(content, list):
        parts = [str(c.get("text") or "") for c in content if isinstance(c, dict) and c.get("text")]
        if parts:
            return "\n".join(parts)
    if isinstance(result.get("structuredContent"), dict):
        return json.dumps(result["structuredContent"])
    return ""


def _normalize_mcp_result(result: dict[str, Any]) -> Any:
    if isinstance(result.get("structuredContent"), (dict, list)):
        return result["structuredContent"]
    content = result.get("content")
    if isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
        txt = str(content[0].get("text") or "")
        if txt.startswith(("{", "[")):
            with contextlib.suppress(ValueError):
                return json.loads(txt)
        return txt
    return result


def _extract_google_error_detail(raw_text: str) -> str:
    """Extract Google's error text from REST `error.message` OR MCP JSON-RPC `result.content[].text`."""
    text = (raw_text or "").strip()
    if not text:
        return ""

    objs: list[dict[str, Any]] = []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            objs.append(parsed)
    except ValueError:
        # Handle SSE-wrapped error payloads if Google streams an error frame.
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload and payload != "[DONE]":
                    with contextlib.suppress(ValueError):
                        item = json.loads(payload)
                        if isinstance(item, dict):
                            objs.append(item)

    for obj in objs:
        err = obj.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message") or "").strip()
            if msg:
                return msg
        elif isinstance(err, str) and err.strip():
            return err.strip()

        res = obj.get("result")
        if isinstance(res, dict):
            # Google Workspace MCP returns HTTP 403 with JSON-RPC `result: {isError: true, content: [{type: "text", text: "..."}]}`.
            content = res.get("content")
            if isinstance(content, list) and content:
                parts = [str(c.get("text") or "").strip() for c in content if isinstance(c, dict) and c.get("text")]
                joined = " ".join(p for p in parts if p).strip()
                if joined:
                    return joined
            if res.get("isError"):
                mcp_txt = _extract_mcp_text(res).strip()
                if mcp_txt:
                    return mcp_txt
    return ""


def _parse_google_http_error(product: str, status: int, raw_text: str) -> dict[str, Any]:
    """Parse an upstream Google HTTP error into structured info + plain-words message (never truncating enable URLs)."""
    label = PRODUCT_LABELS.get(product, product.capitalize())
    detail = _extract_google_error_detail(raw_text)
    low = detail.lower()

    url_match = ENABLE_URL_RE.search(detail)
    enable_url = url_match.group(0).rstrip(".,;:") if url_match else None
    name_match = API_NAME_RE.match(detail)
    api_name = name_match.group(1).strip() if name_match else f"{label} MCP API"

    if status == 403 and ("not been used" in low or "disabled" in low or "service_disabled" in low):
        short = f"{api_name} is not enabled on Loam's Google Cloud project yet."
        if enable_url:
            msg = f"{short} Enable it at {enable_url} and wait a few minutes before retrying."
        elif detail:
            msg = f"{short} ({detail[:320]})"
        else:
            msg = short
        return {
            "kind": "api_disabled",
            "code": "api_disabled",
            "api_name": api_name,
            "enable_url": enable_url,
            "short_error": short,
            "message": msg,
            "detail": detail[:600],
        }

    if status == 403 and "ai-powered agent" in low:
        msg = "Google requires 'Use this client for an AI-powered agent' to be ticked on Loam's OAuth client in Google Cloud."
        return {
            "kind": "ai_agent_client_flag",
            "code": "ai_agent_client_flag",
            "api_name": api_name,
            "enable_url": enable_url,
            "short_error": msg,
            "message": msg,
            "detail": detail[:600],
        }

    if detail:
        msg = f"Google {label} returned HTTP {status}: {detail[:320]}"
        short = detail[:200]
    else:
        msg = f"Google {label} returned HTTP {status}."
        short = f"Returned HTTP {status}"

    return {
        "kind": "http_error",
        "code": f"http_{status}",
        "api_name": api_name,
        "enable_url": enable_url,
        "short_error": short,
        "message": msg,
        "detail": detail[:600],
    }


def _friendly_google_http_error(product: str, status: int, raw_text: str) -> str:
    return _parse_google_http_error(product, status, raw_text)["message"]


class RemoteMcpProductClient:
    """Streamable HTTP JSON-RPC 2.0 client for one `(account, product)` Google Workspace MCP server."""

    def __init__(
        self,
        product: str,
        endpoint: str,
        *,
        auth: GoogleAuthManager,
        quota: QuotaTracker,
        account_key: str | None = None,
        http_raw_fn: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
        clock: Callable[[], float] | None = None,
        on_health: Callable[[str | None, str, dict[str, Any]], None] | None = None,
        replay_cache: ReplayResultCache | None = None,
    ) -> None:
        self.product = product
        self.endpoint = endpoint.rstrip("/")
        self.account_key = account_key
        self._auth = auth
        self._quota = quota
        self._http_raw = http_raw_fn or default_raw_http
        self._clock = clock or time.time
        self._on_health = on_health
        self._replay_cache = replay_cache
        self._lock = threading.Lock()
        self._req_counter = 0
        self._session_id: str | None = None
        self._protocol_version: str = MCP_PROTOCOL_VERSION
        self._tools_cache: list[dict[str, Any]] | None = None
        self._tools_cached_at: float = 0.0

    def _next_id(self) -> int:
        with self._lock:
            self._req_counter += 1
            return self._req_counter

    def invalidate_session(self) -> None:
        with self._lock:
            self._session_id = None
            self._tools_cache = None
            self._tools_cached_at = 0.0

    def _emit_health(self, info: dict[str, Any]) -> None:
        if self._on_health is not None:
            self._on_health(self.account_key, self.product, info)

    def _rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        notification: bool = False,
        count_quota: bool = True,
        timeout_s: float = 35.0,
        update_health: bool = True,
    ) -> dict[str, Any]:
        for attempt in range(2):
            token = self._auth.get_valid_access_token(self.account_key, force_refresh=(attempt > 0))
            req_id = None if notification else self._next_id()
            payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
            if req_id is not None:
                payload["id"] = req_id

            send_params: dict[str, Any] | None = None
            if params is not None:
                send_params = dict(params)
            elif method in ("tools/list", "tools/call", "server/discover"):
                send_params = {}
            if send_params is not None and method in ("tools/list", "tools/call", "server/discover"):
                existing_meta = send_params.get("_meta")
                merged_meta = build_mcp_meta()
                if isinstance(existing_meta, dict):
                    merged_meta.update(existing_meta)
                send_params["_meta"] = merged_meta
            if send_params is not None:
                payload["params"] = send_params

            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
                "Mcp-Method": method,
                "User-Agent": "loam-google-mcp-proxy/1.2",
            }
            if method == "tools/call" and isinstance(send_params, dict) and isinstance(send_params.get("name"), str) and send_params["name"].strip():
                headers["Mcp-Name"] = send_params["name"].strip()
            if self._session_id:
                headers["Mcp-Session-Id"] = self._session_id

            status, resp_headers, raw = self._http_raw(
                "POST",
                self.endpoint,
                headers,
                json.dumps(payload).encode("utf-8"),
                timeout_s,
            )

            if status == 401 and attempt == 0:
                continue

            if status == 404 and self._session_id and method != "initialize":
                self._session_id = None
                continue

            if "mcp-session-id" in resp_headers and resp_headers["mcp-session-id"]:
                self._session_id = resp_headers["mcp-session-id"].strip()

            raw_text = raw.decode("utf-8", errors="replace")
            if _looks_throttled(status, raw_text):
                if count_quota:
                    self._quota.record(self.product, units=1, throttled=True, error=True)
                raise GoogleQuotaError(self.product)

            if status == 202 and notification:
                return {}

            if status == 401:
                self._auth.mark_needs_reconnect(
                    "Google rejected your sign-in token. Reconnect Google in Settings › Connections › Google.",
                    account=self.account_key,
                )
                raise GoogleReconnectRequired()

            if status >= 400:
                if count_quota:
                    self._quota.record(self.product, units=1, error=True)
                parsed = _parse_google_http_error(self.product, status, raw_text)
                if update_health and parsed["kind"] in ("api_disabled", "ai_agent_client_flag"):
                    self._emit_health(
                        {
                            "status": "disabled",
                            "error": parsed["short_error"],
                            "api_name": parsed["api_name"],
                            "enable_url": parsed["enable_url"],
                            "checked_at": self._clock(),
                        }
                    )
                elif update_health and status == 403 and parsed["detail"]:
                    self._emit_health(
                        {
                            "status": "error",
                            "error": parsed["short_error"],
                            "api_name": parsed["api_name"],
                            "enable_url": parsed["enable_url"],
                            "checked_at": self._clock(),
                        }
                    )
                if _looks_service_unavailable(parsed.get("detail") or parsed.get("message") or ""):
                    label = PRODUCT_LABELS.get(self.product, self.product.capitalize())
                    raise GoogleToolError(
                        f"Google {label} is temporarily unavailable right now. Please try again in a moment.",
                        code="service_unavailable",
                        status=503,
                        details=parsed,
                    )
                raise GoogleToolError(
                    parsed["message"],
                    code=parsed["code"],
                    status=status if 400 <= status < 600 else 502,
                    details=parsed,
                )

            if count_quota:
                self._quota.record(self.product, units=1)

            if notification or not raw.strip():
                return {}

            ctype = (resp_headers.get("content-type") or "").lower()
            stripped = raw_text.lstrip()
            if "text/event-stream" in ctype or (not stripped.startswith("{") and stripped.startswith(("event:", "data:", ":"))):
                msg = _parse_sse_jsonrpc(raw, req_id)
            else:
                try:
                    msg = json.loads(raw_text)
                except ValueError as exc:
                    raise GoogleToolError(
                        f"Google {PRODUCT_LABELS.get(self.product, self.product)} MCP returned non-JSON data.",
                        code="invalid_mcp_response",
                        status=502,
                    ) from exc

            if isinstance(msg, dict) and "error" in msg and msg["error"]:
                err = msg["error"]
                err_code = err.get("code") if isinstance(err, dict) else None
                err_msg = err.get("message") if isinstance(err, dict) else str(err)
                err_data = err.get("data") if isinstance(err, dict) and isinstance(err.get("data"), dict) else {}
                if _looks_throttled(0, str(err_msg)):
                    self._quota.record(self.product, units=0, throttled=True, error=True)
                    raise GoogleQuotaError(self.product, str(err_msg))
                if _looks_service_unavailable(str(err_msg)):
                    label = PRODUCT_LABELS.get(self.product, self.product.capitalize())
                    raise GoogleToolError(
                        f"Google {label} is temporarily unavailable right now. Please try again in a moment.",
                        code="service_unavailable",
                        status=503,
                        details={"rpc_code": err_code, "data": err_data},
                    )
                mapped_code = "mcp_error"
                if err_code == -32021:
                    mapped_code = "missing_client_capability"
                elif err_code == -32020:
                    mapped_code = "mcp_header_mismatch"
                raise GoogleToolError(
                    str(err_msg or "Google Workspace MCP tool error."),
                    code=mapped_code,
                    status=502,
                    details={"rpc_code": err_code, "data": err_data},
                )

            result = msg.get("result") if isinstance(msg, dict) else None
            if update_health and method in ("tools/list", "tools/call") and isinstance(result, dict) and not result.get("isError"):
                self._emit_health({"status": "ok", "checked_at": self._clock()})
            return result if isinstance(result, dict) else {"value": result}

        raise GoogleReconnectRequired()

    def ensure_initialized(self) -> None:
        if self._session_id:
            return
        self._rpc(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"elicitation": {"form": {}}},
                "clientInfo": dict(MCP_CLIENT_INFO),
            },
            count_quota=False,
        )
        with contextlib.suppress(GoogleToolError, GoogleAuthError):
            self._rpc("notifications/initialized", {}, notification=True, count_quota=False)

    def list_tools(self, *, force_refresh: bool = False, count_quota: bool = True, timeout_s: float = 35.0) -> list[dict[str, Any]]:
        now = self._clock()
        if (
            not force_refresh
            and self._tools_cache is not None
            and (now - self._tools_cached_at) < TOOLS_CACHE_TTL_S
        ):
            return self._tools_cache
        # MCP 2026-07-28 on Google Workspace is stateless (initialize returns -32601 on
        # Gmail, Calendar, and Drive); capabilities travel in params._meta on every call.
        res = self._rpc("tools/list", {}, count_quota=count_quota, timeout_s=timeout_s)
        tools = [t for t in (res.get("tools") or []) if isinstance(t, dict) and isinstance(t.get("name"), str)]
        self._tools_cache = tools
        self._tools_cached_at = now
        return tools

    def _resolve_upstream(
        self,
        candidate_names: tuple[str, ...],
        *,
        allow_speaking_for_owner: bool = False,
    ) -> tuple[str, dict[str, Any] | None]:
        for cname in candidate_names:
            if not allow_speaking_for_owner and cname in SPEAKING_FOR_OWNER_TOOLS:
                raise GoogleToolError(
                    f"Blocked direct call to {cname!r}: actions that speak for the owner require explicit approval.",
                    code="approval_required",
                    status=403,
                )

        upstream_name = candidate_names[0]
        schema: dict[str, Any] | None = None
        tools: list[dict[str, Any]] = []
        with contextlib.suppress(GoogleToolError):
            tools = self.list_tools()

        if tools:
            by_name = {t["name"]: t for t in tools}
            matched = next((by_name[n] for n in candidate_names if n in by_name), None)
            if matched is not None:
                upstream_name = matched["name"]
                schema = matched.get("inputSchema") if isinstance(matched.get("inputSchema"), dict) else None
            elif len(candidate_names) > 1:
                low_cands = [c.lower() for c in candidate_names]
                for t in tools:
                    tn = t["name"].lower()
                    if any(tn.endswith(c) for c in low_cands):
                        upstream_name = t["name"]
                        schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else None
                        break

        if not allow_speaking_for_owner and upstream_name in SPEAKING_FOR_OWNER_TOOLS:
            raise GoogleToolError(
                f"Blocked direct call to {upstream_name!r}: actions that speak for the owner require explicit approval.",
                code="approval_required",
                status=403,
            )
        return upstream_name, schema

    def _interpret_tool_result(
        self,
        result: dict[str, Any],
        *,
        upstream_name: str,
        mapped_args: dict[str, Any],
        allow_speaking_for_owner: bool = False,
    ) -> dict[str, Any]:
        if result.get("resultType") == "input_required":
            elic = parse_input_required(result, product=self.product, upstream_tool=upstream_name)
            if elic is None:
                raise GoogleToolError(
                    f"Google {PRODUCT_LABELS.get(self.product, self.product)} asked for confirmation in an unsupported format.",
                    code="unsupported_elicitation",
                    status=502,
                )
            raise GoogleInputRequiredError(
                product=self.product,
                upstream_tool=upstream_name,
                mapped_args=mapped_args,
                request_state=result.get("requestState"),
                elicitation=elic,
                allow_speaking_for_owner=allow_speaking_for_owner,
            )

        if result.get("isError"):
            gmeta = _extract_google_mcp_error_meta(result)
            text_err = _extract_mcp_text(result) or gmeta.get("message") or ""
            reason = str(gmeta.get("reason") or "")
            status_str = str(gmeta.get("status") or "")
            if _looks_throttled(0, text_err):
                self._quota.record(self.product, units=0, throttled=True, error=True)
                raise GoogleQuotaError(self.product, text_err)
            if _looks_service_unavailable(text_err, status_str):
                label = PRODUCT_LABELS.get(self.product, self.product.capitalize())
                raise GoogleToolError(
                    f"Google {label} is temporarily unavailable right now. Please try again in a moment.",
                    code="service_unavailable",
                    status=503,
                    details=gmeta,
                )
            low = text_err.lower()
            if reason == "UserDeniedAction" or "user declined the confirmation request" in low:
                raise GoogleToolError(
                    text_err or "Action canceled. The user declined the confirmation request.",
                    code="user_denied",
                    status=400,
                    details=gmeta,
                )
            if reason == "AdminPolicyBlock" or "administrator has blocked" in low:
                raise GoogleToolError(
                    text_err or "Action could not be completed. Your administrator has blocked third-party agents from performing this action.",
                    code="admin_policy_block",
                    status=403,
                    details=gmeta,
                )
            if _looks_dlp_or_grounding_restricted(text_err, reason):
                raise GoogleToolError(
                    text_err or "Cannot complete request because one or more events are restricted by DLP or grounding policies.",
                    code="dlp_restricted",
                    status=403,
                    details=gmeta,
                )
            if "not been used" in low or "disabled" in low or "service_disabled" in low:
                parsed = _parse_google_http_error(
                    self.product,
                    403,
                    json.dumps({"result": result}),
                )
                self._emit_health(
                    {
                        "status": "disabled",
                        "error": parsed["short_error"],
                        "api_name": parsed["api_name"],
                        "enable_url": parsed["enable_url"],
                        "checked_at": self._clock(),
                    }
                )
                raise GoogleToolError(parsed["message"], code="api_disabled", status=403, details=parsed)
            raise GoogleToolError(
                text_err or f"Google {PRODUCT_LABELS.get(self.product, self.product)} tool failed.",
                code="mcp_tool_error",
                status=400,
                details=gmeta,
            )

        return {
            "ok": True,
            "product": self.product,
            "upstream_tool": upstream_name,
            "result": _normalize_mcp_result(result),
        }

    def call_tool(
        self,
        candidate_names: tuple[str, ...],
        arguments: dict[str, Any],
        *,
        allow_speaking_for_owner: bool = False,
        use_cache: bool = True,
        raw_mapped: bool = False,
        count_quota: bool = True,
        update_health: bool = True,
    ) -> dict[str, Any]:
        """Find matching upstream tool from cached `tools/list`, map arguments, and execute."""
        if raw_mapped:
            upstream_name = candidate_names[0]
            if not allow_speaking_for_owner and upstream_name in SPEAKING_FOR_OWNER_TOOLS:
                raise GoogleToolError(
                    f"Blocked direct call to {upstream_name!r}: actions that speak for the owner require explicit approval.",
                    code="approval_required",
                    status=403,
                )
            mapped_args = json.loads(json.dumps(arguments))
        else:
            upstream_name, schema = self._resolve_upstream(
                candidate_names,
                allow_speaking_for_owner=allow_speaking_for_owner,
            )
            mapped_args = map_arguments_to_schema(arguments, schema)

        if use_cache and self._replay_cache is not None and self.account_key is not None:
            cached = self._replay_cache.pop(self.account_key, self.product, upstream_name, mapped_args)
            if cached is not None:
                cached["from_confirmation_cache"] = True
                return cached

        result = self._rpc(
            "tools/call",
            {"name": upstream_name, "arguments": mapped_args},
            count_quota=count_quota,
            update_health=update_health,
        )
        return self._interpret_tool_result(
            result,
            upstream_name=upstream_name,
            mapped_args=mapped_args,
            allow_speaking_for_owner=allow_speaking_for_owner,
        )

    def replay_tool(
        self,
        upstream_name: str,
        mapped_args: dict[str, Any],
        *,
        request_state: Any,
        input_responses: dict[str, Any],
        allow_speaking_for_owner: bool = False,
        count_quota: bool = True,
        timeout_s: float = 35.0,
    ) -> dict[str, Any]:
        """Replay an identical `tools/call` with top-level `requestState` and `inputResponses`."""
        if not allow_speaking_for_owner and upstream_name in SPEAKING_FOR_OWNER_TOOLS:
            raise GoogleToolError(
                f"Blocked direct call to {upstream_name!r}: actions that speak for the owner require explicit approval.",
                code="approval_required",
                status=403,
            )
        exact_args = json.loads(json.dumps(mapped_args))
        rpc_params: dict[str, Any] = {
            "name": upstream_name,
            "arguments": exact_args,
            "inputResponses": input_responses,
        }
        if request_state is not None:
            rpc_params["requestState"] = request_state
        result = self._rpc(
            "tools/call",
            rpc_params,
            count_quota=count_quota,
            timeout_s=timeout_s,
        )
        return self._interpret_tool_result(
            result,
            upstream_name=upstream_name,
            mapped_args=exact_args,
            allow_speaking_for_owner=allow_speaking_for_owner,
        )


# ---------------------------------------------------------------------------
# Guarded Workspace Service (Multi-Account Agent MCP + Owner Approval Executor)
# ---------------------------------------------------------------------------

class GoogleWorkspaceService:
    """Unified, guarded Google Workspace dispatcher backed by per-account private tokens."""

    def __init__(
        self,
        *,
        auth: GoogleAuthManager,
        actions: HeldActionStore,
        quota: QuotaTracker,
        cards: LoamCardsClient | None = None,
        endpoints: dict[str, str] | None = None,
        rest_bases: dict[str, str] | None = None,
        http_raw_fn: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
        clock: Callable[[], float] | None = None,
        attachment_dir: Path | None = None,
    ) -> None:
        self.auth = auth
        self.actions = actions
        self.quota = quota
        self.cards = cards if cards is not None else LoamCardsClient()
        self._http_raw = http_raw_fn or default_raw_http
        self._clock = clock or time.time
        self._attachment_dir = Path(attachment_dir) if attachment_dir is not None else None

        merged_mcp = dict(DEFAULT_MCP_ENDPOINTS)
        for p in DEFAULT_MCP_ENDPOINTS:
            env_k = f"LOAM_GOOGLE_{p.upper()}_MCP_URL"
            if os.environ.get(env_k):
                merged_mcp[p] = os.environ[env_k].strip()
        if endpoints:
            merged_mcp.update(endpoints)
        self._endpoints = merged_mcp

        self.rest_bases = {
            "people": (os.environ.get("LOAM_GOOGLE_PEOPLE_REST_URL") or PEOPLE_REST_BASE).rstrip("/"),
            "gmail": (os.environ.get("LOAM_GOOGLE_GMAIL_REST_URL") or GMAIL_REST_BASE).rstrip("/"),
            "calendar": (os.environ.get("LOAM_GOOGLE_CALENDAR_REST_URL") or CALENDAR_REST_BASE).rstrip("/"),
            "drive": (os.environ.get("LOAM_GOOGLE_DRIVE_REST_URL") or DRIVE_REST_BASE).rstrip("/"),
        }
        if rest_bases:
            for k, v in rest_bases.items():
                self.rest_bases[k] = v.rstrip("/")

        self._clients_lock = threading.Lock()
        self._account_clients: dict[tuple[str, str], RemoteMcpProductClient] = {}
        self._health_lock = threading.Lock()
        self._service_health: dict[tuple[str, str], dict[str, Any]] = {}
        self._replay_cache = ReplayResultCache(clock=self._clock)
        # Private in-memory preview sessions holding opaque Google `requestState`
        # for the owner's one-step full-access screen. NEVER serialized to clients
        # or written to the vault; cleared on cancel, grant, expiry, or disconnect.
        self._preview_lock = threading.Lock()
        self._preview_sessions: dict[str, dict[str, Any]] = {}

        # Default-account convenience mapping (preserves backward compatibility for direct callers/tests).
        self.mcp: dict[str, RemoteMcpProductClient] = {
            prod: RemoteMcpProductClient(
                prod,
                url,
                auth=self.auth,
                quota=self.quota,
                account_key=None,
                http_raw_fn=self._http_raw,
                clock=self._clock,
                on_health=self._record_service_health,
                replay_cache=self._replay_cache,
            )
            for prod, url in self._endpoints.items()
        }
        self.actions.set_on_expire(self._on_actions_expired)

    @staticmethod
    def _schema_accepts_draft_id(schema: dict[str, Any] | None) -> bool:
        props = (schema or {}).get("properties") if isinstance(schema, dict) else None
        return isinstance(props, dict) and ("draftId" in props or "draft_id" in props)

    @staticmethod
    def _companion_draft_id_from_record(rec: dict[str, Any] | None) -> str | None:
        if not isinstance(rec, dict):
            return None
        payload = rec.get("payload")
        if isinstance(payload, dict):
            cid = str(payload.get("companion_draft_id") or "").strip()
            if cid:
                return cid
        return None

    def _delete_companion_draft(self, draft_id: str, *, acct_key: str) -> dict[str, Any]:
        """Best-effort permanent delete of a companion draft via Gmail REST.

        Never raises so an already-succeeded send, cancel, dismiss, or expiry
        is never blocked or falsely reported as failed.
        """
        clean_id = (draft_id or "").strip()
        if not clean_id or not acct_key:
            return {"attempted": False, "deleted": False, "status": 0}
        url = f"{self.rest_bases['gmail']}/users/me/drafts/{urllib.parse.quote(clean_id, safe='')}"
        status = 0
        try:
            for attempt in range(2):
                token = self.auth.get_valid_access_token(acct_key, force_refresh=(attempt > 0))
                headers = {
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                    "User-Agent": "loam-google-rest/1.5",
                }
                status, _, raw = self._http_raw("DELETE", url, headers, None, 15.0)
                if status == 401 and attempt == 0:
                    continue
                raw_text = raw.decode("utf-8", errors="replace")
                if _looks_throttled(status, raw_text):
                    self.quota.record("gmail", units=1, throttled=True, error=True)
                    return {"attempted": True, "deleted": False, "status": int(status)}
                if status in (200, 202, 204, 404):
                    self.quota.record("gmail", units=1)
                    return {"attempted": True, "deleted": True, "status": int(status)}
                self.quota.record("gmail", units=1, error=True)
                return {"attempted": True, "deleted": False, "status": int(status)}
        except Exception:  # noqa: BLE001
            return {"attempted": True, "deleted": False, "status": int(status)}
        return {"attempted": True, "deleted": False, "status": int(status)}

    def _cleanup_companion_draft_for_record(self, rec: dict[str, Any] | None) -> dict[str, Any] | None:
        cid = self._companion_draft_id_from_record(rec)
        if not cid or not isinstance(rec, dict):
            return None
        acct_key = str(rec.get("account_key") or "").strip()
        if not acct_key:
            acct_email = str(rec.get("account") or "").strip()
            if acct_email:
                with contextlib.suppress(GoogleAuthError, Exception):
                    acct = self.auth.resolve_account(acct_email)
                    acct_key = str(acct.get("key") or "").strip()
        if not acct_key:
            return None
        return self._delete_companion_draft(cid, acct_key=acct_key)

    def _on_actions_expired(self, expired: list[dict[str, Any]]) -> None:
        for rec in expired:
            self._delete_action_card(rec)
            self._cleanup_companion_draft_for_record(rec)

    def _client(self, account_key: str, product: str) -> RemoteMcpProductClient:
        cache_key = (account_key, product)
        with self._clients_lock:
            client = self._account_clients.get(cache_key)
            if client is None:
                client = RemoteMcpProductClient(
                    product,
                    self._endpoints[product],
                    auth=self.auth,
                    quota=self.quota,
                    account_key=account_key,
                    http_raw_fn=self._http_raw,
                    clock=self._clock,
                    on_health=self._record_service_health,
                    replay_cache=self._replay_cache,
                )
                self._account_clients[cache_key] = client
            return client

    def _record_service_health(self, account_key: str | None, product: str, info: dict[str, Any]) -> None:
        svc_id = PRODUCT_TO_SERVICE.get(product, product)
        key = account_key
        if not key:
            with contextlib.suppress(GoogleAuthError):
                key = self.auth.resolve_account(None)["key"]
        if not key:
            return
        with self._health_lock:
            self._service_health[(key, svc_id)] = dict(info)

    def reset_sessions(self, *, account_key: str | None = None) -> None:
        self._replay_cache.clear(account_key=account_key)
        with self._preview_lock:
            if account_key is None:
                self._preview_sessions.clear()
            else:
                for pid in [k for k, v in self._preview_sessions.items() if v.get("account_key") == account_key]:
                    self._preview_sessions.pop(pid, None)
        if account_key is None:
            for client in self.mcp.values():
                client.invalidate_session()
            with self._clients_lock:
                for client in self._account_clients.values():
                    client.invalidate_session()
                self._account_clients.clear()
            with self._health_lock:
                self._service_health.clear()
            return

        with self._clients_lock:
            for k in [k for k in self._account_clients if k[0] == account_key]:
                self._account_clients.pop(k).invalidate_session()
        with self._health_lock:
            for k in [k for k in self._service_health if k[0] == account_key]:
                self._service_health.pop(k, None)

    def _probe_one_service(self, account_key: str, svc_id: str, *, force: bool = False) -> None:
        prod = SERVICE_TO_PRODUCT.get(svc_id)
        if not prod:
            return
        now = self._clock()
        if not force:
            with self._health_lock:
                existing = self._service_health.get((account_key, svc_id))
            if existing is not None:
                ttl = HEALTH_OK_TTL_S if existing.get("status") == "ok" else HEALTH_ERR_TTL_S
                if (now - float(existing.get("checked_at") or 0)) < ttl:
                    return

        client = self._client(account_key, prod)
        try:
            client.list_tools(force_refresh=force, count_quota=False, timeout_s=10.0)
            self._record_service_health(account_key, prod, {"status": "ok", "checked_at": self._clock()})
        except GoogleReconnectRequired:
            return
        except GoogleToolError as exc:
            # Google's ESF proxy returns HTTP 403 on `tools/list` with `{"result":{"tools":[...]}}`
            # and no error text when an MCP API is disabled; run one lightweight read-only `tools/call`
            # to retrieve the exact error message and Google Cloud enable link.
            if exc.status == 403 and not (exc.details and exc.details.get("detail")):
                probe_tool, probe_args = PROBE_TOOLS[prod]
                try:
                    client._rpc(
                        "tools/call",
                        {"name": probe_tool, "arguments": probe_args},
                        count_quota=False,
                        timeout_s=10.0,
                    )
                    self._record_service_health(account_key, prod, {"status": "ok", "checked_at": self._clock()})
                except GoogleToolError as exc2:
                    if exc2.code not in ("api_disabled", "ai_agent_client_flag") and not exc2.details.get("detail"):
                        self._record_service_health(
                            account_key,
                            prod,
                            {
                                "status": "error",
                                "error": str(exc2)[:200],
                                "api_name": f"{PRODUCT_LABELS.get(prod, prod.capitalize())} MCP API",
                                "enable_url": None,
                                "checked_at": self._clock(),
                            },
                        )
                except (GoogleReconnectRequired, GoogleAuthError):
                    return
            elif exc.status == 403 and exc.code not in ("api_disabled", "ai_agent_client_flag"):
                self._record_service_health(
                    account_key,
                    prod,
                    {
                        "status": "error",
                        "error": exc.details.get("short_error") or str(exc)[:200],
                        "api_name": exc.details.get("api_name") or f"{PRODUCT_LABELS.get(prod, prod.capitalize())} MCP API",
                        "enable_url": exc.details.get("enable_url"),
                        "checked_at": self._clock(),
                    },
                )
        except GoogleAuthError:
            return

    def probe_connected_accounts(self, *, force: bool = False) -> None:
        """Probe granted MCP services for every connected account in parallel (cached, zero quota)."""
        st = self.auth.status()
        tasks: list[tuple[str, str]] = []
        for acct in st.get("accounts") or []:
            if not acct.get("connected"):
                continue
            acct_key = str(acct.get("id") or "")
            if not acct_key:
                continue
            for svc in acct.get("services") or []:
                svc_id = str(svc.get("id") or "")
                if svc_id in SERVICE_TO_PRODUCT:
                    tasks.append((acct_key, svc_id))
        if not tasks:
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(tasks))) as pool:
            futs = [pool.submit(self._probe_one_service, k, s, force=force) for k, s in tasks]
            for fut in futs:
                with contextlib.suppress(Exception):
                    fut.result(timeout=15.0)

    def status_payload(self, *, check_services: bool = False, force_check: bool = False) -> dict[str, Any]:
        """Build full status dict merging auth metadata, per-service health, pending approvals, and quota."""
        if check_services:
            self.probe_connected_accounts(force=force_check)
        st = self.auth.status()
        with self._health_lock:
            health_snap = {k: dict(v) for k, v in self._service_health.items()}

        any_service_issues = False
        for acct in st.get("accounts") or []:
            acct_key = str(acct.get("id") or "")
            enriched_services: list[dict[str, Any]] = []
            acct_has_issues = False
            for svc in acct.get("services") or []:
                svc_id = str(svc.get("id") or "")
                item = dict(svc)
                h = health_snap.get((acct_key, svc_id))
                if h and acct.get("connected"):
                    item["status"] = str(h.get("status") or "ok")
                    if item["status"] in ("disabled", "error"):
                        acct_has_issues = True
                        any_service_issues = True
                        if h.get("error"):
                            item["error"] = h["error"]
                        if h.get("api_name"):
                            item["api_name"] = h["api_name"]
                        if h.get("enable_url"):
                            item["enable_url"] = h["enable_url"]
                else:
                    item["status"] = "unknown" if acct.get("connected") else "disconnected"
                enriched_services.append(item)
            acct["services"] = enriched_services
            acct["has_service_issues"] = acct_has_issues

        default_acct = next((a for a in (st.get("accounts") or []) if a.get("default")), None)
        if default_acct is not None:
            st["services"] = default_acct["services"]
        st["any_service_issues"] = any_service_issues

        pending = self.actions.list_pending()
        return {
            "ok": True,
            **st,
            "pending_actions": pending,
            "pending_count": len(pending),
            "quota_today": self.quota.today(),
        }

    def _rest_json(
        self,
        product: str,
        method: str,
        url: str,
        *,
        account_key: str | None = None,
        json_body: dict[str, Any] | None = None,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        for attempt in range(2):
            token = self.auth.get_valid_access_token(account_key, force_refresh=(attempt > 0))
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": "loam-google-rest/1.5",
            }
            data: bytes | None = None
            if json_body is not None:
                data = json.dumps(json_body).encode("utf-8")
                headers["Content-Type"] = "application/json"

            if max_bytes is not None and self._http_raw is default_raw_http:
                status, _resp_headers, raw = default_raw_http(method, url, headers, data, 30.0, max_bytes=max_bytes)
            else:
                status, _resp_headers, raw = self._http_raw(method, url, headers, data, 30.0)
            if status == 401 and attempt == 0:
                continue
            raw_text = raw.decode("utf-8", errors="replace")
            if _looks_throttled(status, raw_text):
                self.quota.record(product, units=1, throttled=True, error=True)
                raise GoogleQuotaError(product)
            if status == 401:
                self.auth.mark_needs_reconnect(
                    "Google rejected your sign-in token. Reconnect Google in Settings › Connections › Google.",
                    account=account_key,
                )
                raise GoogleReconnectRequired()
            if status >= 400:
                self.quota.record(product, units=1, error=True)
                parsed = _parse_google_http_error(product, status, raw_text)
                raise GoogleToolError(
                    parsed["message"],
                    code=parsed["code"],
                    status=status if 400 <= status < 600 else 502,
                    details=parsed,
                )
            self.quota.record(product, units=1)
            if not raw_text.strip():
                return {}
            try:
                parsed = json.loads(raw_text)
                return parsed if isinstance(parsed, dict) else {"value": parsed}
            except ValueError as exc:
                if max_bytes is not None and len(raw) >= max_bytes:
                    raise GoogleToolError(
                        "Response exceeded the maximum supported attachment size (25 MB).",
                        code="attachment_too_large",
                        status=413,
                    ) from exc
                return {"raw": raw_text[:500]}
        raise GoogleReconnectRequired()

    @staticmethod
    def _tag_account(res: dict[str, Any], acct: dict[str, Any]) -> dict[str, Any]:
        if acct.get("email"):
            res["account"] = acct["email"]
        return res

    def _format_probe_confirmation(
        self,
        exc: GoogleInputRequiredError,
        *,
        tool: str,
        raw_args: dict[str, Any],
        acct: dict[str, Any],
    ) -> dict[str, Any]:
        """Return confirmation metadata for a loopback verification probe WITHOUT creating an owner-visible card."""
        acct_email = str(acct.get("email") or "")
        elic = exc.elicitation
        _, summary, agent_phrase = _describe_confirmation_call(
            tool, exc.upstream_tool, raw_args, exc.mapped_args, exc.product
        )
        return {
            "ok": True,
            "needs_confirmation": True,
            "held": False,
            "probe": True,
            "code": "confirmation_required",
            "product": exc.product,
            "upstream_tool": exc.upstream_tool,
            "account": acct_email,
            "action_id": None,
            "summary": summary,
            "has_always_choice": bool(elic.get("has_always_choice")),
            "has_always_tool_choice": bool(elic.get("has_always_tool_choice")),
            "options": [
                {"value": o.get("value"), "label": o.get("label")}
                for o in (elic.get("options") or [])
                if isinstance(o, dict)
            ],
            "message": f"Probe: Google wants owner confirmation before agents {agent_phrase} (not held for owner).",
        }

    def _publish_action_card(
        self,
        rec_pub: dict[str, Any],
        meta: dict[str, Any],
        *,
        setup_step: str | None = None,
    ) -> tuple[bool, str | None]:
        """Post/dedupe a held action to `$LOAM_PLUGIN_CARDS_URL` (skipping Settings setup steps).

        Returns `(inline_card, loam_card_id)`. Falls back cleanly to the local
        notifier if the cards gateway is unreachable or unset.
        """
        if setup_step or not self.cards.enabled:
            return False, None
        tid = meta.get("thread_id")
        persona = meta.get("persona")
        card = self.cards.create_or_update(
            rec_pub,
            thread_id=tid,
            persona=persona,
            ttl_seconds=int(meta.get("ttl_seconds") or 86400),
            notify=bool(meta.get("want_notify")),
        )
        if isinstance(card, dict) and card.get("id"):
            cid = str(card["id"])
            self.actions.set_loam_card_id(rec_pub["id"], cid)
            return bool(tid), cid
        # Graceful fallback on older/unreachable cards gateway: deliver single fallback push if warranted.
        if meta.get("want_notify"):
            self.actions.trigger_notify(
                str(meta.get("notify_msg") or rec_pub.get("summary") or "Google approval waiting"),
                str(meta.get("requested_by") or "agent"),
            )
        return False, None

    def _resolve_action_card(
        self,
        rec: dict[str, Any],
        *,
        outcome: str,
        choice_label: str = "",
        cleared_count: int = 0,
    ) -> dict[str, Any] | None:
        cid = str(rec.get("loam_card_id") or "").strip()
        if not cid or not self.cards.enabled:
            return None
        tid = str(rec.get("thread_id") or "").strip() or None
        persona = rec.get("persona") or rec.get("requested_by")
        spec = build_resolution_payload(
            rec,
            outcome=outcome,
            choice_label=choice_label,
            cleared_count=cleared_count,
        )
        return self.cards.resolve_card(
            cid,
            status=spec["status"],
            summary=spec["summary"],
            kind=spec["kind"],
            post_receipt=bool(tid),
            wake=bool(tid),
            persona=persona,
            resume_prompt=spec["resume_prompt"] if tid else "",
        )

    def _delete_action_card(self, rec: dict[str, Any] | None) -> None:
        if not isinstance(rec, dict) or not self.cards.enabled:
            return
        cid = str(rec.get("loam_card_id") or "").strip()
        if cid:
            self.cards.delete_card(cid)

    def clear_actions_for_disconnect(
        self,
        *,
        account: str | None = None,
        account_key: str | None = None,
        clear_all: bool = False,
    ) -> int:
        """Delete matching Loam cards and remove held actions when disconnecting an account."""
        if clear_all:
            items = self.actions.list_internal_all()
            for item in items:
                self._delete_action_card(item)
            self.actions.clear_all()
            return len(items)
        items = self.actions.list_internal_for_account(account=account, account_key=account_key)
        for item in items:
            self._delete_action_card(item)
        return self.actions.remove_for_account(account=account, account_key=account_key)

    def _resolve_covered_confirmations(
        self,
        *,
        acct_key: str,
        acct_email: str,
        product: str,
        upstream_tool: str,
        exclude_id: str | None = None,
    ) -> dict[str, int]:
        """Retry or retire open confirmations covered by `ALLOW_TOOL_ALWAYS` — NEVER sends `decline` to Google."""
        matches = self.actions.find_matching_confirmations(
            account_key=acct_key,
            account=acct_email,
            product=product,
            upstream_tool=upstream_tool,
            exclude_id=exclude_id,
        )
        if not matches:
            return {"cleared": 0, "retried": 0, "retired": 0}
        retried = 0
        retired = 0
        client = self._client(acct_key, product) if product in self._endpoints else None
        can_retry = client is not None and upstream_tool in SAFE_RETRY_UPSTREAM_TOOLS
        for other in matches:
            oid = str(other.get("id") or "")
            if not oid:
                continue
            pay = other.get("payload") if isinstance(other.get("payload"), dict) else {}
            det = other.get("details") if isinstance(other.get("details"), dict) else {}
            is_setup = bool(pay.get("setup_step") or det.get("setup_step"))
            allow_speaking = bool(pay.get("allow_speaking_for_owner"))
            other_args = pay.get("mapped_args") if isinstance(pay.get("mapped_args"), dict) else {}
            if not is_setup and can_retry and not allow_speaking and client is not None:
                try:
                    retry_out = client.call_tool(
                        (upstream_tool,),
                        other_args,
                        allow_speaking_for_owner=False,
                        use_cache=False,
                        raw_mapped=True,
                    )
                    self._replay_cache.put(acct_key, product, upstream_tool, other_args, retry_out)
                    self.actions.remove(oid)
                    self._delete_action_card(other)
                    retried += 1
                    continue
                except (GoogleInputRequiredError, GoogleToolError, GoogleAuthError, Exception):
                    # Cannot satisfy via retry right now — retire locally without sending Google a decline.
                    pass
            self.actions.remove(oid)
            self._delete_action_card(other)
            retired += 1
        return {"cleared": retried + retired, "retried": retried, "retired": retired}

    def _hold_confirmation(
        self,
        exc: GoogleInputRequiredError,
        *,
        tool: str,
        raw_args: dict[str, Any],
        agent: str,
        acct: dict[str, Any],
        notify: bool = True,
        setup_step: str | None = None,
        setup_label: str | None = None,
        summary_override: str | None = None,
        action_phrase_override: str | None = None,
        thread_id: str | None = None,
        session_id: str | None = None,
        companion_draft_id: str | None = None,
        companion_draft_consumed_on_send: bool = False,
    ) -> dict[str, Any]:
        """Hold Google's `input_required` prompt for the owner and return immediately (never auto-answer)."""
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        step_id = f"{exc.product}:{exc.upstream_tool}"
        if step_id in READ_SETUP_TOOLS:
            self.auth.set_read_setup_tool(acct_key, exc.product, exc.upstream_tool, allowed=False)
        if (
            not exc.allow_speaking_for_owner
            and exc.upstream_tool not in SPEAKING_FOR_OWNER_TOOLS
            and step_id not in PER_CALL_ONLY_TOOL_KEYS
            and (step_id in FULL_ACCESS_CORE_TOOLS or bool(exc.elicitation.get("has_always_tool_choice")))
        ):
            self.auth.set_full_access_tool(acct_key, exc.product, exc.upstream_tool, allowed=False)

        elic = exc.elicitation
        title, summary, agent_phrase = _describe_confirmation_call(
            tool, exc.upstream_tool, raw_args, exc.mapped_args, exc.product
        )
        if summary_override:
            summary = summary_override
        if action_phrase_override:
            agent_phrase = action_phrase_override
        clean_companion = (companion_draft_id or "").strip() or None
        dedupe_suffix = (
            f":setup:{setup_step}"
            if setup_step
            else (f":draft:{clean_companion}" if clean_companion else "")
        )
        dedupe_key = f"{acct_key}:{exc.product}:{exc.upstream_tool}:{_canonical_args_json(exc.mapped_args)}{dedupe_suffix}"
        prod_label = elic.get("product_label") or PRODUCT_LABELS.get(exc.product, exc.product.capitalize())
        details = {
            "account": acct_email,
            "product": exc.product,
            "product_label": prod_label,
            "tool": tool,
            "upstream_tool": exc.upstream_tool,
            "action_phrase": agent_phrase,
            "meta_title": elic.get("meta_title") or "",
            "message": elic.get("message") or "",
            "question_title": elic.get("question_title") or "",
            "options": elic.get("options") or [],
            "has_always_choice": bool(elic.get("has_always_choice")),
            "has_always_tool_choice": bool(elic.get("has_always_tool_choice")),
            **({"setup_step": setup_step} if setup_step else {}),
            **({"setup_label": setup_label} if setup_label else {}),
        }
        payload = {
            "product": exc.product,
            "tool": tool,
            "upstream_tool": exc.upstream_tool,
            "mapped_args": exc.mapped_args,
            "request_key": elic.get("request_key") or "approval_choice",
            "field_key": elic.get("field_key") or "approval_choice",
            "request_state": exc.request_state,
            "allowed_values": [o["value"] for o in (elic.get("options") or [])],
            "option_labels": {o["value"]: o["label"] for o in (elic.get("options") or [])},
            "allow_speaking_for_owner": bool(exc.allow_speaking_for_owner),
            **({"setup_step": setup_step} if setup_step else {}),
            **({"setup_label": setup_label} if setup_label else {}),
            **({"companion_draft_id": clean_companion} if clean_companion else {}),
            **({"companion_draft_consumed_on_send": True} if (clean_companion and companion_draft_consumed_on_send) else {}),
        }
        # At most one push notification per (account, product) while confirmations remain open.
        notify_group_key = f"{acct_key}:{exc.product}" if (notify and not setup_step) else None
        notify_summary = f"Google wants your OK for {prod_label}"
        clean_tid = (thread_id or "").strip() or None
        clean_sid = (session_id or "").strip() or None
        persona_slug = normalize_persona_slug(agent)
        defer_notify = bool(self.cards.enabled and not setup_step)
        rec, meta = self.actions.create_with_meta(
            kind="google_confirmation",
            requested_by=agent,
            account=acct_email,
            account_key=acct_key,
            title=title,
            summary=summary,
            details=details,
            payload=payload,
            notify=notify,
            notify_group_key=notify_group_key,
            notify_summary=notify_summary,
            dedupe_key=dedupe_key,
            thread_id=clean_tid,
            session_id=clean_sid,
            persona=persona_slug,
            defer_notify=defer_notify,
        )
        inline_card, card_id = self._publish_action_card(rec, meta, setup_step=setup_step)
        if inline_card:
            plain = (
                f"Google asked for the owner's confirmation before agents {agent_phrase} ({acct_email}). "
                "An inline approval card is already shown in this thread — do NOT tell the owner to open Settings "
                "and do NOT draw your own fenced card block. Write at most a brief line if helpful and stop; "
                "Loam will automatically resume you once the owner responds."
            )
        else:
            plain = (
                f"Google wants your OK before agents {agent_phrase}; "
                "it's waiting in Settings › Connections › Google. "
                "Try this call again after the owner answers."
            )
        return {
            "ok": True,
            "needs_confirmation": True,
            "held": True,
            "inline_card": inline_card,
            **({"card_id": card_id} if card_id else {}),
            "code": "confirmation_required",
            "product": exc.product,
            "upstream_tool": exc.upstream_tool,
            "account": acct_email,
            "action_id": rec["id"],
            "action": rec,
            "message": plain,
        }

    # -- Agent MCP Tool Dispatch (STRICTLY GUARDED) ---------------------------

    def dispatch_agent_tool(
        self,
        tool: str,
        args: dict[str, Any] | None,
        *,
        agent: str = "agent",
        hold_confirmation: bool = True,
        thread_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        a = dict(args or {})
        raw_account = a.pop("account", None)
        if raw_account is not None and not isinstance(raw_account, str):
            raise GoogleToolError("account must be an email string.", code="invalid_argument")
        account_arg = raw_account.strip() if isinstance(raw_account, str) and raw_account.strip() else None
        clean_tid = (thread_id or "").strip() or None
        clean_sid = (session_id or "").strip() or None

        # 1. Status & held actions queue
        if tool == "google_status":
            if account_arg:
                self.auth.resolve_account(account_arg)
            full = self.status_payload(check_services=False)
            pending = full["pending_actions"]
            connection = {
                k: v
                for k, v in full.items()
                if k not in ("ok", "pending_actions", "pending_count", "quota_today")
            }
            return {
                "ok": True,
                "default_account": full.get("default_account"),
                "accounts": full.get("accounts") or [],
                "connection": connection,
                "pending_approvals_count": len(pending),
                "pending_approvals": pending,
                "quota_today": full["quota_today"],
            }
        if tool == "google_list_pending_actions":
            if account_arg:
                acct = self.auth.resolve_account(account_arg)
                return {
                    "ok": True,
                    "account": acct["email"],
                    "pending_actions": self.actions.list_pending(account=acct["email"], account_key=acct["key"]),
                }
            return {"ok": True, "pending_actions": self.actions.list_pending()}
        if tool == "google_cancel_pending_action":
            if account_arg:
                self.auth.resolve_account(account_arg)
            aid = str(a.get("action_id") or "").strip()
            if not aid:
                raise GoogleToolError("action_id is required.", code="missing_argument")
            existing_rec = self.actions.get_for_execution(aid)
            if existing_rec and existing_rec.get("kind") == "google_confirmation":
                # Agents must NEVER send `decline` to Google on the owner's behalf; retire locally only.
                removed = self.retire_action(aid)
            else:
                removed = bool(self.dismiss_action_detail(aid, by_owner=False).get("dismissed"))
            return {"ok": True, "removed": removed, "action_id": aid}

        # Every product tool below resolves the target account (default if omitted).
        acct = self.auth.resolve_account(account_arg)
        try:
            return self._dispatch_product_tool(
                tool,
                a,
                agent=agent,
                acct=acct,
                thread_id=clean_tid,
                session_id=clean_sid,
            )
        except GoogleInputRequiredError as exc:
            if not hold_confirmation:
                return self._format_probe_confirmation(exc, tool=tool, raw_args=a, acct=acct)
            return self._hold_confirmation(
                exc,
                tool=tool,
                raw_args=a,
                agent=agent,
                acct=acct,
                notify=True,
                thread_id=clean_tid,
                session_id=clean_sid,
            )

    def _dispatch_product_tool(
        self,
        tool: str,
        a: dict[str, Any],
        *,
        agent: str,
        acct: dict[str, Any],
        thread_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        acct_key = str(acct["key"])

        # 2. Gmail (MCP-first, speaking-for-owner is draft or held action)
        if tool == "gmail_search_threads":
            return self._tag_account(self._gmail_search_threads(a, acct_key=acct_key), acct)
        if tool == "gmail_get_thread":
            if not a.get("thread_id"):
                raise GoogleToolError("thread_id is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("get_thread",), a), acct)
        if tool == "gmail_get_message":
            if not a.get("message_id"):
                raise GoogleToolError("message_id is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("get_message",), a), acct)
        if tool == "gmail_get_attachment":
            return self._tag_account(self._gmail_get_attachment(a, acct_key=acct_key), acct)
        if tool == "gmail_list_labels":
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("list_labels",), {}), acct)
        if tool == "gmail_create_label":
            if not a.get("name") and not a.get("display_name") and not a.get("displayName"):
                raise GoogleToolError("name is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("create_label",), a), acct)
        if tool == "gmail_delete_label":
            if not a.get("label_id"):
                raise GoogleToolError("label_id is required.", code="missing_argument")
            client = self._client(acct_key, "gmail")
            tools: list[dict[str, Any]] = []
            with contextlib.suppress(GoogleToolError):
                tools = client.list_tools()
            if tools and "delete_label" not in {t["name"] for t in tools}:
                raise GoogleToolError(
                    "Google's Gmail server does not allow deleting labels through agents. Delete this label in Gmail instead.",
                    code="unsupported_by_google_mcp",
                    status=501,
                )
            return self._tag_account(client.call_tool(("delete_label",), a), acct)
        if tool == "gmail_modify_labels":
            return self._tag_account(self._gmail_modify_labels(a, acct_key=acct_key), acct)
        if tool == "gmail_archive":
            if a.get("thread_id"):
                return self._tag_account(
                    self._client(acct_key, "gmail").call_tool(
                        ("archive_thread", "unlabel_thread"),
                        {"thread_id": a["thread_id"], "label_ids": ["INBOX"]},
                    ),
                    acct,
                )
            if a.get("message_id"):
                return self._tag_account(
                    self._client(acct_key, "gmail").call_tool(
                        ("archive_message", "unlabel_message", "update_message_labels"),
                        {"message_id": a["message_id"], "label_ids": ["INBOX"], "remove_labels": ["INBOX"]},
                    ),
                    acct,
                )
            raise GoogleToolError("Provide thread_id or message_id.", code="missing_argument")
        if tool == "gmail_trash":
            if a.get("thread_id"):
                return self._tag_account(self._client(acct_key, "gmail").call_tool(("trash_thread", "trash_message"), a), acct)
            if a.get("message_id"):
                return self._tag_account(self._client(acct_key, "gmail").call_tool(("trash_message",), a), acct)
            raise GoogleToolError("Provide message_id or thread_id.", code="missing_argument")
        if tool == "gmail_untrash":
            return self._tag_account(self._gmail_untrash(a, acct=acct), acct)
        if tool == "gmail_mark_spam":
            if a.get("thread_id"):
                return self._tag_account(self._client(acct_key, "gmail").call_tool(("mark_thread_spam",), a), acct)
            if a.get("message_id"):
                return self._tag_account(self._client(acct_key, "gmail").call_tool(("mark_message_spam",), a), acct)
            raise GoogleToolError("Provide message_id or thread_id.", code="missing_argument")
        if tool == "gmail_list_filters":
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("list_filters",), a), acct)
        if tool == "gmail_create_filter":
            if not a.get("criteria") or not a.get("action"):
                raise GoogleToolError("criteria and action objects are required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("create_filter",), a), acct)
        if tool == "gmail_list_drafts":
            a.setdefault("max_results", 10)
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("list_drafts",), a), acct)
        if tool == "gmail_get_draft":
            if not a.get("draft_id"):
                raise GoogleToolError("draft_id is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("get_draft",), a), acct)
        if tool == "gmail_create_draft":
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("create_draft",), a), acct)
        if tool == "gmail_update_draft":
            if not a.get("draft_id"):
                raise GoogleToolError("draft_id is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "gmail").call_tool(("update_draft",), a), acct)
        if tool == "gmail_propose_send":
            return self._propose_gmail_send(a, agent=agent, acct=acct, thread_id=thread_id, session_id=session_id)

        # 3. Calendar (MCP-first; own events direct; RSVP & external invites held)
        if tool == "calendar_list_calendars":
            return self._tag_account(self._client(acct_key, "calendar").call_tool(("list_calendars",), a), acct)
        if tool == "calendar_list_events":
            # Calendar MCP `list_events` does not accept `single_events` / `singleEvents` (400 Unknown name).
            a.pop("single_events", None)
            a.pop("singleEvents", None)
            a.setdefault("calendar_id", "primary")
            a.setdefault("max_results", 20)
            return self._tag_account(self._list_calendar_events_with_dlp_fallback(acct_key, a), acct)
        if tool == "calendar_search_events":
            if not a.get("query"):
                raise GoogleToolError("query is required.", code="missing_argument")
            a.setdefault("max_results", 20)
            cal_id = str(a.get("calendar_id") or a.get("calendarId") or "").strip()
            has_time_filter = any(a.get(k) not in (None, "") for k in (*_CALENDAR_START_KEYS, *_CALENDAR_END_KEYS))
            # Calendar MCP `search_events` only accepts {query, pageSize, pageToken} on the primary calendar;
            # when a non-primary calendar or time window is given, use `list_events` with `fullText`.
            if has_time_filter or (cal_id and cal_id != "primary"):
                list_args = dict(a)
                list_args.setdefault("calendar_id", cal_id or "primary")
                list_args["fullText"] = str(list_args.pop("query"))
                return self._tag_account(self._list_calendar_events_with_dlp_fallback(acct_key, list_args), acct)
            search_args = {k: v for k, v in a.items() if k not in ("calendar_id", "calendarId")}
            try:
                return self._tag_account(
                    self._client(acct_key, "calendar").call_tool(("search_events", "list_events"), search_args),
                    acct,
                )
            except GoogleToolError as exc:
                if _is_calendar_dlp_error(exc):
                    raise GoogleToolError(
                        (
                            f"{exc} Retry calendar_search_events with time_min and time_max "
                            "to return matching events outside the restricted span and identify which time span was withheld."
                        ),
                        code="dlp_restricted",
                        status=exc.status,
                        details=exc.details,
                    ) from exc
                raise
        if tool == "calendar_get_event":
            if not a.get("event_id"):
                raise GoogleToolError("event_id is required.", code="missing_argument")
            a.setdefault("calendar_id", "primary")
            return self._tag_account(self._client(acct_key, "calendar").call_tool(("get_event",), a), acct)
        if tool == "calendar_suggest_time":
            return self._tag_account(self._client(acct_key, "calendar").call_tool(("suggest_time",), a), acct)
        if tool == "calendar_create_event":
            self._refuse_external_attendees(a, action_hint="calendar_propose_invite", account_email=str(acct.get("email") or ""))
            a.setdefault("calendar_id", "primary")
            return self._tag_account(self._client(acct_key, "calendar").call_tool(("create_event",), a), acct)
        if tool == "calendar_update_event":
            if not a.get("event_id"):
                raise GoogleToolError("event_id is required.", code="missing_argument")
            self._refuse_external_attendees(a, action_hint="calendar_propose_invite", account_email=str(acct.get("email") or ""))
            a.setdefault("calendar_id", "primary")
            return self._tag_account(self._client(acct_key, "calendar").call_tool(("update_event",), a), acct)
        if tool == "calendar_delete_event":
            if not a.get("event_id"):
                raise GoogleToolError("event_id is required.", code="missing_argument")
            a.setdefault("calendar_id", "primary")
            return self._tag_account(self._client(acct_key, "calendar").call_tool(("delete_event",), a), acct)
        if tool == "calendar_propose_rsvp":
            return self._propose_calendar_rsvp(a, agent=agent, acct=acct, thread_id=thread_id, session_id=session_id)
        if tool == "calendar_propose_invite":
            return self._propose_calendar_invite(a, agent=agent, acct=acct, thread_id=thread_id, session_id=session_id)

        # 4. Drive (MCP-first; sharing is held)
        if tool == "drive_search_files":
            a.setdefault("max_results", 15)
            return self._tag_account(self._client(acct_key, "drive").call_tool(("search_files",), a), acct)
        if tool == "drive_list_recent":
            a.setdefault("max_results", 15)
            return self._tag_account(self._client(acct_key, "drive").call_tool(("list_recent_files",), a), acct)
        if tool == "drive_get_metadata":
            if not a.get("file_id"):
                raise GoogleToolError("file_id is required.", code="missing_argument")
            meta = self._client(acct_key, "drive").call_tool(("get_file_metadata",), {"file_id": a["file_id"]})
            if a.get("include_permissions"):
                perms = self._client(acct_key, "drive").call_tool(("get_file_permissions",), {"file_id": a["file_id"]})
                meta["permissions"] = perms.get("result")
            return self._tag_account(meta, acct)
        if tool == "drive_read_file":
            if not a.get("file_id"):
                raise GoogleToolError("file_id is required.", code="missing_argument")
            return self._tag_account(
                self._client(acct_key, "drive").call_tool(("read_file_content", "download_file_content"), {"file_id": a["file_id"]}),
                acct,
            )
        if tool == "drive_create_file":
            if not a.get("name") and not a.get("title"):
                raise GoogleToolError("name is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "drive").call_tool(("create_file",), a), acct)
        if tool == "drive_update_file":
            if not a.get("file_id"):
                raise GoogleToolError("file_id is required.", code="missing_argument")
            return self._tag_account(self._drive_update_file(a, acct_key=acct_key), acct)
        if tool == "drive_copy_file":
            if not a.get("file_id"):
                raise GoogleToolError("file_id is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "drive").call_tool(("copy_file",), a), acct)
        if tool == "drive_trash_file":
            if not a.get("file_id"):
                raise GoogleToolError("file_id is required.", code="missing_argument")
            return self._tag_account(self._client(acct_key, "drive").call_tool(("trash_file",), {"file_id": a["file_id"]}), acct)
        if tool == "drive_propose_share":
            return self._propose_drive_share(a, agent=agent, acct=acct, thread_id=thread_id, session_id=session_id)

        # 5. Contacts (read via People MCP; create/update via People REST)
        if tool == "contacts_search":
            if not a.get("query"):
                raise GoogleToolError("query is required.", code="missing_argument")
            a.setdefault("max_results", 15)
            return self._tag_account(self._client(acct_key, "people").call_tool(("search_contacts",), a), acct)
        if tool == "contacts_get_profile":
            return self._tag_account(self._client(acct_key, "people").call_tool(("get_user_profile",), {}), acct)
        if tool == "contacts_search_directory":
            if not a.get("query"):
                raise GoogleToolError("query is required.", code="missing_argument")
            a.setdefault("max_results", 15)
            return self._tag_account(self._client(acct_key, "people").call_tool(("search_directory_people",), a), acct)
        if tool == "contacts_create":
            return self._tag_account(self._people_create_contact(a, acct_key=acct_key), acct)
        if tool == "contacts_update":
            return self._tag_account(self._people_update_contact(a, acct_key=acct_key), acct)

        raise GoogleToolError(f"Unknown Google tool: {tool!r}", code="unknown_tool", status=404)

    def _list_calendar_events_with_dlp_fallback(
        self,
        acct_key: str,
        args: dict[str, Any],
        *,
        min_span_s: int = CALENDAR_DLP_MIN_SPAN_S,
        max_depth: int = CALENDAR_DLP_MAX_DEPTH,
        max_extra_calls: int = CALENDAR_DLP_MAX_EXTRA_CALLS,
    ) -> dict[str, Any]:
        """Run Calendar `list_events`, bisecting only when Google rejects a window for DLP/grounding.

        Ordinary calls execute a single upstream request with zero overhead. When Google returns
        its DLP/grounding restriction error, splits failing spans in halves (BFS, day-aligned when
        >= 2 days) down to `min_span_s` (default 1 hour), bounded by `max_depth` and
        `max_extra_calls`, merges and deduplicates all retrieved events in chronological order,
        and names every withheld time span plainly.
        """
        client = self._client(acct_key, "calendar")
        try:
            return client.call_tool(("list_events",), args)
        except GoogleToolError as initial_exc:
            if not _is_calendar_dlp_error(initial_exc):
                raise
            window = _resolve_calendar_window(args, self._clock())
            if window is None:
                raise
            win_start, win_end, use_z = window
            dlp_error_text = str(initial_exc)

        base_args = {
            k: v
            for k, v in args.items()
            if k not in _CALENDAR_START_KEYS
            and k not in _CALENDAR_END_KEYS
            and k not in _CALENDAR_PAGE_KEYS
        }

        def _can_split(s: datetime, e: datetime, depth: int, extra_used: int) -> bool:
            return (
                depth < max_depth
                and (e - s).total_seconds() > min_span_s
                and (extra_used + 2) <= max_extra_calls
            )

        succeeded: list[tuple[datetime, datetime, dict[str, Any]]] = []
        withheld_raw: list[tuple[datetime, datetime, str]] = []
        extra_calls = 0

        pending_split: deque[tuple[datetime, datetime, int, str]] = deque()
        if _can_split(win_start, win_end, 0, extra_calls):
            pending_split.append((win_start, win_end, 0, dlp_error_text))
        else:
            withheld_raw.append((win_start, win_end, dlp_error_text))

        while pending_split:
            cur_s, cur_e, depth, cur_err = pending_split.popleft()
            if not _can_split(cur_s, cur_e, depth, extra_calls):
                withheld_raw.append((cur_s, cur_e, cur_err))
                continue
            left_span, right_span = _split_calendar_window(cur_s, cur_e)
            for sub_s, sub_e in (left_span, right_span):
                sub_args = dict(base_args)
                sub_args["time_min"] = _format_calendar_iso(sub_s, use_z=use_z)
                sub_args["time_max"] = _format_calendar_iso(sub_e, use_z=use_z)
                extra_calls += 1
                try:
                    sub_res = client.call_tool(("list_events",), sub_args)
                except GoogleToolError as sub_exc:
                    if not _is_calendar_dlp_error(sub_exc):
                        raise
                    pending_split.append((sub_s, sub_e, depth + 1, str(sub_exc)))
                else:
                    succeeded.append((sub_s, sub_e, sub_res))

        succeeded.sort(key=lambda item: (item[0], item[1]))
        merged_result: dict[str, Any] = {}
        merged_events: list[Any] = []
        seen_event_keys: set[str] = set()
        has_more_in_subwindow = False
        upstream_tool = "list_events"

        for _s, _e, sub_res in succeeded:
            if isinstance(sub_res.get("upstream_tool"), str) and sub_res["upstream_tool"]:
                upstream_tool = sub_res["upstream_tool"]
            body = sub_res.get("result")
            if isinstance(body, dict):
                if not merged_result:
                    for k, v in body.items():
                        if k not in ("events", "nextPageToken"):
                            merged_result[k] = v
                if body.get("nextPageToken"):
                    has_more_in_subwindow = True
                raw_events = body.get("events")
            elif isinstance(body, list):
                raw_events = body
            else:
                raw_events = []

            if isinstance(raw_events, list):
                for ev in raw_events:
                    ev_key = _calendar_event_dedupe_key(ev)
                    if ev_key in seen_event_keys:
                        continue
                    seen_event_keys.add(ev_key)
                    merged_events.append(ev)

        merged_result["events"] = merged_events

        withheld_raw.sort(key=lambda item: (item[0], item[1]))
        merged_withheld: list[tuple[datetime, datetime, str]] = []
        for ws, we, werr in withheld_raw:
            if merged_withheld and merged_withheld[-1][1] >= ws:
                prev_s, prev_e, prev_err = merged_withheld[-1]
                merged_withheld[-1] = (prev_s, max(prev_e, we), prev_err or werr)
            else:
                merged_withheld.append((ws, we, werr))

        out: dict[str, Any] = {
            "ok": True,
            "product": "calendar",
            "upstream_tool": upstream_tool,
            "result": merged_result,
        }
        if has_more_in_subwindow:
            out["has_more_in_subwindow"] = True
        if merged_withheld:
            spans_payload = [
                {
                    "start": _format_calendar_iso(ws, use_z=use_z),
                    "end": _format_calendar_iso(we, use_z=use_z),
                    "reason": "dlp_or_grounding_policy",
                    "error": werr,
                }
                for ws, we, werr in merged_withheld
            ]
            span_labels = ", ".join(f"{sp['start']} to {sp['end']}" for sp in spans_payload)
            if succeeded:
                warn = (
                    f"Google's DLP or grounding policy withheld events in {span_labels}; "
                    "all other events in the requested window are included."
                )
            else:
                warn = (
                    f"Google's DLP or grounding policy withheld events in {span_labels}; "
                    "no events could be returned for the requested window."
                )
            if has_more_in_subwindow:
                warn += " One or more readable sub-windows reached max_results and may have additional events."
            out["partial"] = True
            out["withheld_spans"] = spans_payload
            out["warning"] = warn
        return out

    def _gmail_search_threads(self, a: dict[str, Any], *, acct_key: str) -> dict[str, Any]:
        """Search Gmail threads, translating epoch date filters and hydrating real counts/latest replies."""
        search_args = dict(a)
        raw_max = search_args.get("max_results")
        if raw_max is None:
            raw_max = search_args.get("pageSize")
        try:
            requested_max = int(raw_max) if raw_max is not None else 10
        except (ValueError, TypeError):
            requested_max = 10
        requested_max = max(1, min(50, requested_max))
        search_args.setdefault("max_results", requested_max)

        view = str(search_args.get("view") or "").strip().upper()
        ids_only = view == "THREAD_VIEW_IDS_ONLY"

        raw_query = search_args.get("query")
        tr = _translate_gmail_epoch_query(
            str(raw_query) if raw_query is not None else "",
            now_ts=self._clock(),
        )
        if tr["translated"]:
            search_args["query"] = tr["query"]

        after_ms: int | None = tr["after_ms"]
        before_ms: int | None = tr["before_ms"]
        want_epoch_filter = (after_ms is not None or before_ms is not None) and not ids_only
        if want_epoch_filter:
            # Fetch a modest buffer so exact epoch post-filtering doesn't short-change max_results.
            if before_ms is not None:
                buffered_max = min(50, max(requested_max * 3, 25))
            else:
                buffered_max = min(50, requested_max + 5)
            search_args["max_results"] = buffered_max
            if "pageSize" in search_args:
                search_args["pageSize"] = buffered_max

        client = self._client(acct_key, "gmail")
        res = client.call_tool(("search_threads", "list_threads"), search_args)
        inner = res.get("result")
        if isinstance(inner, dict) and inner == {}:
            # Upstream gmailmcp returns `{}` for 0 matches; normalize so empty results are explicit.
            inner = {"threads": []}
            res["result"] = inner

        if tr["translated"]:
            res["query_translated"] = tr["query"]

        if isinstance(inner, dict) and isinstance(inner.get("threads"), list) and inner["threads"] and not ids_only:
            self._enrich_gmail_search_threads(
                res,
                inner,
                client=client,
                view=view,
                after_ms=after_ms,
                before_ms=before_ms,
                requested_max=requested_max if want_epoch_filter else None,
            )
        elif tr["translated"] and (ids_only or tr["approximate"]):
            res["epoch_filter_approximate"] = True

        if tr["translated"] and tr["approximate"]:
            res["epoch_filter_approximate"] = True
        return res

    def _enrich_gmail_search_threads(
        self,
        res: dict[str, Any],
        inner: dict[str, Any],
        *,
        client: RemoteMcpProductClient,
        view: str,
        after_ms: int | None,
        before_ms: int | None,
        requested_max: int | None,
    ) -> None:
        """Hydrate upstream `search_threads` results via `get_thread` for real messageCount & latest reply.

        Upstream `gmailmcp.googleapis.com` `search_threads` currently returns `messageCount: 1`
        and only the oldest matching message (without `date` or `snippet`) even on multi-message
        threads and even under `THREAD_VIEW_SUMMARY`.
        """
        threads = inner.get("threads")
        if not isinstance(threads, list) or not threads:
            return

        msg_format = "METADATA_ONLY" if view == "THREAD_VIEW_METADATA_ONLY" else "MINIMAL"
        to_hydrate_count = min(len(threads), GMAIL_SEARCH_ENRICH_MAX)
        stop_reason: dict[str, str] = {}
        failed_errors: list[str] = []
        stop_event = threading.Event()
        reason_lock = threading.Lock()

        def _fetch_one(idx: int) -> tuple[int, dict[str, Any] | None]:
            if stop_event.is_set():
                return idx, None
            th = threads[idx]
            if not isinstance(th, dict):
                return idx, None
            tid = str(th.get("id") or "").strip()
            if not tid:
                return idx, None
            for attempt in range(2):
                try:
                    gt_out = client.call_tool(("get_thread",), {"thread_id": tid, "format": msg_format})
                    gt_res = gt_out.get("result")
                    return idx, (gt_res if isinstance(gt_res, dict) else None)
                except GoogleInputRequiredError:
                    with reason_lock:
                        stop_reason.setdefault("reason", "confirmation_required")
                    stop_event.set()
                    return idx, None
                except GoogleQuotaError:
                    with reason_lock:
                        stop_reason.setdefault("reason", "quota_throttled")
                    stop_event.set()
                    return idx, None
                except GoogleToolError as exc:
                    if attempt == 0 and exc.code in ("service_unavailable", "google_unreachable"):
                        time.sleep(0.15)
                        continue
                    with reason_lock:
                        failed_errors.append(str(exc)[:160])
                    return idx, None
                except GoogleAuthError as exc:
                    with reason_lock:
                        failed_errors.append(str(exc)[:160])
                    return idx, None
            return idx, None

        fetched: dict[int, dict[str, Any] | None] = {}
        workers = min(GMAIL_SEARCH_ENRICH_WORKERS, max(1, to_hydrate_count))
        if workers <= 1:
            for idx in range(to_hydrate_count):
                i, gt_res = _fetch_one(idx)
                fetched[i] = gt_res
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_fetch_one, idx) for idx in range(to_hydrate_count)]
                for fut in concurrent.futures.as_completed(futs):
                    i, gt_res = fut.result()
                    fetched[i] = gt_res

        enriched_threads: list[Any] = []
        any_epoch_approx = False
        for idx, th in enumerate(threads):
            if not isinstance(th, dict):
                enriched_threads.append(th)
                continue
            tid = str(th.get("id") or "").strip()
            orig_msgs = th.get("messages") if isinstance(th.get("messages"), list) else []
            orig_first = orig_msgs[0] if orig_msgs and isinstance(orig_msgs[0], dict) else {}
            orig_subject = str(orig_first.get("subject") or "").strip()
            orig_first_id = str(orig_first.get("id") or "").strip()

            gt_res = fetched.get(idx) if idx < to_hydrate_count else None
            if not isinstance(gt_res, dict):
                copy_th = dict(th)
                copy_th["enriched"] = False
                enriched_threads.append(copy_th)
                if after_ms is not None or before_ms is not None:
                    any_epoch_approx = True
                continue

            gt_msgs = [m for m in (gt_res.get("messages") or []) if isinstance(m, dict)]
            latest_msg = _pick_latest_gmail_message(gt_msgs)

            # Exact epoch post-filtering when bounds are present and timestamps exist.
            if (after_ms is not None or before_ms is not None) and gt_msgs:
                msg_ms = [ms for ms in (_parse_gmail_message_ms(m) for m in gt_msgs) if ms is not None]
                if msg_ms:
                    if after_ms is not None and max(msg_ms) < after_ms:
                        continue
                    if before_ms is not None and min(msg_ms) >= before_ms:
                        continue
                else:
                    any_epoch_approx = True

            raw_count = gt_res.get("messageCount")
            try:
                parsed_count = int(raw_count) if raw_count is not None else 0
            except (ValueError, TypeError):
                parsed_count = 0
            real_count = max(parsed_count, len(gt_msgs)) if (parsed_count or gt_msgs) else th.get("messageCount", 0)

            merged = dict(th)
            merged["messageCount"] = real_count
            if gt_res.get("viewUrl"):
                merged["viewUrl"] = gt_res["viewUrl"]
            if latest_msg is not None:
                clean_latest = dict(latest_msg)
                if tid:
                    clean_latest.setdefault("threadId", tid)
                if not clean_latest.get("subject") and orig_subject:
                    clean_latest["subject"] = orig_subject
                merged["latestMessage"] = clean_latest
                merged["messages"] = [clean_latest]
                latest_id = str(clean_latest.get("id") or "").strip()
                if orig_first_id and latest_id and orig_first_id != latest_id:
                    merged["matchedMessageId"] = orig_first_id
            enriched_threads.append(merged)

        if requested_max is not None and len(enriched_threads) > requested_max:
            enriched_threads = enriched_threads[:requested_max]

        inner["threads"] = enriched_threads
        if any_epoch_approx:
            res["epoch_filter_approximate"] = True

        warnings: list[str] = []
        reason = stop_reason.get("reason")
        if reason == "confirmation_required":
            res["enrichment_skipped"] = "confirmation_required"
            warnings.append(
                "Thread message counts and latest replies could not be hydrated because reading threads "
                "requires owner confirmation; call gmail_get_thread on a thread to trigger confirmation."
            )
        elif reason == "quota_throttled":
            res["enrichment_skipped"] = "quota_throttled"
            warnings.append(
                "Thread hydration stopped early due to Google Gmail quota limits; unhydrated threads are marked enriched=false."
            )
        elif failed_errors:
            warnings.append(
                f"Could not hydrate {len(failed_errors)} thread(s) via get_thread ({failed_errors[0]}); "
                "unhydrated threads are marked enriched=false and may show stale messageCount or an older message."
            )
        if len(threads) > GMAIL_SEARCH_ENRICH_MAX:
            warnings.append(
                f"Only the first {GMAIL_SEARCH_ENRICH_MAX} threads were hydrated to protect shared daily quota; "
                "use a smaller max_results or view='THREAD_VIEW_IDS_ONLY' when scanning larger pages."
            )
        if warnings:
            res["warning"] = " ".join(warnings)

    def _ensure_private_attachment_dir(self) -> Path:
        """Create and verify a private 0700 temp directory outside the vault for downloaded attachments."""
        target = (self._attachment_dir or _default_attachment_dir()).expanduser()
        if target.is_symlink():
            raise GoogleToolError(
                "Refusing to write Gmail attachments through a symlinked directory.",
                code="unsafe_attachment_dir",
                status=500,
            )
        resolved = target.resolve()
        vault_roots: list[Path] = []
        for env_key in ("LOAM_VAULT_DATA_DIR", "LOAM_VAULT"):
            val = (os.environ.get(env_key) or "").strip()
            if val:
                with contextlib.suppress(OSError):
                    vault_roots.append(Path(val).expanduser().resolve())
        with contextlib.suppress(OSError):
            vault_roots.append((Path.home() / "vault").resolve())
        for vroot in vault_roots:
            if resolved == vroot or vroot in resolved.parents:
                raise GoogleToolError(
                    "Attachment temporary directory cannot be inside the vault.",
                    code="unsafe_attachment_dir",
                    status=500,
                )

        if target.exists():
            st = target.lstat()
            if not target.is_dir():
                raise GoogleToolError(
                    "Attachment temporary path exists and is not a directory.",
                    code="unsafe_attachment_dir",
                    status=500,
                )
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise GoogleToolError(
                    "Attachment temporary directory is not owned by the current user.",
                    code="unsafe_attachment_dir",
                    status=500,
                )
            with contextlib.suppress(OSError):
                os.chmod(target, 0o700)
        else:
            target.mkdir(parents=True, mode=0o700, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(target, 0o700)
        return target

    def _prune_old_attachments(self, directory: Path) -> None:
        cutoff = self._clock() - GMAIL_ATTACHMENT_TTL_S
        with contextlib.suppress(OSError):
            for entry in directory.iterdir():
                with contextlib.suppress(OSError):
                    if entry.is_symlink() or not entry.is_file():
                        continue
                    if entry.stat().st_mtime < cutoff:
                        entry.unlink(missing_ok=True)

    def _gmail_get_attachment(self, a: dict[str, Any], *, acct_key: str) -> dict[str, Any]:
        """Download a Gmail attachment to a private 0600 temp file outside the vault.

        Always calls Gmail MCP `get_message` first so Google MCP elicitation, DLP,
        spam, and confidential-mode policies are enforced before fetching raw
        attachment bytes via Gmail REST (`gmailmcp` exposes no attachment RPC and
        forbids `RAW` format on messages with attachments).
        """
        message_id = str(a.get("message_id") or a.get("messageId") or "").strip()
        if not message_id:
            raise GoogleToolError("message_id is required.", code="missing_argument")
        want_att_id = str(a.get("attachment_id") or a.get("attachmentId") or "").strip()
        want_filename = str(a.get("filename") or "").strip()
        want_part_id = str(a.get("part_id") or a.get("partId") or "").strip()

        # 1. MCP-first authorization + authoritative attachment metadata lookup.
        msg_out = self._client(acct_key, "gmail").call_tool(
            ("get_message",),
            {"message_id": message_id, "format": "plain_text"},
        )
        msg = msg_out.get("result")
        if not isinstance(msg, dict):
            raise GoogleToolError("Could not read Gmail message metadata.", code="invalid_response", status=502)

        raw_atts = msg.get("attachments")
        attachments: list[dict[str, Any]] = [att for att in raw_atts if isinstance(att, dict)] if isinstance(raw_atts, list) else []
        if not attachments:
            raw_ids = msg.get("attachmentIds")
            if isinstance(raw_ids, list):
                attachments = [{"id": str(aid)} for aid in raw_ids if str(aid).strip()]
        if not attachments:
            raise GoogleToolError(
                f"Message '{message_id}' has no attachments.",
                code="attachment_not_found",
                status=404,
            )

        def _brief_att(att: dict[str, Any]) -> dict[str, Any]:
            return {
                "filename": att.get("filename") or "",
                "mime_type": att.get("mimeType") or "",
                "part_id": att.get("partId") or "",
                "attachment_id": att.get("id") or "",
            }

        chosen: dict[str, Any] | None = None
        if want_att_id:
            chosen = next((att for att in attachments if str(att.get("id") or "") == want_att_id), None)
        elif want_part_id:
            chosen = next((att for att in attachments if str(att.get("partId") or "") == want_part_id), None)
        elif want_filename:
            exact = [att for att in attachments if str(att.get("filename") or "") == want_filename]
            if len(exact) == 1:
                chosen = exact[0]
            elif len(exact) > 1:
                raise GoogleToolError(
                    f"Multiple attachments match filename {want_filename!r}; pass attachment_id or part_id.",
                    code="ambiguous_attachment",
                    status=400,
                    details={"attachments": [_brief_att(x) for x in exact]},
                )
            else:
                want_low = want_filename.strip().lower()
                ci = [att for att in attachments if str(att.get("filename") or "").strip().lower() == want_low]
                if not ci:
                    want_norm = re.sub(r"\s+", " ", want_low)
                    ci = [
                        att
                        for att in attachments
                        if re.sub(r"\s+", " ", str(att.get("filename") or "").strip().lower()) == want_norm
                    ]
                if len(ci) == 1:
                    chosen = ci[0]
                elif len(ci) > 1:
                    raise GoogleToolError(
                        f"Multiple attachments match filename {want_filename!r}; pass attachment_id or part_id.",
                        code="ambiguous_attachment",
                        status=400,
                        details={"attachments": [_brief_att(x) for x in ci]},
                    )
        elif len(attachments) == 1:
            chosen = attachments[0]
        else:
            names = ", ".join(str(att.get("filename") or att.get("partId") or att.get("id")) for att in attachments[:10])
            raise GoogleToolError(
                f"Message '{message_id}' has {len(attachments)} attachments ({names}). Provide attachment_id, filename, or part_id.",
                code="missing_argument",
                status=400,
                details={"attachments": [_brief_att(x) for x in attachments]},
            )

        if chosen is None:
            names = ", ".join(str(att.get("filename") or att.get("partId") or att.get("id")) for att in attachments[:10])
            raise GoogleToolError(
                f"Attachment not found on message '{message_id}'. Available attachments: {names}",
                code="attachment_not_found",
                status=404,
                details={"attachments": [_brief_att(x) for x in attachments]},
            )

        att_id = str(chosen.get("id") or "").strip()
        if not att_id:
            raise GoogleToolError(
                "Gmail did not provide an attachment ID for this part.",
                code="attachment_unavailable",
                status=404,
            )
        filename = str(chosen.get("filename") or "").strip()
        mime_type = str(chosen.get("mimeType") or "application/octet-stream").strip()
        part_id = str(chosen.get("partId") or "").strip()

        # 2. Fetch raw attachment bytes via Gmail REST (no MCP equivalent exists).
        url = (
            f"{self.rest_bases['gmail']}/users/me/messages/"
            f"{urllib.parse.quote(message_id, safe='')}/attachments/"
            f"{urllib.parse.quote(att_id, safe='')}"
        )
        rest_doc = self._rest_json(
            "gmail",
            "GET",
            url,
            account_key=acct_key,
            max_bytes=GMAIL_ATTACHMENT_HTTP_MAX_BYTES,
        )
        data_b64 = rest_doc.get("data")
        if not isinstance(data_b64, str) or not data_b64:
            raise GoogleToolError(
                "Gmail returned an empty attachment payload.",
                code="empty_attachment",
                status=502,
            )
        pad = "=" * ((4 - len(data_b64) % 4) % 4)
        try:
            raw_bytes = base64.urlsafe_b64decode(data_b64 + pad)
        except (ValueError, TypeError) as exc:
            raise GoogleToolError(
                "Could not decode Gmail attachment data.",
                code="invalid_attachment_data",
                status=502,
            ) from exc

        if len(raw_bytes) > GMAIL_ATTACHMENT_MAX_BYTES:
            raise GoogleToolError(
                f"Attachment exceeds the {GMAIL_ATTACHMENT_MAX_BYTES // (1024 * 1024)} MB limit.",
                code="attachment_too_large",
                status=413,
            )

        # 3. Write atomically with 0600 permissions into a private 0700 temp directory outside the vault.
        att_dir = self._ensure_private_attachment_dir()
        self._prune_old_attachments(att_dir)
        safe_msg = re.sub(r"[^A-Za-z0-9_-]+", "_", message_id)[:32] or "msg"
        safe_name = _sanitize_attachment_filename(filename, mime_type)
        dest_name = f"{safe_msg}_{secrets.token_hex(4)}_{safe_name}"
        dest_path = att_dir / dest_name

        fd, tmp_name = tempfile.mkstemp(dir=att_dir, prefix=".att.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
                fh.flush()
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, dest_path)
        finally:
            tmp_path.unlink(missing_ok=True)

        result_payload: dict[str, Any] = {
            "message_id": message_id,
            "attachment_id": att_id,
            "part_id": part_id or None,
            "filename": filename or safe_name,
            "mime_type": mime_type,
            "size_bytes": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "path": str(dest_path),
            "expires_in_hours": int(GMAIL_ATTACHMENT_TTL_S // 3600),
            "note": (
                "Saved privately outside the vault (0600, auto-pruned after 24h). "
                "Read the file at 'path'; never copy Google data into the vault unless the owner asks."
            ),
        }
        if _is_text_attachment_mime(mime_type, filename or safe_name) and len(raw_bytes) <= GMAIL_ATTACHMENT_TEXT_PREVIEW_MAX:
            with contextlib.suppress(UnicodeDecodeError):
                result_payload["text_content"] = raw_bytes.decode("utf-8")

        return {
            "ok": True,
            "product": "gmail",
            "upstream_tool": "rest:messages.attachments.get",
            "result": result_payload,
        }

    def _gmail_modify_labels(self, a: dict[str, Any], *, acct_key: str) -> dict[str, Any]:
        thread_id = str(a.get("thread_id") or "").strip()
        message_id = str(a.get("message_id") or "").strip()
        add_labels = [str(x).strip() for x in (a.get("add_labels") or []) if str(x).strip()]
        remove_labels = [str(x).strip() for x in (a.get("remove_labels") or []) if str(x).strip()]
        if not thread_id and not message_id:
            raise GoogleToolError("Provide thread_id or message_id.", code="missing_argument")
        if not add_labels and not remove_labels:
            raise GoogleToolError("Provide add_labels or remove_labels.", code="missing_argument")
        client = self._client(acct_key, "gmail")
        tools: list[dict[str, Any]] = []
        with contextlib.suppress(GoogleToolError):
            tools = client.list_tools()
        names = {t["name"] for t in tools}

        if message_id:
            if "update_message_labels" in names or (not names and add_labels and remove_labels):
                payload: dict[str, Any] = {"message_id": message_id}
                if add_labels:
                    payload["add_labels"] = add_labels
                if remove_labels:
                    payload["remove_labels"] = remove_labels
                return client.call_tool(("update_message_labels", "modify_message_labels"), payload)
            out: dict[str, Any] = {}
            if add_labels:
                out = client.call_tool(("label_message",), {"message_id": message_id, "label_ids": add_labels})
            if remove_labels:
                rem_out = client.call_tool(("unlabel_message",), {"message_id": message_id, "label_ids": remove_labels})
                if not out:
                    out = rem_out
                else:
                    out["removed_result"] = rem_out.get("result")
            return out

        # Live Gmail MCP splits thread labeling into `label_thread` and `unlabel_thread`.
        if "modify_thread_labels" in names:
            return client.call_tool(("modify_thread_labels",), a)
        out = {}
        if add_labels:
            out = client.call_tool(("label_thread",), {"thread_id": thread_id, "label_ids": add_labels})
        if remove_labels:
            rem_out = client.call_tool(("unlabel_thread",), {"thread_id": thread_id, "label_ids": remove_labels})
            if not out:
                out = rem_out
            else:
                out["removed_result"] = rem_out.get("result")
        return out

    def _drive_update_file(self, a: dict[str, Any], *, acct_key: str) -> dict[str, Any]:
        """Route Drive metadata updates to `update_file` and content updates to `upload_file_revision`."""
        client = self._client(acct_key, "drive")
        has_content = a.get("content") is not None or a.get("textContent") is not None or a.get("base64Content") is not None
        meta_keys = {k: v for k, v in a.items() if k not in ("content", "textContent", "base64Content", "mime_type", "mimeType", "contentMimeType") and v is not None}
        has_meta = any(k not in ("file_id", "fileId", "etag") for k in meta_keys)

        tools: list[dict[str, Any]] = []
        with contextlib.suppress(GoogleToolError):
            tools = client.list_tools()
        names = {t["name"] for t in tools}

        if has_content and "upload_file_revision" in names:
            rev_args: dict[str, Any] = {"file_id": a["file_id"]}
            if a.get("base64Content") is not None:
                rev_args["base64Content"] = a["base64Content"]
            else:
                rev_args["textContent"] = str(a.get("textContent") if a.get("textContent") is not None else a.get("content"))
            rev_args["contentMimeType"] = str(a.get("contentMimeType") or a.get("mime_type") or a.get("mimeType") or "text/plain")
            if a.get("etag"):
                rev_args["etag"] = a["etag"]
            res = client.call_tool(("upload_file_revision",), rev_args)
            if has_meta:
                meta_res = client.call_tool(("update_file",), meta_keys)
                res["metadata_result"] = meta_res.get("result")
            return res

        return client.call_tool(("update_file",), a)

    # -- Owner-initiated Gmail read confirmation setup (never auto-answers!) --

    def _retire_other_setup_cards(self, *, acct_key: str, acct_email: str, keep_id: str | None = None) -> None:
        """Retire stale inline setup cards for one account locally (never touches agent prompts, never sends decline)."""
        for item in self.actions.list_pending(account=acct_email, account_key=acct_key):
            if item.get("kind") != "google_confirmation":
                continue
            oid = str(item.get("id") or "")
            if keep_id and oid == keep_id:
                continue
            det = item.get("details") if isinstance(item.get("details"), dict) else {}
            if det.get("setup_step"):
                self.actions.remove(oid)

    def _first_open_thread_id(self, *, acct_key: str, acct_email: str) -> str | None:
        """If an open `get_thread` confirmation already exists for this account, borrow its threadId for setup."""
        open_cards = self.actions.find_matching_confirmations(
            account_key=acct_key,
            account=acct_email,
            product="gmail",
            upstream_tool="get_thread",
        )
        for rec in open_cards:
            pay = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
            margs = pay.get("mapped_args") if isinstance(pay.get("mapped_args"), dict) else {}
            tid = str(margs.get("threadId") or margs.get("thread_id") or "").strip()
            if tid:
                return tid
        return None

    def _service_is_unhealthy(self, acct_key: str, product: str) -> bool:
        svc_id = PRODUCT_TO_SERVICE.get(product, product)
        with self._health_lock:
            entry = self._service_health.get((acct_key, svc_id))
        if not isinstance(entry, dict):
            return False
        return str(entry.get("status") or "") in ("disabled", "error")

    def setup_account_read(
        self,
        account: str | None = None,
        *,
        products: list[str] | tuple[str, ...] | None = None,
        skip_steps: list[str] | tuple[str, ...] | None = None,
        legacy_step_names: bool = False,
    ) -> dict[str, Any]:
        """Walk one calm, harmless read setup across Gmail and Calendar for `account`.

        Google MCP 2026-07-28 issues `ALLOW_TOOL_ALWAYS` per upstream tool (not per
        product), so this chains through the normal read tools in order and skips
        any tool Google already allows without prompting:
          - Gmail:    `search_threads(pageSize=1)`, `get_thread(messageFormat="METADATA_ONLY")`
          - Calendar: `list_events(±90d, pageSize=50)`, `search_events(query="a", pageSize=5)`

        Never auto-answers any prompt. Uses `notify=False` because the owner started
        it directly inside Settings › Connections › Google.
        """
        acct = self.auth.resolve_account(account)
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        if acct.get("needs_reconnect"):
            raise GoogleReconnectRequired(
                f"Reconnect {acct_email or 'Google'} before setting up reading access."
            )

        requested_prods = [
            p for p in (products if products is not None else ("gmail", "calendar"))
            if p in ("gmail", "calendar")
        ]
        if not requested_prods:
            requested_prods = ["gmail", "calendar"]

        granted_ids = {str(s.get("id") or "") for s in (acct.get("services") or [])}
        active_prods = [
            p for p in requested_prods
            if (not granted_ids or p in granted_ids) and not self._service_is_unhealthy(acct_key, p)
        ]
        if not active_prods:
            if requested_prods == ["gmail"]:
                raise GoogleToolError(
                    f"Gmail access isn't available for {acct_email or 'this account'}. Reconnect or enable Gmail first.",
                    code="gmail_not_granted",
                    status=400,
                )
            raise GoogleToolError(
                f"Neither Gmail nor Calendar is enabled for {acct_email or 'this account'} right now.",
                code="services_unavailable",
                status=400,
            )

        skip_set = {str(s).strip() for s in (skip_steps or ()) if str(s).strip()}
        active_defs = [d for d in SETUP_STEP_DEFINITIONS if d["product"] in active_prods]
        total_steps = len(active_defs)
        steps_done = set(acct.get("read_setup_steps_done") or ())
        sample_thread_id: str | None = None
        total_cleared = 0
        total_retried = 0
        total_retired = 0
        soft_notes: list[str] = []

        def _hold_step(
            step_def: dict[str, str],
            step_idx: int,
            exc: GoogleInputRequiredError,
            *,
            wrapper_tool: str,
            raw_args: dict[str, Any],
        ) -> dict[str, Any]:
            step_key = step_def["legacy_step"] if legacy_step_names else step_def["key"]
            label = f"Step {step_idx} of {total_steps} · {step_def['product_short']}"
            held = self._hold_confirmation(
                exc,
                tool=wrapper_tool,
                raw_args=raw_args,
                agent="Read setup",
                acct=acct,
                notify=False,
                setup_step=step_key,
                setup_label=label,
                summary_override=step_def["summary"],
                action_phrase_override=step_def["action_phrase"],
            )
            self._retire_other_setup_cards(acct_key=acct_key, acct_email=acct_email, keep_id=held["action_id"])
            has_always_tool = bool(exc.elicitation.get("has_always_tool_choice"))
            if has_always_tool:
                note = (
                    f"Choose “Always allow this tool” below so agents can {step_def['action_phrase']} "
                    "without asking each time."
                )
            else:
                note = (
                    f"Google didn’t offer an “Always allow this tool” choice to {step_def['action_phrase']} "
                    "on this account. You can still allow or decline each request as it comes up."
                )
            return {
                "ok": True,
                "status": "input_required",
                "step": step_key,
                "step_key": step_def["key"],
                "step_index": step_idx,
                "step_total": total_steps,
                "product": step_def["product"],
                "account": acct_email,
                "has_always_choice": bool(exc.elicitation.get("has_always_choice")),
                "has_always_tool_choice": has_always_tool,
                "cleared_count": total_cleared,
                "retried_count": total_retried,
                "retired_count": total_retired,
                "action": held["action"],
                "message": note,
            }

        def _mark_done_and_clear(prod: str, upstream_tool: str) -> None:
            nonlocal total_cleared, total_retried, total_retired
            self.auth.set_read_setup_tool(acct_key, prod, upstream_tool, allowed=True)
            steps_done.add(f"{prod}:{upstream_tool}")
            clr = self._resolve_covered_confirmations(
                acct_key=acct_key,
                acct_email=acct_email,
                product=prod,
                upstream_tool=upstream_tool,
            )
            total_cleared += clr["cleared"]
            total_retried += clr["retried"]
            total_retired += clr["retired"]

        now_utc = datetime.now(timezone.utc)
        cal_start = (now_utc - timedelta(days=90)).strftime("%Y-%m-%dT00:00:00Z")
        cal_end = (now_utc + timedelta(days=90)).strftime("%Y-%m-%dT23:59:59Z")

        for idx, step_def in enumerate(active_defs, start=1):
            skey = step_def["key"]
            if skey in steps_done or skey in skip_set or step_def["legacy_step"] in skip_set:
                continue

            if skey == "gmail:search_threads":
                client = self._client(acct_key, "gmail")
                try:
                    res = client.call_tool(("search_threads",), {"max_results": 1}, use_cache=False)
                except GoogleInputRequiredError as exc:
                    return _hold_step(step_def, idx, exc, wrapper_tool="gmail_search_threads", raw_args={"max_results": 1})
                inner = res.get("result") if isinstance(res.get("result"), dict) else {}
                threads = inner.get("threads") if isinstance(inner.get("threads"), list) else []
                omitted = inner.get("omittedContent")
                if threads and isinstance(threads[0], dict) and threads[0].get("id"):
                    sample_thread_id = str(threads[0]["id"])
                    _mark_done_and_clear("gmail", "search_threads")
                elif omitted:
                    if len(active_prods) == 1:
                        return {
                            "ok": True,
                            "status": "policy_omitted",
                            "step": step_def["legacy_step"] if legacy_step_names else skey,
                            "step_key": skey,
                            "product": "gmail",
                            "account": acct_email,
                            "has_always_choice": False,
                            "has_always_tool_choice": False,
                            "message": "Google hid matching emails under your account's data protection policy without offering an approval prompt.",
                        }
                    soft_notes.append("Google hid Gmail messages under your account's policy without offering a prompt.")
                else:
                    if len(active_prods) == 1:
                        return {
                            "ok": True,
                            "status": "empty_inbox",
                            "step": step_def["legacy_step"] if legacy_step_names else skey,
                            "step_key": skey,
                            "product": "gmail",
                            "account": acct_email,
                            "message": (
                                f"No emails were found in {acct_email or 'this inbox'} yet to show Google’s prompt. "
                                "When an agent reads an email later, Google’s confirmation will appear here."
                            ),
                        }
                    _mark_done_and_clear("gmail", "search_threads")
                    soft_notes.append("no emails came up to trigger a Gmail prompt yet")

            elif skey == "gmail:get_thread":
                client = self._client(acct_key, "gmail")
                if not sample_thread_id:
                    sample_thread_id = self._first_open_thread_id(acct_key=acct_key, acct_email=acct_email)
                if not sample_thread_id:
                    try:
                        id_res = client.call_tool(
                            ("search_threads",),
                            {"max_results": 1, "view": "THREAD_VIEW_IDS_ONLY"},
                            use_cache=False,
                        )
                    except GoogleInputRequiredError as exc:
                        search_def = active_defs[0]
                        return _hold_step(
                            search_def,
                            1,
                            exc,
                            wrapper_tool="gmail_search_threads",
                            raw_args={"max_results": 1, "view": "THREAD_VIEW_IDS_ONLY"},
                        )
                    id_inner = id_res.get("result") if isinstance(id_res.get("result"), dict) else {}
                    id_threads = id_inner.get("threads") if isinstance(id_inner.get("threads"), list) else []
                    if id_threads and isinstance(id_threads[0], dict) and id_threads[0].get("id"):
                        sample_thread_id = str(id_threads[0]["id"])
                if not sample_thread_id:
                    if len(active_prods) == 1:
                        return {
                            "ok": True,
                            "status": "empty_inbox",
                            "step": step_def["legacy_step"] if legacy_step_names else skey,
                            "step_key": skey,
                            "product": "gmail",
                            "account": acct_email,
                            "message": (
                                f"No emails were found in {acct_email or 'this inbox'} yet to show Google’s read prompt. "
                                "When an agent opens an email later, Google’s confirmation will appear here."
                            ),
                        }
                    _mark_done_and_clear("gmail", "get_thread")
                    if "no emails came up to trigger a Gmail prompt yet" not in soft_notes:
                        soft_notes.append("no emails came up to trigger a Gmail prompt yet")
                    continue
                try:
                    client.call_tool(
                        ("get_thread",),
                        {"thread_id": sample_thread_id, "format": "METADATA_ONLY"},
                        use_cache=False,
                    )
                except GoogleInputRequiredError as exc:
                    return _hold_step(
                        step_def,
                        idx,
                        exc,
                        wrapper_tool="gmail_get_thread",
                        raw_args={"thread_id": sample_thread_id, "format": "METADATA_ONLY"},
                    )
                _mark_done_and_clear("gmail", "get_thread")

            elif skey == "calendar:list_events":
                client = self._client(acct_key, "calendar")
                probe_args = {
                    "calendar_id": "primary",
                    "time_min": cal_start,
                    "time_max": cal_end,
                    "max_results": 50,
                }
                try:
                    res = client.call_tool(("list_events",), probe_args, use_cache=False)
                except GoogleInputRequiredError as exc:
                    return _hold_step(step_def, idx, exc, wrapper_tool="calendar_list_events", raw_args=probe_args)
                inner = res.get("result") if isinstance(res.get("result"), dict) else {}
                events = inner.get("events") if isinstance(inner.get("events"), list) else []
                _mark_done_and_clear("calendar", "list_events")
                if not events:
                    soft_notes.append("no calendar events came up to prompt yet")

            elif skey == "calendar:search_events":
                client = self._client(acct_key, "calendar")
                found_events = False
                for q_probe in ("a", "e"):
                    probe_args = {"query": q_probe, "max_results": 5}
                    try:
                        res = client.call_tool(("search_events",), probe_args, use_cache=False)
                    except GoogleInputRequiredError as exc:
                        return _hold_step(step_def, idx, exc, wrapper_tool="calendar_search_events", raw_args=probe_args)
                    inner = res.get("result") if isinstance(res.get("result"), dict) else {}
                    events = inner.get("events") if isinstance(inner.get("events"), list) else []
                    if events:
                        found_events = True
                        break
                _mark_done_and_clear("calendar", "search_events")
                if not found_events and "no calendar events came up to prompt yet" not in soft_notes:
                    soft_notes.append("no external calendar events came up for search yet")

        self._retire_other_setup_cards(acct_key=acct_key, acct_email=acct_email)
        prod_names = " and ".join("Gmail" if p == "gmail" else "Calendar" for p in active_prods)
        if active_prods == ["gmail"]:
            base_msg = f"Agents can now search and read Gmail for {acct_email or 'this account'}."
        else:
            base_msg = f"Agents can now read {prod_names} for {acct_email or 'this account'}."
        if total_cleared > 0:
            noun = "waiting request" if total_cleared == 1 else "waiting requests"
            base_msg += f" Cleared {total_cleared} {noun}."
        if skip_set:
            base_msg = f"Finished setup for {acct_email or 'this account'}. For actions where Google didn’t offer an always-allow choice, Google will ask as needed."
        elif soft_notes:
            base_msg += f" Note: {'; '.join(soft_notes)} — if Google asks later, it will appear here."
        return {
            "ok": True,
            "status": "ready",
            "account": acct_email,
            "cleared_count": total_cleared,
            "retried_count": total_retried,
            "retired_count": total_retired,
            "message": base_msg,
        }

    def setup_gmail_read(self, account: str | None = None) -> dict[str, Any]:
        """Backward-compatible Gmail-only wrapper around `setup_account_read`."""
        return self.setup_account_read(account=account, products=("gmail",), legacy_step_names=True)

    # -- One-step full-access setup (connect flow + existing account card) ----

    @staticmethod
    def _tool_plain_label(product: str, upstream_tool: str) -> str:
        key = f"{product}:{upstream_tool}"
        if key in FULL_ACCESS_TOOL_LABELS:
            return FULL_ACCESS_TOOL_LABELS[key]
        pretty = upstream_tool.replace("_", " ").strip()
        if not pretty:
            return PRODUCT_LABELS.get(product, product.capitalize())
        return pretty[0].upper() + pretty[1:]

    @staticmethod
    def _extract_created_id(result: Any) -> str | None:
        if not isinstance(result, dict):
            return None
        for k in ("id", "eventId", "draftId", "labelId", "fileId", "filterId"):
            v = result.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        for nest in ("event", "draft", "label", "file", "filter"):
            sub = result.get(nest)
            if isinstance(sub, dict):
                for k in ("id", "eventId", "draftId", "labelId", "fileId", "filterId"):
                    v = sub.get(k)
                    if isinstance(v, str) and v.strip():
                        return v.strip()
        return None

    @staticmethod
    def _is_drive_item_external(item: dict[str, Any], owner_email_low: str) -> bool:
        """Return True if a Drive list/search item is externally owned or in a Shared Drive."""
        ext_state = str(item.get("externalityState") or "").upper()
        if ext_state in ("OWNED_EXTERNALLY", "CREATOR_EXTERNAL", "SHARED_EXTERNALLY"):
            return True
        owner_str = str(item.get("owner") or "").strip().lower()
        if owner_str and owner_email_low and owner_str != owner_email_low:
            return True
        own_explicit = bool(owner_str and owner_email_low and owner_str == owner_email_low)
        owners = item.get("owners")
        if isinstance(owners, list):
            for o in owners:
                oem = (o.get("emailAddress") if isinstance(o, dict) else str(o or "")).strip().lower()
                if oem and owner_email_low:
                    if oem != owner_email_low:
                        return True
                    own_explicit = True
        return bool((item.get("sharedDriveId") or item.get("sharedWithMeTime")) and not own_explicit)

    @staticmethod
    def _is_drive_mime_readable(mime_type: str) -> bool:
        """Return True if Drive MCP `read_file_content` can read this MIME type (empty = omitted)."""
        mt = (mime_type or "").strip().lower()
        return (not mt) or mt in DRIVE_READABLE_MIMES or mt.startswith("text/")

    @classmethod
    def _pick_drive_probe_ids(
        cls,
        results: list[Any],
        owner_email_low: str,
    ) -> tuple[str | None, str | None, str | None]:
        """Return `(meta_fid, ext_read_fid, any_read_fid)` from Drive list/search results.

        Google Drive MCP only prompts `ALLOW_TOOL_ALWAYS` on externally owned files
        (own files return OK without prompting), so `ext_read_fid` prefers an externally
        owned readable file (Docs / plain text / Markdown first) while skipping trashed
        items and unreadable types (folders, Drawings, Forms, shortcuts, PDFs, media).
        """
        ext_meta: str | None = None
        any_meta: str | None = None
        ext_read: str | None = None
        ext_read_pref = False
        any_read: str | None = None
        any_read_pref = False
        for result in results:
            if not isinstance(result, dict):
                continue
            files = result.get("files") if isinstance(result.get("files"), list) else []
            for item in files:
                if not isinstance(item, dict) or item.get("trashed") is True:
                    continue
                fid = str(item.get("id") or item.get("fileId") or "").strip()
                if not fid:
                    continue
                mime = str(item.get("mimeType") or "").strip().lower()
                is_ext = cls._is_drive_item_external(item, owner_email_low)
                if not any_meta:
                    any_meta = fid
                if is_ext and not ext_meta:
                    ext_meta = fid
                if cls._is_drive_mime_readable(mime):
                    pref = mime in DRIVE_PREFERRED_READ_MIMES
                    if is_ext:
                        if not ext_read or (not ext_read_pref and pref):
                            ext_read = fid
                            ext_read_pref = pref
                    elif not any_read or (not any_read_pref and pref):
                        any_read = fid
                        any_read_pref = pref
        meta_fid = ext_read or ext_meta or any_read or any_meta
        return meta_fid, ext_read, any_read

    @staticmethod
    def _extract_calendar_event_ids(result: Any, owner_email_low: str) -> tuple[str | None, str | None]:
        """Return `(external_event_id, any_event_id)` from a Calendar MCP event list result."""
        if not isinstance(result, dict):
            return None, None
        events = result.get("events") if isinstance(result.get("events"), list) else []
        ext_eid: str | None = None
        any_eid: str | None = None
        for ev in events:
            if not isinstance(ev, dict):
                continue
            eid = str(ev.get("id") or ev.get("eventId") or "").strip()
            if not eid:
                continue
            if not any_eid:
                any_eid = eid
            org = ev.get("organizer")
            org_em = (org.get("email") if isinstance(org, dict) else str(org or "")).strip().lower()
            if org_em and owner_email_low and org_em != owner_email_low and not ext_eid:
                ext_eid = eid
        return ext_eid, any_eid

    def _rest_delete_quiet(
        self,
        url: str,
        *,
        acct_key: str,
        kind: str,
        cleanup_list: list[dict[str, Any]],
    ) -> None:
        """Delete a temporary dry-run setup resource via REST without raising or touching owner data."""
        status = 0
        deleted = False
        try:
            token = self.auth.get_valid_access_token(acct_key)
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": "loam-google-setup-cleanup/1.3",
            }
            status, _, _ = self._http_raw("DELETE", url, headers, None, 15.0)
            deleted = status in (200, 202, 204, 404)
        except Exception:  # noqa: BLE001
            deleted = False
        cleanup_list.append({"kind": kind, "deleted": deleted, "status": int(status)})

    def _prune_preview_sessions_locked(self, now: float) -> None:
        stale = [k for k, v in self._preview_sessions.items() if float(v.get("expires_ts") or 0) <= now]
        for k in stale:
            self._preview_sessions.pop(k, None)
        if len(self._preview_sessions) > PREVIEW_SESSION_MAX:
            oldest = sorted(self._preview_sessions.items(), key=lambda kv: float(kv[1].get("expires_ts") or 0))
            for k, _ in oldest[: len(self._preview_sessions) - PREVIEW_SESSION_MAX]:
                self._preview_sessions.pop(k, None)

    def _save_preview_session(self, *, acct_key: str, acct_email: str, prompts_map: dict[str, dict[str, Any]]) -> str:
        now = self._clock()
        pid = f"fap_{secrets.token_urlsafe(12)}"
        with self._preview_lock:
            self._prune_preview_sessions_locked(now)
            # Replace any older preview session for the same account locally (never declines at Google).
            for old_id in [k for k, v in self._preview_sessions.items() if v.get("account_key") == acct_key]:
                self._preview_sessions.pop(old_id, None)
            self._preview_sessions[pid] = {
                "id": pid,
                "account_key": acct_key,
                "account": acct_email,
                "prompts": prompts_map,
                "created_ts": now,
                "expires_ts": now + PREVIEW_SESSION_TTL_S,
            }
        return pid

    def _pop_preview_session(self, preview_id: str | None, *, acct_key: str) -> dict[str, dict[str, Any]]:
        now = self._clock()
        with self._preview_lock:
            self._prune_preview_sessions_locked(now)
            if preview_id:
                sess = self._preview_sessions.get(preview_id)
                if sess and sess.get("account_key") == acct_key:
                    self._preview_sessions.pop(preview_id, None)
                    return dict(sess.get("prompts") or {})
                return {}
            # Fallback: consume active session for this account if caller omitted preview_id.
            for k, sess in list(self._preview_sessions.items()):
                if sess.get("account_key") == acct_key:
                    self._preview_sessions.pop(k, None)
                    return dict(sess.get("prompts") or {})
        return {}

    def cancel_full_access_preview(self, *, preview_id: str | None = None, account: str | None = None) -> dict[str, Any]:
        """Discard a full-access preview session locally — NEVER sends `decline` to Google."""
        removed = 0
        pid = (preview_id or "").strip()
        needle_key: str | None = None
        if account and str(account).strip():
            with contextlib.suppress(GoogleAuthError):
                needle_key = str(self.auth.resolve_account(account)["key"])
        with self._preview_lock:
            if pid and pid in self._preview_sessions:
                self._preview_sessions.pop(pid, None)
                removed += 1
            if needle_key:
                for k in [k for k, v in self._preview_sessions.items() if v.get("account_key") == needle_key]:
                    self._preview_sessions.pop(k, None)
                    removed += 1
        return {"ok": True, "cancelled": True, "removed": removed}

    def list_access_grants(self, *, account: str | None = None, limit: int = 20) -> dict[str, Any]:
        """Return safe metadata-only per-account grant audit log (no tokens, no `requestState`, no content)."""
        acct_email = None
        if account and str(account).strip():
            acct = self.auth.resolve_account(account)
            acct_email = acct.get("email")
        entries = self.auth.list_access_grants(account=account, limit=limit)
        return {"ok": True, "account": acct_email, "grants": entries}

    @staticmethod
    def _public_prompt_entry(
        product: str,
        upstream_tool: str,
        elic: dict[str, Any],
        *,
        access_kind: str,
    ) -> dict[str, Any]:
        """Strictly safe view of a Google `input_required` prompt (NEVER includes `requestState` or `payload`)."""
        opts = [
            {
                "value": str(o.get("value") or ""),
                "label": str(o.get("label") or o.get("value") or ""),
                "is_deny": bool(o.get("is_deny")),
                "is_persistent": bool(o.get("is_persistent")),
            }
            for o in (elic.get("options") or [])
            if isinstance(o, dict) and o.get("value")
        ]
        always_opt = next((o for o in opts if o["value"] == "ALLOW_TOOL_ALWAYS"), None)
        has_always = always_opt is not None
        return {
            "key": f"{product}:{upstream_tool}",
            "product": product,
            "product_label": PRODUCT_LABELS.get(product, product.capitalize()),
            "label": GoogleWorkspaceService._tool_plain_label(product, upstream_tool),
            "access_kind": access_kind,
            "status": "prompt_always" if has_always else "prompt_once_only",
            "message": str(elic.get("message") or "").strip(),
            "question_title": str(elic.get("question_title") or "").strip(),
            "always_label": always_opt["label"] if always_opt else None,
            "has_always_tool_choice": has_always,
            "has_always_choice": any(o["is_persistent"] for o in opts),
            "options": opts,
        }

    def _run_full_access_product(
        self,
        prod: str,
        *,
        acct: dict[str, Any],
        acct_key: str,
        acct_email: str,
        mode: str,
        cached_prompts: dict[str, dict[str, Any]],
        known_allowed: set[str],
        scope_low: str,
    ) -> dict[str, Any]:
        """Probe (and when `mode == 'grant'`, answer `ALLOW_TOOL_ALWAYS` for) all wrapper tools on one product."""
        assert mode in ("preview", "grant")
        out: dict[str, Any] = {
            "product": prod,
            "checked": False,
            "skipped_reason": None,
            "available_tools": [],
            "prompts": [],          # safe public prompt dicts (preview)
            "private_prompts": {},  # server-only requestState map (preview, stripped before return!)
            "follow_ups": [],       # plain tool entries deferred until after tap (preview)
            "granted": [],          # answered ALLOW_TOOL_ALWAYS (grant)
            "already_allowed": [],  # returned OK without prompting
            "no_always_choice": [], # prompted without ALLOW_TOOL_ALWAYS (or admin_policy_block)
            "no_sample": [],        # no matching item existed yet to trigger a contextual prompt
            "errors": [],           # non-fatal tool errors (e.g. transient 503)
            "cleanup": [],          # dry-run REST DELETE audit records
            "throttled": False,
        }
        client = self._client(acct_key, prod)
        try:
            tools_list = client.list_tools(count_quota=False, timeout_s=15.0)
        except GoogleReconnectRequired:
            raise
        except GoogleQuotaError as exc:
            out["throttled"] = True
            out["skipped_reason"] = str(exc)
            return out
        except GoogleToolError as exc:
            out["skipped_reason"] = exc.details.get("short_error") if isinstance(exc.details, dict) and exc.details.get("short_error") else str(exc)[:180]
            return out

        available = {str(t["name"]) for t in tools_list if isinstance(t, dict) and isinstance(t.get("name"), str)}
        out["available_tools"] = sorted(available)
        out["checked"] = True
        owner_low = acct_email.strip().lower()
        seen_follow: set[str] = set()
        seen_allowed: set[str] = set()
        seen_granted: set[str] = set()
        seen_no_always: set[str] = set()
        seen_no_sample: set[str] = set()

        def _item_meta(tool_name: str, access_kind: str = "read", **extra: Any) -> dict[str, Any]:
            return {
                "key": f"{prod}:{tool_name}",
                "product": prod,
                "product_label": PRODUCT_LABELS.get(prod, prod.capitalize()),
                "label": self._tool_plain_label(prod, tool_name),
                "access_kind": access_kind,
                **extra,
            }

        def _add_follow_up(tool_name: str, access_kind: str = "read", reason: str = "dependent") -> None:
            if tool_name not in available or tool_name in SPEAKING_FOR_OWNER_TOOLS:
                return
            key = f"{prod}:{tool_name}"
            if key in seen_follow or key in seen_allowed or key in out["private_prompts"]:
                return
            seen_follow.add(key)
            out["follow_ups"].append(_item_meta(tool_name, access_kind, reason=reason))

        def _add_no_sample(tool_name: str, access_kind: str = "read") -> None:
            if tool_name not in available or tool_name in SPEAKING_FOR_OWNER_TOOLS:
                return
            key = f"{prod}:{tool_name}"
            if key in seen_no_sample or key in seen_allowed or key in seen_granted or key in seen_no_always:
                return
            seen_no_sample.add(key)
            out["no_sample"].append(_item_meta(tool_name, access_kind))

        def _record_allowed(tool_name: str, access_kind: str) -> None:
            key = f"{prod}:{tool_name}"
            if key not in seen_allowed and key not in seen_granted:
                seen_allowed.add(key)
                out["already_allowed"].append(_item_meta(tool_name, access_kind))

        def _record_granted(tool_name: str, access_kind: str, elic: dict[str, Any]) -> None:
            key = f"{prod}:{tool_name}"
            if key not in seen_granted:
                seen_granted.add(key)
                always_opt = next((o for o in (elic.get("options") or []) if o.get("value") == "ALLOW_TOOL_ALWAYS"), None)
                out["granted"].append(
                    _item_meta(
                        tool_name,
                        access_kind,
                        message=str(elic.get("message") or "").strip(),
                        always_label=(always_opt.get("label") if isinstance(always_opt, dict) else "Always allow this tool"),
                    )
                )

        def _record_no_always(tool_name: str, access_kind: str, elic: dict[str, Any] | None = None, reason: str = "no_always_tool_choice") -> None:
            key = f"{prod}:{tool_name}"
            if key not in seen_no_always:
                seen_no_always.add(key)
                out["no_always_choice"].append(
                    _item_meta(
                        tool_name,
                        access_kind,
                        reason=reason,
                        message=str((elic or {}).get("message") or "").strip(),
                    )
                )

        def _replay_always(
            upstream_name: str,
            mapped_args: dict[str, Any],
            request_state: Any,
            elic: dict[str, Any],
            access_kind: str,
        ) -> tuple[str, Any]:
            if upstream_name in SPEAKING_FOR_OWNER_TOOLS:
                raise GoogleToolError(
                    f"Blocked speaking-for-owner tool {upstream_name!r} during setup.",
                    code="approval_required",
                    status=403,
                )
            opts = elic.get("options") or []
            if not any(isinstance(o, dict) and o.get("value") == "ALLOW_TOOL_ALWAYS" for o in opts):
                _record_no_always(upstream_name, access_kind, elic)
                return "no_always", None
            req_key = str(elic.get("request_key") or "approval_choice")
            fld_key = str(elic.get("field_key") or "approval_choice")
            input_responses = {
                req_key: {
                    "action": "accept",
                    "content": {fld_key: "ALLOW_TOOL_ALWAYS"},
                }
            }
            rep = client.replay_tool(
                upstream_name,
                mapped_args,
                request_state=request_state,
                input_responses=input_responses,
                allow_speaking_for_owner=False,
            )
            _record_granted(upstream_name, access_kind, elic)
            return "granted", rep.get("result")

        def _invoke(
            tool_name: str,
            args: dict[str, Any],
            *,
            access_kind: str = "read",
            record_ok: bool = True,
        ) -> tuple[str, Any]:
            # Hard invariant: never probe or answer speaking-for-owner tools.
            if tool_name in SPEAKING_FOR_OWNER_TOOLS:
                raise GoogleToolError(
                    f"Blocked speaking-for-owner tool {tool_name!r} during setup.",
                    code="approval_required",
                    status=403,
                )
            if tool_name not in available:
                return "missing", None
            if out["throttled"]:
                return "throttled", None

            key = f"{prod}:{tool_name}"
            if mode == "grant" and key in cached_prompts:
                cached = cached_prompts.pop(key)
                c_elic = cached.get("elicitation") or {}
                try:
                    return _replay_always(
                        str(cached.get("upstream_tool") or tool_name),
                        cached.get("mapped_args") if isinstance(cached.get("mapped_args"), dict) else {},
                        cached.get("request_state"),
                        c_elic,
                        access_kind,
                    )
                except GoogleReconnectRequired:
                    raise
                except GoogleQuotaError:
                    out["throttled"] = True
                    out["errors"].append({"tool": key, "label": self._tool_plain_label(prod, tool_name), "code": "quota_throttled", "message": "Google rate limit reached."})
                    return "throttled", None
                except GoogleInputRequiredError:
                    # Stale requestState or multi-round challenge: fall through once to fresh probe below.
                    pass
                except GoogleToolError as exc:
                    if exc.code == "admin_policy_block":
                        _record_no_always(tool_name, access_kind, c_elic, reason="admin_policy_block")
                        return "no_always", None
                    if not _is_expired_request_state(exc):
                        out["errors"].append({"tool": key, "label": self._tool_plain_label(prod, tool_name), "code": exc.code, "message": str(exc)[:180]})
                        return "error", None

            try:
                res = client.call_tool(
                    (tool_name,),
                    args,
                    allow_speaking_for_owner=False,
                    use_cache=False,
                    update_health=False,
                )
                if record_ok:
                    _record_allowed(tool_name, access_kind)
                return "ok", res.get("result")
            except GoogleReconnectRequired:
                raise
            except GoogleQuotaError:
                out["throttled"] = True
                out["errors"].append({"tool": key, "label": self._tool_plain_label(prod, tool_name), "code": "quota_throttled", "message": "Google rate limit reached."})
                return "throttled", None
            except GoogleInputRequiredError as exc:
                pub = self._public_prompt_entry(prod, exc.upstream_tool, exc.elicitation, access_kind=access_kind)
                if mode == "preview":
                    if key not in {p["key"] for p in out["prompts"]}:
                        out["prompts"].append(pub)
                    if pub["has_always_tool_choice"]:
                        out["private_prompts"][key] = {
                            "product": prod,
                            "upstream_tool": exc.upstream_tool,
                            "mapped_args": exc.mapped_args,
                            "request_state": exc.request_state,
                            "elicitation": exc.elicitation,
                        }
                    else:
                        _record_no_always(tool_name, access_kind, exc.elicitation)
                    return "prompt", None

                # mode == "grant" (ONLY reached via owner's explicit POST with X-Loam-Google-Confirm: owner)
                cur_exc = exc
                for _round in range(2):
                    try:
                        return _replay_always(
                            cur_exc.upstream_tool,
                            cur_exc.mapped_args,
                            cur_exc.request_state,
                            cur_exc.elicitation,
                            access_kind,
                        )
                    except GoogleReconnectRequired:
                        raise
                    except GoogleQuotaError:
                        out["throttled"] = True
                        out["errors"].append({"tool": key, "label": self._tool_plain_label(prod, tool_name), "code": "quota_throttled", "message": "Google rate limit reached."})
                        return "throttled", None
                    except GoogleInputRequiredError as next_exc:
                        cur_exc = next_exc
                        continue
                    except GoogleToolError as r_exc:
                        if r_exc.code == "admin_policy_block":
                            _record_no_always(tool_name, access_kind, cur_exc.elicitation, reason="admin_policy_block")
                            return "no_always", None
                        out["errors"].append({"tool": key, "label": self._tool_plain_label(prod, tool_name), "code": r_exc.code, "message": str(r_exc)[:180]})
                        return "error", None
                _record_no_always(tool_name, access_kind, cur_exc.elicitation, reason="reprompted")
                return "no_always", None
            except GoogleToolError as exc:
                if exc.code == "admin_policy_block":
                    _record_no_always(tool_name, access_kind, None, reason="admin_policy_block")
                    return "no_always", None
                out["errors"].append({"tool": key, "label": self._tool_plain_label(prod, tool_name), "code": exc.code, "message": str(exc)[:180]})
                return "error", None

        # ---------------- Product-specific harmless probe chains -------------

        if prod == "gmail":
            sample_tids: list[str] = []
            st_s, res_s = _invoke("search_threads", {"max_results": 5, "query": "-from:me"}, access_kind="read")
            if st_s in ("ok", "granted") and isinstance(res_s, dict):
                ths = res_s.get("threads") if isinstance(res_s.get("threads"), list) else []
                sample_tids = [str(t["id"]) for t in ths if isinstance(t, dict) and t.get("id")]
                if not sample_tids:
                    st_s2, res_s2 = _invoke("search_threads", {"max_results": 5}, access_kind="read", record_ok=False)
                    if st_s2 in ("ok", "granted") and isinstance(res_s2, dict):
                        ths2 = res_s2.get("threads") if isinstance(res_s2.get("threads"), list) else []
                        sample_tids = [str(t["id"]) for t in ths2 if isinstance(t, dict) and t.get("id")]
            elif st_s == "prompt" and mode == "preview":
                open_tid = self._first_open_thread_id(acct_key=acct_key, acct_email=acct_email)
                if open_tid:
                    sample_tids = [open_tid]

            sample_tid = sample_tids[0] if sample_tids else None
            sample_mid: str | None = None
            noop_unstar_tid: str | None = None
            noop_unstar_mid: str | None = None
            noop_add_tid: str | None = None
            noop_add_mid: str | None = None
            noop_add_label: str | None = None
            safe_existing_labels = (
                "CATEGORY_UPDATES",
                "CATEGORY_PROMOTIONS",
                "CATEGORY_SOCIAL",
                "CATEGORY_FORUMS",
                "CATEGORY_PERSONAL",
                "INBOX",
            )

            if sample_tid:
                st_gt, res_gt = _invoke("get_thread", {"thread_id": sample_tid, "format": "METADATA_ONLY"}, access_kind="read")
                if st_gt in ("ok", "granted") and isinstance(res_gt, dict):
                    msgs = res_gt.get("messages") if isinstance(res_gt.get("messages"), list) else []
                    for m in msgs:
                        if not isinstance(m, dict):
                            continue
                        mid = str(m.get("id") or "").strip()
                        if mid and not sample_mid:
                            sample_mid = mid
                        raw_labs = m.get("labelIds")
                        if isinstance(raw_labs, list):
                            lab_set = {str(x).strip() for x in raw_labs if str(x).strip()}
                            if "STARRED" not in lab_set and not noop_unstar_tid:
                                noop_unstar_tid = sample_tid
                                noop_unstar_mid = mid or None
                            existing_safe = next((lb for lb in safe_existing_labels if lb in lab_set), None)
                            if existing_safe and not noop_add_tid:
                                noop_add_tid = sample_tid
                                noop_add_mid = mid or None
                                noop_add_label = existing_safe
            elif mode == "preview" and st_s == "prompt":
                _add_follow_up("get_thread", "read")
            else:
                _add_no_sample("get_thread", "read")

            if sample_mid:
                _invoke("get_message", {"message_id": sample_mid, "format": "METADATA_ONLY"}, access_kind="read")
            elif mode == "preview" and (st_s == "prompt" or (sample_tid and f"{prod}:get_thread" in out["private_prompts"])):
                _add_follow_up("get_message", "read")
            else:
                _add_no_sample("get_message", "read")

            _invoke("list_labels", {}, access_kind="read")
            _invoke("list_filters", {"max_results": 5}, access_kind="read")
            st_ld, res_ld = _invoke("list_drafts", {"max_results": 5}, access_kind="read")
            sample_did: str | None = None
            if st_ld in ("ok", "granted") and isinstance(res_ld, dict):
                drs = res_ld.get("drafts") if isinstance(res_ld.get("drafts"), list) else []
                if drs and isinstance(drs[0], dict) and drs[0].get("id"):
                    sample_did = str(drs[0]["id"])
            got_draft_checked = False
            if sample_did:
                _invoke("get_draft", {"draft_id": sample_did, "format": "METADATA_ONLY"}, access_kind="read")
                got_draft_checked = True
            elif mode == "preview":
                _add_follow_up("get_draft", "read")

            gmail_write_tools = (
                "create_draft",
                "update_draft",
                "create_label",
                "create_filter",
                "label_thread",
                "unlabel_thread",
                "update_message_labels",
                "unlabel_message",
                "label_message",
            )
            if mode == "preview":
                for wt in gmail_write_tools:
                    _add_follow_up(wt, "write", reason="dry_write")
            else:
                # 1. Dry draft -> update_draft (& get_draft if inbox had no draft) -> permanent REST DELETE
                if "create_draft" in available:
                    st_cd, res_cd = _invoke(
                        "create_draft",
                        {"subject": "Loam setup check", "body": "Temporary setup check — removed automatically."},
                        access_kind="write",
                    )
                    dry_did = self._extract_created_id(res_cd) if st_cd in ("ok", "granted") else None
                    try:
                        if dry_did:
                            if not got_draft_checked and "get_draft" in available:
                                _invoke("get_draft", {"draft_id": dry_did, "format": "METADATA_ONLY"}, access_kind="read")
                                got_draft_checked = True
                            if "update_draft" in available:
                                _invoke(
                                    "update_draft",
                                    {"draft_id": dry_did, "subject": "Loam setup check (updated)", "body": "Temporary setup check."},
                                    access_kind="write",
                                )
                        elif "update_draft" in available:
                            _add_no_sample("update_draft", "write")
                    finally:
                        if dry_did:
                            self._rest_delete_quiet(
                                f"{self.rest_bases['gmail']}/users/me/drafts/{urllib.parse.quote(dry_did, safe='')}",
                                acct_key=acct_key,
                                kind="gmail_draft",
                                cleanup_list=out["cleanup"],
                            )
                if not got_draft_checked and "get_draft" in available:
                    _add_no_sample("get_draft", "read")

                # 2. Dry label -> permanent REST DELETE
                if "create_label" in available:
                    st_cl, res_cl = _invoke(
                        "create_label",
                        {"name": f"loam-setup-{secrets.token_hex(3)}"},
                        access_kind="write",
                    )
                    dry_lid = self._extract_created_id(res_cl) if st_cl in ("ok", "granted") else None
                    if dry_lid:
                        self._rest_delete_quiet(
                            f"{self.rest_bases['gmail']}/users/me/labels/{urllib.parse.quote(dry_lid, safe='')}",
                            acct_key=acct_key,
                            kind="gmail_label",
                            cleanup_list=out["cleanup"],
                        )

                # 3. Dry non-destructive label filter -> permanent REST DELETE (Trash filters are always per-call)
                if "create_filter" in available:
                    st_cf, res_cf = _invoke(
                        "create_filter",
                        {
                            "criteria": {"from": f"loam-setup-{secrets.token_hex(3)}@invalid.example"},
                            "action": {"addLabelIds": ["STARRED"]},
                        },
                        access_kind="write",
                    )
                    dry_fid = self._extract_created_id(res_cf) if st_cf in ("ok", "granted") else None
                    if dry_fid:
                        self._rest_delete_quiet(
                            f"{self.rest_bases['gmail']}/users/me/settings/filters/{urllib.parse.quote(dry_fid, safe='')}",
                            acct_key=acct_key,
                            kind="gmail_filter",
                            cleanup_list=out["cleanup"],
                        )

                # 4. Zero-mutation no-op label probes (only when verified `labelIds` guarantees zero state change)
                if noop_unstar_tid:
                    _invoke("unlabel_thread", {"thread_id": noop_unstar_tid, "label_ids": ["STARRED"]}, access_kind="write")
                else:
                    _add_no_sample("unlabel_thread", "write")
                if noop_unstar_mid:
                    _invoke("unlabel_message", {"message_id": noop_unstar_mid, "label_ids": ["STARRED"]}, access_kind="write")
                    _invoke("update_message_labels", {"message_id": noop_unstar_mid, "remove_labels": ["STARRED"]}, access_kind="write")
                else:
                    _add_no_sample("unlabel_message", "write")
                    _add_no_sample("update_message_labels", "write")
                if noop_add_tid and noop_add_label:
                    _invoke("label_thread", {"thread_id": noop_add_tid, "label_ids": [noop_add_label]}, access_kind="write")
                else:
                    _add_no_sample("label_thread", "write")
                if noop_add_mid and noop_add_label:
                    _invoke("label_message", {"message_id": noop_add_mid, "label_ids": [noop_add_label]}, access_kind="write")
                else:
                    _add_no_sample("label_message", "write")

        elif prod == "calendar":
            now_utc = datetime.now(timezone.utc)
            cal_start = (now_utc - timedelta(days=90)).strftime("%Y-%m-%dT00:00:00Z")
            cal_end = (now_utc + timedelta(days=90)).strftime("%Y-%m-%dT23:59:59Z")
            sug_start = (now_utc + timedelta(days=7)).strftime("%Y-%m-%dT17:00:00Z")
            sug_end = (now_utc + timedelta(days=7)).strftime("%Y-%m-%dT19:00:00Z")

            _invoke("list_calendars", {"max_results": 50}, access_kind="read")
            st_le, res_le = _invoke(
                "list_events",
                {"calendar_id": "primary", "time_min": cal_start, "time_max": cal_end, "max_results": 50},
                access_kind="read",
            )
            ext_eid: str | None = None
            any_eid: str | None = None
            if st_le in ("ok", "granted"):
                ext_eid, any_eid = self._extract_calendar_event_ids(res_le, owner_low)
                if not ext_eid:
                    wide_start = (now_utc - timedelta(days=365)).strftime("%Y-%m-%dT00:00:00Z")
                    wide_end = (now_utc + timedelta(days=365)).strftime("%Y-%m-%dT23:59:59Z")
                    st_w, res_w = _invoke(
                        "list_events",
                        {"calendar_id": "primary", "time_min": wide_start, "time_max": wide_end, "max_results": 50},
                        access_kind="read",
                        record_ok=False,
                    )
                    if st_w in ("ok", "granted"):
                        ext_eid2, any_eid2 = self._extract_calendar_event_ids(res_w, owner_low)
                        ext_eid = ext_eid or ext_eid2
                        any_eid = any_eid or any_eid2

            st_se, res_se = _invoke("search_events", {"query": "a", "max_results": 5}, access_kind="read")
            if st_se == "ok" and isinstance(res_se, dict) and not (res_se.get("events") or []):
                _invoke("search_events", {"query": "e", "max_results": 5}, access_kind="read", record_ok=False)

            target_eid = ext_eid or any_eid
            if target_eid:
                _invoke("get_event", {"calendar_id": "primary", "event_id": target_eid}, access_kind="read")
            elif mode == "preview" and st_le == "prompt":
                _add_follow_up("get_event", "read")
            else:
                _add_no_sample("get_event", "read")

            _invoke(
                "suggest_time",
                {"attendees": [acct_email or "me@example.com"], "time_min": sug_start, "time_max": sug_end},
                access_kind="read",
            )

            # Personal own event ONLY (zero attendees!) far in the future, always deleted via REST.
            dry_event_args = {
                "calendar_id": "primary",
                "summary": "Loam setup check",
                "start": DRY_CALENDAR_START,
                "end": DRY_CALENDAR_END,
            }
            if mode == "preview":
                if "calendar:create_event" in known_allowed:
                    if "create_event" in available:
                        _record_allowed("create_event", "write")
                elif "create_event" in available:
                    st_ce, res_ce = _invoke("create_event", dry_event_args, access_kind="write")
                    # If Google unexpectedly allowed without prompting, immediately clean up!
                    if st_ce == "ok":
                        dry_eid = self._extract_created_id(res_ce)
                        if dry_eid:
                            self._rest_delete_quiet(
                                f"{self.rest_bases['calendar']}/calendars/primary/events/{urllib.parse.quote(dry_eid, safe='')}?sendUpdates=none",
                                acct_key=acct_key,
                                kind="calendar_event",
                                cleanup_list=out["cleanup"],
                            )
                _add_follow_up("update_event", "write", reason="dry_write")
            else:
                dry_eid: str | None = None
                try:
                    if "create_event" in available:
                        st_ce, res_ce = _invoke("create_event", dry_event_args, access_kind="write")
                        if st_ce in ("ok", "granted"):
                            dry_eid = self._extract_created_id(res_ce)
                    if "update_event" in available:
                        if not dry_eid and "calendar:update_event" not in known_allowed and "calendar:create_event" in (seen_allowed | seen_granted | known_allowed):
                            # Create a short-lived private event via Calendar REST only when MCP didn't return an ID.
                            with contextlib.suppress(Exception):
                                r_ev = self._rest_json(
                                    "calendar",
                                    "POST",
                                    f"{self.rest_bases['calendar']}/calendars/primary/events?sendUpdates=none",
                                    account_key=acct_key,
                                    json_body={
                                        "summary": "Loam setup check",
                                        "start": {"dateTime": DRY_CALENDAR_START},
                                        "end": {"dateTime": DRY_CALENDAR_END},
                                    },
                                )
                                dry_eid = self._extract_created_id(r_ev)
                        if dry_eid:
                            _invoke(
                                "update_event",
                                {
                                    "calendar_id": "primary",
                                    "event_id": dry_eid,
                                    "summary": "Loam setup check (updated)",
                                },
                                access_kind="write",
                            )
                        else:
                            _add_no_sample("update_event", "write")
                finally:
                    if dry_eid:
                        self._rest_delete_quiet(
                            f"{self.rest_bases['calendar']}/calendars/primary/events/{urllib.parse.quote(dry_eid, safe='')}?sendUpdates=none",
                            acct_key=acct_key,
                            kind="calendar_event",
                            cleanup_list=out["cleanup"],
                        )

        elif prod == "drive":
            drive_results: list[Any] = []
            st_lr, res_lr = _invoke("list_recent_files", {"max_results": 50}, access_kind="read")
            if st_lr in ("ok", "granted"):
                drive_results.append(res_lr)

            st_sf, res_sf = _invoke("search_files", {"query": "sharedWithMe = true", "max_results": 20}, access_kind="read")
            if st_sf in ("ok", "granted"):
                drive_results.append(res_sf)
                _, ext_read_so_far, _ = self._pick_drive_probe_ids(drive_results, owner_low)
                if not ext_read_so_far:
                    st_sf2, res_sf2 = _invoke("search_files", {"query": "owner != 'me'", "max_results": 20}, access_kind="read", record_ok=False)
                    if st_sf2 in ("ok", "granted"):
                        drive_results.append(res_sf2)

            meta_fid, ext_read_fid, any_read_fid = self._pick_drive_probe_ids(drive_results, owner_low)

            meta_probed = False
            if meta_fid:
                _invoke("get_file_metadata", {"file_id": meta_fid}, access_kind="read")
                _invoke("get_file_permissions", {"file_id": meta_fid}, access_kind="read")
                meta_probed = True
            elif mode == "preview":
                if st_lr == "prompt" or st_sf == "prompt":
                    _add_follow_up("get_file_metadata", "read")
                    _add_follow_up("get_file_permissions", "read")
                elif "create_file" in available:
                    _add_follow_up("get_file_metadata", "read", reason="dry_write")
                    _add_follow_up("get_file_permissions", "read", reason="dry_write")
                else:
                    _add_no_sample("get_file_metadata", "read")
                    _add_no_sample("get_file_permissions", "read")

            read_probed = False
            if ext_read_fid:
                _invoke("read_file_content", {"file_id": ext_read_fid}, access_kind="read")
                read_probed = True
            elif mode == "preview":
                if st_lr == "prompt" or st_sf == "prompt":
                    _add_follow_up("read_file_content", "read")
                elif "create_file" in available:
                    _add_follow_up("read_file_content", "read", reason="dry_write")
                elif any_read_fid:
                    _invoke("read_file_content", {"file_id": any_read_fid}, access_kind="read")
                    read_probed = True
                else:
                    _add_no_sample("read_file_content", "read")

            drive_write_tools = ("create_file", "update_file", "upload_file_revision", "copy_file")
            if mode == "preview":
                for wt in drive_write_tools:
                    _add_follow_up(wt, "write", reason="dry_write")
            else:
                dry_fid: str | None = None
                copy_fid: str | None = None
                try:
                    if "create_file" in available:
                        st_cf, res_cf = _invoke(
                            "create_file",
                            {
                                "title": f"loam-setup-{secrets.token_hex(3)}.txt",
                                "textContent": "Temporary Loam setup check — removed automatically.",
                                "contentMimeType": "text/plain",
                                "disableConversionToGoogleType": True,
                            },
                            access_kind="write",
                        )
                        if st_cf in ("ok", "granted"):
                            dry_fid = self._extract_created_id(res_cf)
                    if not meta_probed:
                        if dry_fid:
                            _invoke("get_file_metadata", {"file_id": dry_fid}, access_kind="read")
                            _invoke("get_file_permissions", {"file_id": dry_fid}, access_kind="read")
                        else:
                            _add_no_sample("get_file_metadata", "read")
                            _add_no_sample("get_file_permissions", "read")
                    if not read_probed:
                        fallback_read_fid = dry_fid or any_read_fid
                        if fallback_read_fid:
                            _invoke("read_file_content", {"file_id": fallback_read_fid}, access_kind="read")
                        else:
                            _add_no_sample("read_file_content", "read")
                    if dry_fid:
                        _invoke("update_file", {"file_id": dry_fid, "description": "Temporary check"}, access_kind="write")
                        _invoke(
                            "upload_file_revision",
                            {
                                "file_id": dry_fid,
                                "textContent": "Temporary check updated.",
                                "contentMimeType": "text/plain",
                            },
                            access_kind="write",
                        )
                        if "copy_file" in available:
                            st_cp, res_cp = _invoke(
                                "copy_file",
                                {"file_id": dry_fid, "title": f"loam-setup-copy-{secrets.token_hex(3)}"},
                                access_kind="write",
                            )
                            if st_cp in ("ok", "granted"):
                                copy_fid = self._extract_created_id(res_cp)
                    else:
                        _add_no_sample("update_file", "write")
                        _add_no_sample("upload_file_revision", "write")
                        _add_no_sample("copy_file", "write")
                finally:
                    for del_id, kind in ((copy_fid, "drive_file_copy"), (dry_fid, "drive_file")):
                        if del_id:
                            self._rest_delete_quiet(
                                f"{self.rest_bases['drive']}/files/{urllib.parse.quote(del_id, safe='')}",
                                acct_key=acct_key,
                                kind=kind,
                                cleanup_list=out["cleanup"],
                            )

        elif prod == "people":
            _invoke("get_user_profile", {}, access_kind="read")
            _invoke("search_contacts", {"query": "a", "max_results": 5}, access_kind="read")
            if "directory" in scope_low:
                _invoke("search_directory_people", {"query": "a", "max_results": 5}, access_kind="read")

        return out

    def _active_full_access_products(self, acct: dict[str, Any], acct_key: str) -> tuple[list[str], list[dict[str, str]]]:
        granted_ids = {str(s.get("id") or "") for s in (acct.get("services") or [])}
        active: list[str] = []
        skipped: list[dict[str, str]] = []
        for prod in ("gmail", "calendar", "drive", "people"):
            svc_id = PRODUCT_TO_SERVICE[prod]
            if granted_ids and svc_id not in granted_ids:
                skipped.append({"product": prod, "label": PRODUCT_LABELS[prod], "reason": "not_granted"})
                continue
            if self._service_is_unhealthy(acct_key, prod):
                skipped.append({"product": prod, "label": PRODUCT_LABELS[prod], "reason": "service_disabled"})
                continue
            active.append(prod)
        return active, skipped

    def preview_full_access(self, account: str | None = None) -> dict[str, Any]:
        """Scan all four Google products for `input_required` prompts WITHOUT answering or declining any.

        Holds opaque `requestState` strictly server-side in memory (TTL 10 min) so
        the owner sees Google's own words for each prompting tool on one calm screen
        before tapping the single approval button. Never touches `pending_actions.json`,
        never sends push notifications, and never creates persistent artifacts.
        """
        acct = self.auth.resolve_account(account)
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        if acct.get("needs_reconnect"):
            raise GoogleReconnectRequired(
                f"Reconnect {acct_email or 'Google'} before giving agents full access."
            )
        active_prods, skipped = self._active_full_access_products(acct, acct_key)
        if not active_prods:
            raise GoogleToolError(
                f"No Google services are enabled for {acct_email or 'this account'} right now.",
                code="services_unavailable",
                status=400,
            )
        known_allowed = set(acct.get("full_access_tools") or ())
        scope_low = self.auth.get_account_scope(acct_key).lower()

        results_by_prod: dict[str, dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(active_prods))) as pool:
            futs = {
                pool.submit(
                    self._run_full_access_product,
                    prod,
                    acct=acct,
                    acct_key=acct_key,
                    acct_email=acct_email,
                    mode="preview",
                    cached_prompts={},
                    known_allowed=known_allowed,
                    scope_low=scope_low,
                ): prod
                for prod in active_prods
            }
            for fut, prod in futs.items():
                results_by_prod[prod] = fut.result(timeout=45.0)

        prompts: list[dict[str, Any]] = []
        private_prompts: dict[str, dict[str, Any]] = {}
        follow_ups: list[dict[str, Any]] = []
        already_allowed: list[dict[str, Any]] = []
        no_always_choice: list[dict[str, Any]] = []
        no_sample: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        checked_prods: list[str] = []

        for prod in active_prods:
            r = results_by_prod.get(prod) or {}
            if not r.get("checked"):
                skipped.append({"product": prod, "label": PRODUCT_LABELS[prod], "reason": str(r.get("skipped_reason") or "unavailable")})
                continue
            checked_prods.append(prod)
            prompts.extend(r.get("prompts") or [])
            private_prompts.update(r.get("private_prompts") or {})
            follow_ups.extend(r.get("follow_ups") or [])
            already_allowed.extend(r.get("already_allowed") or [])
            no_always_choice.extend(r.get("no_always_choice") or [])
            no_sample.extend(r.get("no_sample") or [])
            errors.extend(r.get("errors") or [])

        if not checked_prods:
            if any(results_by_prod.get(p, {}).get("throttled") for p in active_prods):
                raise GoogleQuotaError(active_prods[0])
            raise GoogleToolError(
                f"Could not reach any Google service for {acct_email or 'this account'} right now. Check Google Cloud API status or try again.",
                code="services_unavailable",
                status=503,
            )

        preview_id = self._save_preview_session(acct_key=acct_key, acct_email=acct_email, prompts_map=private_prompts)
        always_prompts = [p for p in prompts if p.get("has_always_tool_choice")]
        once_only_prompts = [p for p in prompts if not p.get("has_always_tool_choice")]

        if always_prompts:
            status = "needs_approval"
        elif once_only_prompts:
            status = "no_always_available"
        elif follow_ups:
            status = "needs_approval"
        elif errors:
            status = "error"
        else:
            status = "ready"

        per_call_info = [
            {"key": k, "product": k.split(":", 1)[0], "label": FULL_ACCESS_TOOL_LABELS.get(k, k)}
            for k in sorted(PER_CALL_ONLY_TOOL_KEYS)
        ]
        unprobeable_info = [
            {"key": k, "product": k.split(":", 1)[0], "label": FULL_ACCESS_TOOL_LABELS.get(k, k)}
            for k in UNPROBEABLE_WRITE_TOOL_KEYS
        ]

        return {
            "ok": True,
            "preview_id": preview_id,
            "account": acct_email,
            "account_id": acct_key,
            "account_name": acct.get("name"),
            "status": status,
            "checked_products": checked_prods,
            "prompts": prompts,
            "always_prompt_count": len(always_prompts),
            "once_only_prompt_count": len(once_only_prompts),
            "has_any_always_tool": bool(always_prompts),
            "follow_ups": follow_ups,
            "already_allowed": already_allowed,
            "no_always_choice": no_always_choice,
            "no_sample": no_sample,
            "per_call_only": per_call_info,
            "unprobeable": unprobeable_info,
            "skipped_services": skipped,
            "errors": errors,
        }

    def grant_full_access(self, account: str | None = None, *, preview_id: str | None = None) -> dict[str, Any]:
        """Answer every prompting read & owner-safe write tool with `ALLOW_TOOL_ALWAYS` on the owner's single tap.

        STRICT INVARIANTS:
          - Caller (`main.py`) MUST verify same-origin + `X-Loam-Google-Confirm: owner`.
          - NEVER calls or answers any speaking-for-owner tool (`send_message`, `reply`,
            `forward`, `respond_to_event`, `share_file`, `request_access`, etc.).
          - NEVER sends `ALLOW_TOOL_ALWAYS` unless Google literally offered it in `enum`.
          - NEVER sends `ALLOW_ONCE` or `decline` for prompts without `ALLOW_TOOL_ALWAYS`.
          - Reuses cached `requestState` from `preview_id` when fresh; re-probes once if expired.
          - Cleans up every temporary dry-run draft, label, filter, event, and file in `finally`.
          - Retries/retires covered open pending confirmations locally without declining at Google.
          - Logs metadata-only grant details per account in `access_grants.json` (`0600`).
        """
        acct = self.auth.resolve_account(account)
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        if acct.get("needs_reconnect"):
            raise GoogleReconnectRequired(
                f"Reconnect {acct_email or 'Google'} before giving agents full access."
            )
        active_prods, skipped = self._active_full_access_products(acct, acct_key)
        if not active_prods:
            raise GoogleToolError(
                f"No Google services are enabled for {acct_email or 'this account'} right now.",
                code="services_unavailable",
                status=400,
            )

        cached_all = self._pop_preview_session((preview_id or "").strip() or None, acct_key=acct_key)
        known_allowed = set(acct.get("full_access_tools") or ())
        scope_low = self.auth.get_account_scope(acct_key).lower()

        results_by_prod: dict[str, dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(active_prods))) as pool:
            futs = {}
            for prod in active_prods:
                prod_cached = {k: v for k, v in cached_all.items() if k.startswith(f"{prod}:")}
                futs[
                    pool.submit(
                        self._run_full_access_product,
                        prod,
                        acct=acct,
                        acct_key=acct_key,
                        acct_email=acct_email,
                        mode="grant",
                        cached_prompts=prod_cached,
                        known_allowed=known_allowed,
                        scope_low=scope_low,
                    )
                ] = prod
            for fut, prod in futs.items():
                results_by_prod[prod] = fut.result(timeout=65.0)

        granted: list[dict[str, Any]] = []
        already_allowed: list[dict[str, Any]] = []
        no_always_choice: list[dict[str, Any]] = []
        no_sample: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        cleanup: list[dict[str, Any]] = []
        checked_prods: list[str] = []
        available_by_prod: dict[str, set[str]] = {}

        for prod in active_prods:
            r = results_by_prod.get(prod) or {}
            if not r.get("checked"):
                skipped.append({"product": prod, "label": PRODUCT_LABELS[prod], "reason": str(r.get("skipped_reason") or "unavailable")})
                continue
            checked_prods.append(prod)
            available_by_prod[prod] = set(r.get("available_tools") or ())
            granted.extend(r.get("granted") or [])
            already_allowed.extend(r.get("already_allowed") or [])
            no_always_choice.extend(r.get("no_always_choice") or [])
            no_sample.extend(r.get("no_sample") or [])
            errors.extend(r.get("errors") or [])
            cleanup.extend(r.get("cleanup") or [])

        if not checked_prods:
            if any(results_by_prod.get(p, {}).get("throttled") for p in active_prods):
                raise GoogleQuotaError(active_prods[0])
            raise GoogleToolError(
                f"Could not reach any Google service for {acct_email or 'this account'} right now. Try again in a moment.",
                code="services_unavailable",
                status=503,
            )

        granted_keys = [g["key"] for g in granted]
        allowed_keys = [a["key"] for a in already_allowed]
        no_always_keys = [n["key"] for n in no_always_choice]
        no_sample_keys = [n["key"] for n in no_sample]
        core_errors_by_tool: dict[str, dict[str, Any]] = {}
        for e in errors:
            if isinstance(e, dict) and e.get("tool") in FULL_ACCESS_CORE_TOOLS:
                core_errors_by_tool[str(e["tool"])] = e
        error_core_keys = set(core_errors_by_tool.keys())
        # Any core tool absent from a checked product's `tools/list` counts as deferred/not-applicable.
        missing_core_keys = [
            ck for ck in FULL_ACCESS_CORE_TOOLS
            if ck.split(":", 1)[0] in checked_prods
            and ck.split(":", 1)[1] not in available_by_prod.get(ck.split(":", 1)[0], set())
        ]

        all_now_allowed = granted_keys + allowed_keys
        all_deferred = no_sample_keys + no_always_keys + missing_core_keys
        only_no_always = (not granted_keys) and bool(no_always_keys)
        all_granted_prods_checked = not any(
            s.get("reason") not in ("not_granted",) for s in skipped
        )
        mark_complete = (not only_no_always) and (not error_core_keys) and all_granted_prods_checked

        self.auth.record_full_access_completion(
            acct_key,
            allowed_tools=all_now_allowed,
            deferred_tools=all_deferred,
            checked_products=checked_prods,
            mark_complete=mark_complete,
        )

        # Auto-clear any matching open per-item confirmations locally (NEVER sends `decline` to Google!).
        total_cleared = 0
        total_retried = 0
        total_retired = 0
        for key in dict.fromkeys(all_now_allowed):
            p, _, ut = key.partition(":")
            if not p or not ut:
                continue
            clr = self._resolve_covered_confirmations(
                acct_key=acct_key,
                acct_email=acct_email,
                product=p,
                upstream_tool=ut,
            )
            total_cleared += clr["cleared"]
            total_retried += clr["retried"]
            total_retired += clr["retired"]
        self._retire_other_setup_cards(acct_key=acct_key, acct_email=acct_email)

        per_call_keys = sorted(PER_CALL_ONLY_TOOL_KEYS)
        log_rec = self.auth.append_access_grant(
            account_key=acct_key,
            account_email=acct_email,
            source="full_access_one_tap",
            choice="ALLOW_TOOL_ALWAYS",
            granted=granted_keys,
            already_allowed=allowed_keys,
            no_always_choice=no_always_keys,
            per_call_only=per_call_keys,
            no_sample=no_sample_keys,
            unprobeable=list(UNPROBEABLE_WRITE_TOOL_KEYS),
            errors=errors,
            cleanup=cleanup,
            cleared_pending_count=total_cleared,
        )

        acct_lbl = acct_email or "this account"
        if only_no_always:
            status = "no_always_available"
            msg = (
                f"Google didn’t offer an “Always allow this tool” option for {acct_lbl}. "
                "Your agents can still use this account, and Google will ask you as needed."
            )
        elif error_core_keys or no_always_keys or not all_granted_prods_checked:
            status = "partial"
            parts = []
            if granted_keys:
                parts.append(f"Granted {len(granted_keys)} Google {'permission' if len(granted_keys) == 1 else 'permissions'} for {acct_lbl}.")
            else:
                parts.append(f"Checked Google access for {acct_lbl}.")
            if total_cleared > 0:
                parts.append(f"Cleared {total_cleared} waiting {'request' if total_cleared == 1 else 'requests'}.")
            if no_always_keys:
                parts.append(f"{len(no_always_keys)} {'action' if len(no_always_keys) == 1 else 'actions'} stay per-call under Google policy.")
            if core_errors_by_tool:
                transient_errs = [
                    e for e in core_errors_by_tool.values()
                    if e.get("code") in TRANSIENT_FULL_ACCESS_ERROR_CODES
                ]
                permanent_errs = [
                    e for e in core_errors_by_tool.values()
                    if e.get("code") not in TRANSIENT_FULL_ACCESS_ERROR_CODES
                ]
                if len(permanent_errs) == 1:
                    perr = permanent_errs[0]
                    plbl = str(perr.get("label") or "a check").strip()
                    pcode = str(perr.get("code") or "")
                    if pcode == "api_disabled":
                        parts.append(f"Google refused “{plbl}” because its API is disabled.")
                    elif pcode == "dlp_restricted":
                        parts.append(f"Google blocked “{plbl}” under a Workspace DLP or grounding policy.")
                    else:
                        parts.append(f"Google returned an error for “{plbl}” — check permissions or details below.")
                elif len(permanent_errs) > 1:
                    plbls = ", ".join(str(e.get("label") or "").strip() for e in permanent_errs if e.get("label"))
                    if plbls:
                        parts.append(f"Google returned errors for {len(permanent_errs)} checks ({plbls}).")
                    else:
                        parts.append(f"Google returned errors for {len(permanent_errs)} checks.")
                if transient_errs:
                    tn = len(transient_errs)
                    parts.append(f"{tn} {'check' if tn == 1 else 'checks'} hit a temporary Google error — try again any time.")
            msg = " ".join(parts)
        elif granted_keys:
            status = "granted"
            noun = "permission" if len(granted_keys) == 1 else "permissions"
            msg = f"Full access granted for {acct_lbl} ({len(granted_keys)} {noun} saved)."
            if total_cleared > 0:
                msg += f" Cleared {total_cleared} waiting {'request' if total_cleared == 1 else 'requests'}."
            if no_sample_keys:
                msg += " A few actions had no matching items yet — if Google asks later, it will appear here."
        else:
            status = "already_ready"
            msg = f"Your agents already have full access to {acct_lbl}."
            if total_cleared > 0:
                msg += f" Cleared {total_cleared} waiting {'request' if total_cleared == 1 else 'requests'}."

        return {
            "ok": True,
            "status": status,
            "account": acct_email,
            "grant_log_id": log_rec["id"],
            "granted_at": log_rec["at"],
            "checked_products": checked_prods,
            "granted": granted,
            "already_allowed": already_allowed,
            "no_always_choice": no_always_choice,
            "no_sample": no_sample,
            "per_call_only": [
                {"key": k, "product": k.split(":", 1)[0], "label": FULL_ACCESS_TOOL_LABELS.get(k, k)}
                for k in per_call_keys
            ],
            "unprobeable": [
                {"key": k, "product": k.split(":", 1)[0], "label": FULL_ACCESS_TOOL_LABELS.get(k, k)}
                for k in UNPROBEABLE_WRITE_TOOL_KEYS
            ],
            "skipped_services": skipped,
            "errors": errors,
            "cleanup": cleanup,
            "cleared_count": total_cleared,
            "retried_count": total_retried,
            "retired_count": total_retired,
            "message": msg,
        }

    # -- Strictly Read-Only Peer Plugin Service (`google.workspace` v1) -------

    def dispatch_service_call(
        self,
        tool: str,
        args: dict[str, Any] | None,
        *,
        caller: str = "People",
        hold_confirmation: bool = True,
    ) -> dict[str, Any]:
        """Loopback read-only interface for peer Loam plugins (never writes, sends, RSVPs, or shares)."""
        a = dict(args or {})
        raw_account = a.pop("account", None)
        account_arg = raw_account.strip() if isinstance(raw_account, str) and raw_account.strip() else None
        clean_caller = (caller or "People").strip()[:48] or "People"
        if tool == "google_status":
            return self.dispatch_agent_tool(
                "google_status",
                {"account": account_arg} if account_arg else {},
                agent=clean_caller,
                hold_confirmation=hold_confirmation,
            )
        if tool == "calendar_list_calendars":
            return self.dispatch_agent_tool(
                "calendar_list_calendars",
                {"account": account_arg} if account_arg else {},
                agent=clean_caller,
                hold_confirmation=hold_confirmation,
            )
        if tool == "calendar_list_events":
            a.pop("single_events", None)
            a.pop("singleEvents", None)
            a.setdefault("calendar_id", "primary")
            a.setdefault("max_results", 30)
            if account_arg:
                a["account"] = account_arg
            return self.dispatch_agent_tool(
                "calendar_list_events",
                a,
                agent=clean_caller,
                hold_confirmation=hold_confirmation,
            )
        acct = self.auth.resolve_account(account_arg)
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "").strip().lower()
        if tool == "contacts_list":
            max_pages = max(1, min(3, int(a.get("max_pages") or 2)))
            return self._tag_account(self.list_contacts_metadata(acct_key=acct_key, max_pages=max_pages), acct)
        if tool == "gmail_last_exchange":
            raw_emails = a.get("emails")
            if isinstance(raw_emails, str):
                raw_emails = [raw_emails]
            emails = [str(e).strip().lower() for e in (raw_emails or []) if isinstance(e, str) and "@" in e]
            if not emails:
                raise GoogleToolError("Provide at least one email address.", code="missing_argument", status=400)
            return self._tag_account(
                self.gmail_last_exchange(
                    emails[:4],
                    acct=acct,
                    acct_key=acct_key,
                    owner_email=acct_email,
                    caller=clean_caller,
                    hold_confirmation=hold_confirmation,
                ),
                acct,
            )
        raise GoogleToolError(
            f"Tool {tool!r} is not permitted on the read-only google.workspace service.",
            code="service_read_only",
            status=403,
        )

    def list_contacts_metadata(self, *, acct_key: str | None = None, max_pages: int = 2) -> dict[str, Any]:
        """Read-only People REST connections list (names, emails, phones, birthdays) in minimal calls.

        People MCP currently only exposes search tools (`search_contacts`, `search_directory_people`,
        `get_user_profile`), so bulk birthday/contact enrichment uses People REST.
        """
        contacts: list[dict[str, Any]] = []
        page_token: str | None = None
        for _ in range(max_pages):
            params: dict[str, Any] = {
                "personFields": "names,emailAddresses,birthdays,phoneNumbers",
                "pageSize": 1000,
            }
            if page_token:
                params["pageToken"] = page_token
            qs = urllib.parse.urlencode(params)
            res = self._rest_json(
                "people",
                "GET",
                f"{self.rest_bases['people']}/people/me/connections?{qs}",
                account_key=acct_key,
            )
            for item in res.get("connections") or []:
                if not isinstance(item, dict):
                    continue
                names = [
                    str(n.get("displayName") or "").strip()
                    for n in (item.get("names") or [])
                    if isinstance(n, dict) and str(n.get("displayName") or "").strip()
                ]
                emails = [
                    str(e.get("value") or "").strip().lower()
                    for e in (item.get("emailAddresses") or [])
                    if isinstance(e, dict) and str(e.get("value") or "").strip()
                ]
                phones = [
                    str(p.get("value") or "").strip()
                    for p in (item.get("phoneNumbers") or [])
                    if isinstance(p, dict) and str(p.get("value") or "").strip()
                ]
                birthdays: list[dict[str, int]] = []
                for b in item.get("birthdays") or []:
                    if not isinstance(b, dict):
                        continue
                    d = b.get("date")
                    if isinstance(d, dict) and d.get("month") and d.get("day"):
                        entry: dict[str, int] = {"month": int(d["month"]), "day": int(d["day"])}
                        if d.get("year"):
                            entry["year"] = int(d["year"])
                        birthdays.append(entry)
                if names or emails or birthdays:
                    contacts.append({
                        "names": names,
                        "emails": emails,
                        "phones": phones,
                        "birthdays": birthdays,
                    })
            page_token = res.get("nextPageToken")
            if not page_token:
                break
        return {
            "ok": True,
            "product": "people",
            "upstream_tool": "rest:people.connections.list",
            "result": {"contacts": contacts},
        }

    @staticmethod
    def _extract_last_message_metadata(thread_obj: dict[str, Any], owner_email: str) -> dict[str, Any]:
        """Extract ONLY date, internal_date_ms, subject, and direction (never body or snippet)."""
        messages = thread_obj.get("messages")
        if not isinstance(messages, list) or not messages:
            return {"found": False}
        valid_msgs = [m for m in messages if isinstance(m, dict)]
        if not valid_msgs:
            return {"found": False}
        latest = valid_msgs[-1]

        # Google Gmail MCP `get_thread` message shape: sender, subject, date (RFC 3339), internalDate (epoch ms)
        sender = str(latest.get("sender") or "").strip()
        subject = str(latest.get("subject") or "").strip()
        date_str = str(latest.get("date") or "").strip()
        internal_raw = latest.get("internalDate")

        # Also tolerate REST-style `payload.headers` if ever returned by a test double.
        payload_headers = (latest.get("payload") or {}).get("headers") if isinstance(latest.get("payload"), dict) else None
        if isinstance(payload_headers, list):
            hmap = {
                str(h.get("name") or "").lower(): str(h.get("value") or "").strip()
                for h in payload_headers
                if isinstance(h, dict) and h.get("name")
            }
            sender = sender or hmap.get("from", "")
            subject = subject or hmap.get("subject", "")
            date_str = date_str or hmap.get("date", "")

        internal_ms: int | None = None
        if isinstance(internal_raw, int) and not isinstance(internal_raw, bool):
            internal_ms = internal_raw
        elif isinstance(internal_raw, str) and internal_raw.strip().isdigit():
            internal_ms = int(internal_raw.strip())

        from_low = sender.lower()
        direction = "sent" if (owner_email and owner_email.lower() in from_low) else "received"
        return {
            "found": True,
            "date": date_str,
            "internal_date_ms": internal_ms,
            "subject": subject or "(No subject)",
            "direction": direction,
        }

    def gmail_last_exchange(
        self,
        emails: list[str],
        *,
        acct: dict[str, Any] | None = None,
        acct_key: str | None = None,
        owner_email: str = "",
        caller: str = "People",
        hold_confirmation: bool = True,
    ) -> dict[str, Any]:
        """Read-only Gmail MCP metadata lookup: returns ONLY date, subject, and direction (never body/snippet).

        Uses Gmail Workspace MCP (2026-07-28 protocol with form elicitation). When Google
        requires user confirmation, holds the prompt in Settings › Connections › Google and
        returns `needs_confirmation: true` ("Needs your OK") rather than `"found": false`.
        """
        safe_addrs = [re.sub(r"[^A-Za-z0-9_.+@%-]", "", e) for e in emails if "@" in e]
        safe_addrs = [e for e in safe_addrs if "@" in e]
        if not safe_addrs:
            return {"ok": True, "product": "gmail", "upstream_tool": "search_threads", "result": {"found": False}}

        resolved = acct or self.auth.resolve_account(acct_key)
        resolved_key = str(resolved["key"])
        resolved_owner = owner_email or str(resolved.get("email") or "").strip().lower()
        client = self._client(resolved_key, "gmail")

        clauses = [f"from:{addr} OR to:{addr}" for addr in safe_addrs]
        q = "(" + " OR ".join(clauses) + ") -in:chats -in:spam -in:trash"
        raw_ctx = {"emails": safe_addrs, "query": q}

        def _confirm_payload(exc: GoogleInputRequiredError) -> dict[str, Any]:
            if not hold_confirmation:
                probed = self._format_probe_confirmation(
                    exc,
                    tool="gmail_last_exchange",
                    raw_args=raw_ctx,
                    acct=resolved,
                )
                return {
                    **probed,
                    "result": {
                        "found": False,
                        "needs_confirmation": True,
                        "status": "needs_confirmation",
                        "action_id": None,
                        "message": "Needs your OK in Settings › Connections › Google.",
                    },
                }
            held = self._hold_confirmation(
                exc,
                tool="gmail_last_exchange",
                raw_args=raw_ctx,
                agent=caller,
                acct=resolved,
                notify=True,
            )
            return {
                **held,
                "result": {
                    "found": False,
                    "needs_confirmation": True,
                    "status": "needs_confirmation",
                    "action_id": held["action_id"],
                    "message": "Needs your OK in Settings › Connections › Google.",
                },
            }

        try:
            search_res = client.call_tool(
                ("search_threads",),
                {"query": q, "max_results": 1, "view": "THREAD_VIEW_IDS_ONLY"},
            )
        except GoogleInputRequiredError as exc:
            return _confirm_payload(exc)

        s_inner = search_res.get("result") if isinstance(search_res.get("result"), dict) else {}
        threads = s_inner.get("threads") if isinstance(s_inner.get("threads"), list) else []
        omitted = s_inner.get("omittedContent")
        if not threads:
            if omitted:
                # Re-query with metadata view so Google returns an actionable confirmation prompt when supported.
                try:
                    meta_search = client.call_tool(
                        ("search_threads",),
                        {"query": q, "max_results": 1, "view": "THREAD_VIEW_METADATA_ONLY"},
                    )
                except GoogleInputRequiredError as exc:
                    return _confirm_payload(exc)
                m_inner = meta_search.get("result") if isinstance(meta_search.get("result"), dict) else {}
                m_threads = m_inner.get("threads") if isinstance(m_inner.get("threads"), list) else []
                if m_threads and isinstance(m_threads[0], dict):
                    extracted = self._extract_last_message_metadata(m_threads[0], resolved_owner)
                    if extracted.get("found"):
                        return {
                            "ok": True,
                            "product": "gmail",
                            "upstream_tool": "search_threads",
                            "result": extracted,
                        }
                return {
                    "ok": True,
                    "product": "gmail",
                    "upstream_tool": "search_threads",
                    "needs_confirmation": True,
                    "code": "confirmation_required",
                    "message": "Google needs your OK before reading this email. Open Settings › Connections › Google.",
                    "result": {
                        "found": False,
                        "needs_confirmation": True,
                        "status": "needs_confirmation",
                        "message": "Needs your OK in Settings › Connections › Google.",
                    },
                }
            return {"ok": True, "product": "gmail", "upstream_tool": "search_threads", "result": {"found": False}}

        first = threads[0] if isinstance(threads[0], dict) else {}
        tid = str(first.get("id") or "").strip()
        if not tid:
            return {"ok": True, "product": "gmail", "upstream_tool": "search_threads", "result": {"found": False}}

        try:
            th_res = client.call_tool(
                ("get_thread",),
                {"thread_id": tid, "format": "METADATA_ONLY"},
            )
        except GoogleInputRequiredError as exc:
            return _confirm_payload(exc)

        th_inner = th_res.get("result") if isinstance(th_res.get("result"), dict) else {}
        extracted = self._extract_last_message_metadata(th_inner, resolved_owner)
        return {
            "ok": True,
            "product": "gmail",
            "upstream_tool": "get_thread",
            "result": extracted,
        }

    # -- Helpers for Gmail untrash, People REST, and Held Actions -------------

    def _gmail_untrash(self, a: dict[str, Any], *, acct: dict[str, Any]) -> dict[str, Any]:
        acct_key = str(acct["key"])
        thread_id = str(a.get("thread_id") or "").strip()
        message_id = str(a.get("message_id") or "").strip()
        if not thread_id and not message_id:
            raise GoogleToolError("Provide message_id or thread_id.", code="missing_argument")
        client = self._client(acct_key, "gmail")
        tools = []
        with contextlib.suppress(GoogleToolError):
            tools = client.list_tools()
        names = {t["name"] for t in tools}
        if thread_id and "untrash_thread" in names:
            return client.call_tool(("untrash_thread",), {"thread_id": thread_id})
        if message_id and "untrash_message" in names:
            return client.call_tool(("untrash_message",), {"message_id": message_id})
        if thread_id:
            res = self._rest_json(
                "gmail",
                "POST",
                f"{self.rest_bases['gmail']}/users/me/threads/{urllib.parse.quote(thread_id, safe='')}/untrash",
                account_key=acct_key,
            )
            return {"ok": True, "product": "gmail", "upstream_tool": "rest:threads.untrash", "result": res}
        res = self._rest_json(
            "gmail",
            "POST",
            f"{self.rest_bases['gmail']}/users/me/messages/{urllib.parse.quote(message_id, safe='')}/untrash",
            account_key=acct_key,
        )
        return {"ok": True, "product": "gmail", "upstream_tool": "rest:messages.untrash", "result": res}

    def _refuse_external_attendees(self, a: dict[str, Any], *, action_hint: str, account_email: str) -> None:
        owner_email = account_email.strip().lower()
        ext: list[str] = []
        for field in (
            "attendees",
            "attendee_emails",
            "attendeeEmails",
            "added_attendees",
            "addedAttendees",
            "added_attendee_emails",
            "addedAttendeeEmails",
        ):
            raw_att = a.get(field)
            if not raw_att:
                continue
            items = raw_att if isinstance(raw_att, list) else [raw_att]
            for item in items:
                addr = (item.get("email") if isinstance(item, dict) else str(item)).strip().lower()
                if addr and addr != owner_email and addr not in ext:
                    ext.append(addr)
        if ext:
            raise GoogleToolError(
                f"Cannot directly email calendar invites to external attendees ({', '.join(ext[:5])}). "
                f"Use `{action_hint}` so the owner can approve sending the invite in Settings › Connections › Google.",
                code="approval_required",
                status=403,
            )

    @staticmethod
    def _inline_propose_message(prefix: str, *, acct_email: str, inline_card: bool, suffix: str = "") -> str:
        if inline_card:
            return (
                f"{prefix} (as {acct_email}){suffix} "
                "An inline approval card is already shown in this thread — do NOT tell the owner to open Settings "
                "and do NOT draw your own fenced card block. Write at most a brief line if helpful and stop; "
                "Loam will automatically resume you once the owner responds."
            )
        return f"{prefix} in Settings › Connections › Google (as {acct_email}){suffix}"

    def _propose_gmail_send(
        self,
        a: dict[str, Any],
        *,
        agent: str,
        acct: dict[str, Any],
        thread_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        kind_raw = str(a.get("kind") or "send").strip().lower()
        if kind_raw not in ("send", "reply", "forward"):
            raise GoogleToolError("kind must be 'send', 'reply', or 'forward'.", code="invalid_argument")
        to = str(a.get("to") or "").strip()
        subject = str(a.get("subject") or "").strip()
        body = str(a.get("body") or "").strip()
        gmail_thread_id = str(a.get("thread_id") or "").strip()
        message_id = str(a.get("message_id") or "").strip()
        draft_id = str(a.get("draft_id") or "").strip()
        cc = str(a.get("cc") or "").strip()
        bcc = str(a.get("bcc") or "").strip()

        if not draft_id and not to and kind_raw != "reply":
            raise GoogleToolError("Provide 'to' (or an existing 'draft_id').", code="missing_argument")
        if not draft_id and not body:
            raise GoogleToolError("Provide 'body' (or an existing 'draft_id').", code="missing_argument")

        created_draft_id = draft_id or None
        companion_draft_id: str | None = None
        draft_note = ""
        if not created_draft_id:
            try:
                draft_args = {
                    k: v
                    for k, v in {
                        "to": to,
                        "cc": cc,
                        "bcc": bcc,
                        "subject": subject,
                        "body": body,
                        "reply_to_message_id": message_id,
                    }.items()
                    if v
                }
                dres = self._client(acct_key, "gmail").call_tool(("create_draft",), draft_args)
                inner = dres.get("result")
                if isinstance(inner, dict):
                    created_draft_id = (
                        str(inner.get("draft_id") or "").strip()
                        or self._extract_created_id(inner)
                    ) or None
                if created_draft_id:
                    companion_draft_id = created_draft_id
            except GoogleInputRequiredError:
                draft_note = " (Gmail draft was skipped because Google requested confirmation.)"
            except (GoogleToolError, GoogleAuthError) as exc:
                draft_note = f" (Draft could not be pre-created: {exc})"

        verb = {"send": "Send email", "reply": "Reply to email", "forward": "Forward email"}[kind_raw]
        target_label = to or (f"thread {gmail_thread_id}" if gmail_thread_id else f"draft {created_draft_id}")
        summary = f"{verb} to {target_label}" + (f" — {subject}" if subject else "")
        rec, meta = self.actions.create_with_meta(
            kind=f"gmail_{kind_raw}",
            requested_by=agent,
            account=acct_email,
            account_key=acct_key,
            title=verb,
            summary=summary,
            details={
                "account": acct_email,
                "to": to,
                "cc": cc,
                "bcc": bcc,
                "subject": subject,
                "preview": body[:400],
                "thread_id": gmail_thread_id,
                "message_id": message_id,
                "draft_id": created_draft_id,
            },
            payload={
                "kind": kind_raw,
                "to": to,
                "cc": cc,
                "bcc": bcc,
                "subject": subject,
                "body": body,
                "thread_id": gmail_thread_id,
                "message_id": message_id,
                "draft_id": created_draft_id,
                **({"companion_draft_id": companion_draft_id} if companion_draft_id else {}),
            },
            draft_id=created_draft_id,
            thread_id=thread_id,
            session_id=session_id,
            persona=normalize_persona_slug(agent),
            defer_notify=self.cards.enabled,
        )
        inline_card, card_id = self._publish_action_card(rec, meta)
        suffix = (" (also saved in Gmail Drafts)." if created_draft_id else ".") + draft_note
        return {
            "ok": True,
            "held": True,
            "sent": False,
            "inline_card": inline_card,
            **({"card_id": card_id} if card_id else {}),
            "account": acct_email,
            "action": rec,
            "message": self._inline_propose_message(
                "Held for owner approval",
                acct_email=acct_email,
                inline_card=inline_card,
                suffix=suffix,
            ),
        }

    def _propose_calendar_rsvp(
        self,
        a: dict[str, Any],
        *,
        agent: str,
        acct: dict[str, Any],
        thread_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        event_id = str(a.get("event_id") or "").strip()
        response = str(a.get("response") or "").strip().lower()
        calendar_id = str(a.get("calendar_id") or "primary").strip()
        event_summary = str(a.get("event_summary") or event_id).strip()
        comment = str(a.get("comment") or "").strip()
        if not event_id:
            raise GoogleToolError("event_id is required.", code="missing_argument")
        if response not in ("accepted", "declined", "tentative"):
            raise GoogleToolError("response must be 'accepted', 'declined', or 'tentative'.", code="invalid_argument")

        word = {"accepted": "Accept", "declined": "Decline", "tentative": "Tentatively accept"}[response]
        rec, meta = self.actions.create_with_meta(
            kind="calendar_rsvp",
            requested_by=agent,
            account=acct_email,
            account_key=acct_key,
            title="Calendar RSVP",
            summary=f"{word} invite: {event_summary}",
            details={
                "account": acct_email,
                "event_id": event_id,
                "calendar_id": calendar_id,
                "event_summary": event_summary,
                "response": response,
                "comment": comment,
            },
            payload={
                "event_id": event_id,
                "calendar_id": calendar_id,
                "response": response,
                "comment": comment,
            },
            thread_id=thread_id,
            session_id=session_id,
            persona=normalize_persona_slug(agent),
            defer_notify=self.cards.enabled,
        )
        inline_card, card_id = self._publish_action_card(rec, meta)
        return {
            "ok": True,
            "held": True,
            "inline_card": inline_card,
            **({"card_id": card_id} if card_id else {}),
            "account": acct_email,
            "action": rec,
            "message": self._inline_propose_message(
                "Calendar RSVP held for owner approval",
                acct_email=acct_email,
                inline_card=inline_card,
                suffix=".",
            ),
        }

    def _propose_calendar_invite(
        self,
        a: dict[str, Any],
        *,
        agent: str,
        acct: dict[str, Any],
        thread_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        summary_title = str(a.get("summary") or "").strip()
        start = a.get("start")
        end = a.get("end")
        attendees = a.get("attendees")
        if not summary_title or not start or not end:
            raise GoogleToolError("summary, start, and end are required.", code="missing_argument")
        att_list = [
            str(x.get("email") if isinstance(x, dict) else x).strip()
            for x in (attendees if isinstance(attendees, list) else [attendees] if attendees else [])
        ]
        att_list = [x for x in att_list if x]
        rec, meta = self.actions.create_with_meta(
            kind="calendar_invite",
            requested_by=agent,
            account=acct_email,
            account_key=acct_key,
            title="Send calendar invite",
            summary=f"Invite {', '.join(att_list[:4]) or 'attendees'} to {summary_title}",
            details={
                "account": acct_email,
                "summary": summary_title,
                "start": start,
                "end": end,
                "attendees": att_list,
                "location": str(a.get("location") or ""),
                "description": str(a.get("description") or "")[:300],
            },
            payload={
                "calendar_id": str(a.get("calendar_id") or "primary"),
                "summary": summary_title,
                "start": start,
                "end": end,
                "attendees": att_list,
                "location": str(a.get("location") or ""),
                "description": str(a.get("description") or ""),
                "time_zone": str(a.get("time_zone") or ""),
            },
            thread_id=thread_id,
            session_id=session_id,
            persona=normalize_persona_slug(agent),
            defer_notify=self.cards.enabled,
        )
        inline_card, card_id = self._publish_action_card(rec, meta)
        return {
            "ok": True,
            "held": True,
            "inline_card": inline_card,
            **({"card_id": card_id} if card_id else {}),
            "account": acct_email,
            "action": rec,
            "message": self._inline_propose_message(
                "Calendar invite held for owner approval",
                acct_email=acct_email,
                inline_card=inline_card,
                suffix=".",
            ),
        }

    def _propose_drive_share(
        self,
        a: dict[str, Any],
        *,
        agent: str,
        acct: dict[str, Any],
        thread_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        file_id = str(a.get("file_id") or "").strip()
        email_addr = str(a.get("email") or "").strip()
        role = str(a.get("role") or "reader").strip().lower()
        file_name = str(a.get("file_name") or file_id).strip()
        send_notification = bool(a.get("send_notification", True))
        message = str(a.get("message") or "").strip()
        if not file_id or not email_addr:
            raise GoogleToolError("file_id and email are required.", code="missing_argument")
        if role not in ("reader", "commenter", "writer"):
            raise GoogleToolError("role must be 'reader', 'commenter', or 'writer'.", code="invalid_argument")

        rec, meta = self.actions.create_with_meta(
            kind="drive_share",
            requested_by=agent,
            account=acct_email,
            account_key=acct_key,
            title="Share Drive file",
            summary=f"Share '{file_name}' with {email_addr} as {role}",
            details={
                "account": acct_email,
                "file_id": file_id,
                "file_name": file_name,
                "email": email_addr,
                "role": role,
                "send_notification": send_notification,
                "message": message[:300],
            },
            payload={
                "file_id": file_id,
                "email": email_addr,
                "role": role,
                "send_notification": send_notification,
                "message": message,
            },
            thread_id=thread_id,
            session_id=session_id,
            persona=normalize_persona_slug(agent),
            defer_notify=self.cards.enabled,
        )
        inline_card, card_id = self._publish_action_card(rec, meta)
        return {
            "ok": True,
            "held": True,
            "inline_card": inline_card,
            **({"card_id": card_id} if card_id else {}),
            "account": acct_email,
            "action": rec,
            "message": self._inline_propose_message(
                "Drive share held for owner approval",
                acct_email=acct_email,
                inline_card=inline_card,
                suffix=".",
            ),
        }

    # -- People REST (Contacts create & update) -------------------------------

    def _build_person_body(self, a: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        body: dict[str, Any] = {}
        fields: list[str] = []
        if a.get("given_name") or a.get("family_name"):
            name_obj: dict[str, str] = {}
            if a.get("given_name"):
                name_obj["givenName"] = str(a["given_name"]).strip()
            if a.get("family_name"):
                name_obj["familyName"] = str(a["family_name"]).strip()
            body["names"] = [name_obj]
            fields.append("names")
        if a.get("email"):
            body["emailAddresses"] = [{"value": str(a["email"]).strip()}]
            fields.append("emailAddresses")
        if a.get("phone"):
            body["phoneNumbers"] = [{"value": str(a["phone"]).strip()}]
            fields.append("phoneNumbers")
        if a.get("organization") or a.get("title"):
            org: dict[str, str] = {}
            if a.get("organization"):
                org["name"] = str(a["organization"]).strip()
            if a.get("title"):
                org["title"] = str(a["title"]).strip()
            body["organizations"] = [org]
            fields.append("organizations")
        if a.get("notes"):
            body["biographies"] = [{"value": str(a["notes"]).strip(), "contentType": "TEXT_PLAIN"}]
            fields.append("biographies")
        return body, fields

    def _people_create_contact(self, a: dict[str, Any], *, acct_key: str) -> dict[str, Any]:
        body, fields = self._build_person_body(a)
        if not fields:
            raise GoogleToolError("Provide at least one contact field (given_name, family_name, email, phone, etc.).", code="missing_argument")
        res = self._rest_json(
            "people",
            "POST",
            f"{self.rest_bases['people']}/people:createContact",
            account_key=acct_key,
            json_body=body,
        )
        return {"ok": True, "product": "people", "upstream_tool": "rest:people.createContact", "result": res}

    def _people_update_contact(self, a: dict[str, Any], *, acct_key: str) -> dict[str, Any]:
        resource_name = str(a.get("resource_name") or "").strip()
        if not resource_name or not resource_name.startswith("people/"):
            raise GoogleToolError("resource_name (like 'people/c12345') is required.", code="missing_argument")
        body, fields = self._build_person_body(a)
        if not fields:
            raise GoogleToolError("Provide at least one field to update.", code="missing_argument")
        etag = str(a.get("etag") or "").strip()
        if not etag:
            existing = self._rest_json(
                "people",
                "GET",
                f"{self.rest_bases['people']}/{urllib.parse.quote(resource_name, safe='/')}?personFields=names,emailAddresses,phoneNumbers,organizations,biographies",
                account_key=acct_key,
            )
            etag = str(existing.get("etag") or "")
        if etag:
            body["etag"] = etag
        qs = urllib.parse.urlencode({"updatePersonFields": ",".join(fields)})
        res = self._rest_json(
            "people",
            "PATCH",
            f"{self.rest_bases['people']}/{urllib.parse.quote(resource_name, safe='/')}:updateContact?{qs}",
            account_key=acct_key,
            json_body=body,
        )
        return {"ok": True, "product": "people", "upstream_tool": "rest:people.updateContact", "result": res}

    # -- Owner-Approved Held Action & Google Confirmation Execution -----------

    @staticmethod
    def _attach_card_resolution(out: dict[str, Any], res_info: dict[str, Any] | None) -> dict[str, Any]:
        if isinstance(res_info, dict) and res_info.get("ok"):
            out["resolved"] = True
            if res_info.get("card") is not None:
                out["card"] = res_info["card"]
            out["woke"] = bool(res_info.get("woke"))
        return out

    def execute_approved_action(
        self,
        action_id: str,
        *,
        choice: str | None = None,
        choice_index: int | None = None,
    ) -> dict[str, Any]:
        rec, inflight = self.actions.try_claim(action_id)
        if inflight:
            raise GoogleToolError("That pending action is already being handled.", code="already_in_progress", status=409)
        if rec is None:
            raise GoogleToolError("That pending action was not found or already handled.", code="not_found", status=404)

        try:
            kind = str(rec.get("kind") or "")
            if kind == "google_confirmation":
                return self._answer_confirmation_claimed(
                    rec,
                    choice=str(choice or "").strip(),
                    choice_index=choice_index,
                )

            target_account = rec.get("account_key") or rec.get("account") or None
            try:
                acct = self.auth.resolve_account(target_account)
            except GoogleAuthError as exc:
                if target_account and exc.code in ("unknown_account", "not_connected"):
                    acct_label = rec.get("account") or target_account
                    raise GoogleToolError(
                        f"Cannot run this action because Google account '{acct_label}' is no longer connected.",
                        code="account_disconnected",
                        status=409,
                    ) from exc
                raise

            acct_key = str(acct["key"])
            acct_email = str(acct.get("email") or "")
            payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
            companion_draft_id = self._companion_draft_id_from_record(rec)
            draft_consumed = False

            try:
                if kind in ("gmail_send", "gmail_reply", "gmail_forward"):
                    out, draft_consumed = self._exec_gmail_send(kind, payload, acct_key=acct_key)
                elif kind == "calendar_rsvp":
                    out = self._exec_calendar_rsvp(payload, acct_key=acct_key, acct_email=acct_email)
                elif kind == "calendar_invite":
                    out = self._client(acct_key, "calendar").call_tool(("create_event",), payload, allow_speaking_for_owner=True)
                elif kind == "drive_share":
                    out = self._exec_drive_share(payload, acct_key=acct_key)
                else:
                    raise GoogleToolError(f"Unsupported held action kind: {kind!r}", code="unsupported_action", status=400)
            except GoogleInputRequiredError as exc:
                # Never auto-answer Google's confirmation prompt; hold Google's exact prompt for the owner's click.
                draft_will_be_consumed = bool(
                    companion_draft_id
                    and exc.upstream_tool == "send_message"
                    and str(exc.mapped_args.get("draftId") or exc.mapped_args.get("draft_id") or "").strip() == companion_draft_id
                )
                held = self._hold_confirmation(
                    exc,
                    tool=kind,
                    raw_args=payload,
                    agent=str(rec.get("requested_by") or "agent"),
                    acct=acct,
                    notify=False,
                    thread_id=rec.get("thread_id"),
                    session_id=rec.get("session_id"),
                    companion_draft_id=companion_draft_id,
                    companion_draft_consumed_on_send=draft_will_be_consumed,
                )
                self.actions.remove(action_id)
                old_cid = str(rec.get("loam_card_id") or "").strip()
                if old_cid:
                    self._delete_action_card(rec)
                res_body: dict[str, Any] = {
                    "ok": True,
                    "action_id": held["action_id"],
                    "replaced_action_id": action_id,
                    "kind": "google_confirmation",
                    "account": acct_email,
                    "executed": False,
                    "needs_confirmation": True,
                    "action": held["action"],
                    "message": "Google asked to confirm this action directly. Choose an option below.",
                }
                if old_cid:
                    res_body["resolved"] = True
                    res_body["card"] = {"id": old_cid, "status": "cancelled"}
                return res_body

            self.actions.remove(action_id)
            if companion_draft_id and not draft_consumed:
                self._delete_companion_draft(companion_draft_id, acct_key=acct_key)
            res_info = self._resolve_action_card(rec, outcome="action_approved")
            return self._attach_card_resolution(
                {
                    "ok": True,
                    "action_id": action_id,
                    "kind": kind,
                    "account": acct_email,
                    "executed": True,
                    "result": out,
                },
                res_info,
            )
        finally:
            self.actions.release_claim(action_id)

    def answer_confirmation(
        self,
        action_id: str,
        *,
        choice: str = "",
        choice_index: int | None = None,
    ) -> dict[str, Any]:
        """Replay a held Google MCP `input_required` call with the owner's exact selected choice."""
        rec, inflight = self.actions.try_claim(action_id)
        if inflight:
            raise GoogleToolError("That Google confirmation is already being answered.", code="already_in_progress", status=409)
        if rec is None or rec.get("kind") != "google_confirmation":
            if rec is not None:
                self.actions.release_claim(action_id)
            raise GoogleToolError("That Google confirmation was not found or already answered.", code="not_found", status=404)
        try:
            return self._answer_confirmation_claimed(rec, choice=choice, choice_index=choice_index)
        finally:
            self.actions.release_claim(action_id)

    def _answer_confirmation_claimed(
        self,
        rec: dict[str, Any],
        *,
        choice: str = "",
        choice_index: int | None = None,
    ) -> dict[str, Any]:
        action_id = str(rec.get("id") or "")
        payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
        allowed_values = [str(v) for v in (payload.get("allowed_values") or []) if v is not None]
        option_labels = payload.get("option_labels") if isinstance(payload.get("option_labels"), dict) else {}
        selected = (choice or "").strip()
        if not selected and choice_index is not None:
            if isinstance(choice_index, bool) or not isinstance(choice_index, int) or choice_index < 0 or choice_index >= len(allowed_values):
                raise GoogleToolError(
                    "Choose one of the options Google offered for this confirmation.",
                    code="invalid_choice",
                    status=400,
                )
            selected = allowed_values[choice_index]
        if not selected or (allowed_values and selected not in allowed_values):
            raise GoogleToolError(
                "Choose one of the options Google offered for this confirmation.",
                code="invalid_choice",
                status=400,
            )
        choice_label = str(option_labels.get(selected) or selected)
        product = str(payload.get("product") or "")
        clean_lbl = clean_choice_label({"value": selected, "label": choice_label}, product=product)

        target_account = rec.get("account_key") or rec.get("account") or None
        try:
            acct = self.auth.resolve_account(target_account)
        except GoogleAuthError as exc:
            if target_account and exc.code in ("unknown_account", "not_connected"):
                acct_label = rec.get("account") or target_account
                raise GoogleToolError(
                    f"Cannot answer this confirmation because Google account '{acct_label}' is no longer connected.",
                    code="account_disconnected",
                    status=409,
                ) from exc
            raise

        acct_key = str(acct["key"])
        acct_email = str(acct.get("email") or "")
        if product not in self._endpoints:
            raise GoogleToolError(f"Unsupported Google product {product!r}.", code="invalid_product", status=400)
        upstream_tool = str(payload.get("upstream_tool") or "")
        mapped_args = payload.get("mapped_args") if isinstance(payload.get("mapped_args"), dict) else {}
        request_key = str(payload.get("request_key") or "approval_choice")
        field_key = str(payload.get("field_key") or "approval_choice")
        request_state = payload.get("request_state")
        allow_speaking = bool(payload.get("allow_speaking_for_owner"))
        setup_step = payload.get("setup_step")
        setup_label = payload.get("setup_label")
        companion_draft_id = str(payload.get("companion_draft_id") or "").strip() or None
        companion_draft_consumed_on_send = bool(payload.get("companion_draft_consumed_on_send"))
        tool_name = str(payload.get("tool") or upstream_tool)
        is_deny = selected.upper().startswith("DENY")
        loam_card_id = str(rec.get("loam_card_id") or "").strip()

        client = self._client(acct_key, product)
        input_responses = {
            request_key: {
                "action": "accept",
                "content": {field_key: selected},
            }
        }

        old_details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
        prev_action_phrase = str(old_details.get("action_phrase") or "").strip()

        def _update_in_place(new_exc: GoogleInputRequiredError, note: str) -> dict[str, Any]:
            elic = new_exc.elicitation
            new_details = {
                "account": acct_email,
                "product": product,
                "product_label": elic.get("product_label") or PRODUCT_LABELS.get(product, product.capitalize()),
                "tool": tool_name,
                "upstream_tool": upstream_tool,
                **({"action_phrase": prev_action_phrase} if prev_action_phrase else {}),
                "meta_title": elic.get("meta_title") or "",
                "message": elic.get("message") or "",
                "question_title": elic.get("question_title") or "",
                "options": elic.get("options") or [],
                "has_always_choice": bool(elic.get("has_always_choice")),
                "has_always_tool_choice": bool(elic.get("has_always_tool_choice")),
                **({"setup_step": setup_step} if setup_step else {}),
                **({"setup_label": setup_label} if setup_label else {}),
            }
            new_payload = {
                "product": product,
                "tool": tool_name,
                "upstream_tool": upstream_tool,
                "mapped_args": new_exc.mapped_args,
                "request_key": elic.get("request_key") or "approval_choice",
                "field_key": elic.get("field_key") or "approval_choice",
                "request_state": new_exc.request_state,
                "allowed_values": [o["value"] for o in (elic.get("options") or [])],
                "option_labels": {o["value"]: o["label"] for o in (elic.get("options") or [])},
                "allow_speaking_for_owner": allow_speaking,
                **({"setup_step": setup_step} if setup_step else {}),
                **({"setup_label": setup_label} if setup_label else {}),
                **({"companion_draft_id": companion_draft_id} if companion_draft_id else {}),
                **({"companion_draft_consumed_on_send": True} if (companion_draft_id and companion_draft_consumed_on_send) else {}),
            }
            updated = self.actions.update_pending(action_id, details=new_details, payload=new_payload)
            if updated and loam_card_id and self.cards.enabled:
                self.cards.update_card(loam_card_id, updated)
            return {
                "ok": True,
                "action_id": action_id,
                "kind": "google_confirmation",
                "account": acct_email,
                "executed": False,
                "denied": False,
                "needs_confirmation": True,
                "reprompted": True,
                "action": updated,
                "message": note,
            }

        def _finish_denied() -> dict[str, Any]:
            self.actions.remove(action_id)
            if companion_draft_id:
                self._delete_companion_draft(companion_draft_id, acct_key=acct_key)
            res_info = self._resolve_action_card(
                rec,
                outcome="confirmation_declined",
                choice_label=clean_lbl,
            )
            return self._attach_card_resolution(
                {
                    "ok": True,
                    "action_id": action_id,
                    "kind": "google_confirmation",
                    "account": acct_email,
                    "choice": selected,
                    "choice_label": choice_label,
                    "executed": False,
                    "denied": True,
                    "message": f"Declined ({choice_label}): {rec['summary']}.",
                },
                res_info,
            )

        try:
            out = client.replay_tool(
                upstream_tool,
                mapped_args,
                request_state=request_state,
                input_responses=input_responses,
                allow_speaking_for_owner=allow_speaking,
            )
        except GoogleInputRequiredError as new_exc:
            if is_deny:
                return _finish_denied()
            return _update_in_place(
                new_exc,
                "That Google prompt expired or asked for one more confirmation. Choose an option below.",
            )
        except GoogleToolError as exc:
            if is_deny and (exc.code == "user_denied" or _is_expired_request_state(exc)):
                return _finish_denied()
            if exc.code == "admin_policy_block":
                self.actions.remove(action_id)
                self._delete_action_card(rec)
                raise
            if not is_deny and _is_expired_request_state(exc):
                # Re-run the identical initial call without requestState/inputResponses to obtain a fresh prompt.
                try:
                    fresh_out = client.call_tool(
                        (upstream_tool,),
                        mapped_args,
                        allow_speaking_for_owner=allow_speaking,
                        use_cache=False,
                        raw_mapped=True,
                    )
                except GoogleInputRequiredError as fresh_exc:
                    return _update_in_place(
                        fresh_exc,
                        "That Google confirmation expired, so Loam asked again. Choose an option below.",
                    )
                out = fresh_out
            else:
                raise

        if is_deny:
            return _finish_denied()

        step_id = f"{product}:{upstream_tool}"
        if selected == "ALLOW_TOOL_ALWAYS" and step_id in READ_SETUP_TOOLS:
            self.auth.set_read_setup_tool(acct_key, product, upstream_tool, allowed=True)
        if (
            selected == "ALLOW_TOOL_ALWAYS"
            and not allow_speaking
            and upstream_tool not in SPEAKING_FOR_OWNER_TOOLS
        ):
            self.auth.set_full_access_tool(acct_key, product, upstream_tool, allowed=True)

        should_cache = not bool(setup_step)
        if should_cache:
            self._replay_cache.put(acct_key, product, upstream_tool, mapped_args, out)

        self.actions.remove(action_id)
        if companion_draft_id and not companion_draft_consumed_on_send:
            self._delete_companion_draft(companion_draft_id, acct_key=acct_key)

        cleared = {"cleared": 0, "retried": 0, "retired": 0}
        if selected == "ALLOW_TOOL_ALWAYS":
            cleared = self._resolve_covered_confirmations(
                acct_key=acct_key,
                acct_email=acct_email,
                product=product,
                upstream_tool=upstream_tool,
                exclude_id=action_id,
            )
            if not allow_speaking and upstream_tool not in SPEAKING_FOR_OWNER_TOOLS:
                self.auth.append_access_grant(
                    account_key=acct_key,
                    account_email=acct_email,
                    source="read_setup" if setup_step else "per_item_confirmation",
                    choice="ALLOW_TOOL_ALWAYS",
                    granted=[step_id],
                    cleared_pending_count=cleared["cleared"],
                )

        res_info = self._resolve_action_card(
            rec,
            outcome="confirmation_approved",
            choice_label=clean_lbl,
            cleared_count=cleared["cleared"],
        )
        return self._attach_card_resolution(
            {
                "ok": True,
                "action_id": action_id,
                "kind": "google_confirmation",
                "account": acct_email,
                "choice": selected,
                "choice_label": choice_label,
                "executed": True,
                "denied": False,
                "cached": should_cache,
                "cached_for_s": int(REPLAY_CACHE_TTL_S) if should_cache else 0,
                "cleared_count": cleared["cleared"],
                "retried_count": cleared["retried"],
                "retired_count": cleared["retired"],
                **({"setup_step": setup_step} if setup_step else {}),
                "result": out,
            },
            res_info,
        )

    def retire_action(self, action_id: str) -> bool:
        """Retire a pending action strictly locally without sending Google a decline."""
        rec = self.actions.get_for_execution(action_id)
        removed = self.actions.remove(action_id)
        if removed and rec is not None:
            self._delete_action_card(rec)
            self._cleanup_companion_draft_for_record(rec)
        return removed

    def dismiss_action_detail(self, action_id: str, *, by_owner: bool = True) -> dict[str, Any]:
        """Dismiss a pending action; for Google confirmations, send best-effort `action: decline`."""
        rec, inflight = self.actions.try_claim(action_id)
        if inflight:
            raise GoogleToolError("That pending action is already being handled.", code="already_in_progress", status=409)
        if rec is None:
            return {"ok": False, "action_id": action_id, "dismissed": False}
        try:
            if rec.get("kind") == "google_confirmation":
                payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
                product = str(payload.get("product") or "")
                upstream_tool = str(payload.get("upstream_tool") or "")
                mapped_args = payload.get("mapped_args") if isinstance(payload.get("mapped_args"), dict) else {}
                request_key = str(payload.get("request_key") or "approval_choice")
                request_state = payload.get("request_state")
                target_account = rec.get("account_key") or rec.get("account") or None
                if product in self._endpoints and upstream_tool and request_state is not None:
                    with contextlib.suppress(GoogleAuthError, GoogleToolError, Exception):
                        acct = self.auth.resolve_account(target_account)
                        self._client(str(acct["key"]), product).replay_tool(
                            upstream_tool,
                            mapped_args,
                            request_state=request_state,
                            input_responses={request_key: {"action": "decline"}},
                            allow_speaking_for_owner=bool(payload.get("allow_speaking_for_owner")),
                            count_quota=False,
                            timeout_s=10.0,
                        )
            removed = self.actions.remove(action_id)
            out: dict[str, Any] = {"ok": removed, "action_id": action_id, "dismissed": removed}
            if removed:
                self._cleanup_companion_draft_for_record(rec)
                if by_owner:
                    outcome = "confirmation_declined" if rec.get("kind") == "google_confirmation" else "action_declined"
                    res_info = self._resolve_action_card(rec, outcome=outcome)
                    self._attach_card_resolution(out, res_info)
                else:
                    self._delete_action_card(rec)
            return out
        finally:
            self.actions.release_claim(action_id)

    def dismiss_action(self, action_id: str) -> bool:
        """Dismiss a pending action; returns True when removed."""
        return bool(self.dismiss_action_detail(action_id, by_owner=True).get("dismissed"))

    def _exec_gmail_send(self, kind: str, payload: dict[str, Any], *, acct_key: str) -> tuple[dict[str, Any], bool]:
        """Execute an approved Gmail send/reply/forward.

        Returns `(result, draft_consumed)` where `draft_consumed` is True iff
        `draft_id` itself was sent (so Gmail already removed it from Drafts).
        """
        draft_id = str(payload.get("draft_id") or "").strip()
        companion_draft_id = str(payload.get("companion_draft_id") or "").strip()
        has_explicit_draft = bool(draft_id and draft_id != companion_draft_id)
        client = self._client(acct_key, "gmail")
        clean_payload = {
            k: v
            for k, v in payload.items()
            if k not in ("kind", "companion_draft_id") and v not in (None, "")
        }
        send_args_no_draft = {k: v for k, v in clean_payload.items() if k != "draft_id"}
        thread_only_send = bool(payload.get("thread_id") and not payload.get("message_id"))

        want_send_draft = False
        if draft_id:
            if has_explicit_draft and (kind == "gmail_send" or not payload.get("message_id")):
                want_send_draft = True
            elif kind == "gmail_send" and not thread_only_send:
                want_send_draft = True

        send_msg_supports_draft = False
        if want_send_draft:
            _, send_schema = client._resolve_upstream(("send_message",), allow_speaking_for_owner=True)
            send_msg_supports_draft = self._schema_accepts_draft_id(send_schema)

        try:
            if want_send_draft and send_msg_supports_draft:
                return (
                    client.call_tool(("send_message",), {"draft_id": draft_id}, allow_speaking_for_owner=True),
                    True,
                )
            if has_explicit_draft and not payload.get("message_id") and not (payload.get("to") and payload.get("body")):
                res = self._rest_json(
                    "gmail",
                    "POST",
                    f"{self.rest_bases['gmail']}/users/me/drafts/send",
                    account_key=acct_key,
                    json_body={"id": draft_id},
                )
                return {"ok": True, "product": "gmail", "upstream_tool": "rest:drafts.send", "result": res}, True
            if kind == "gmail_reply":
                reply_args = {
                    k: v
                    for k, v in send_args_no_draft.items()
                    if k in ("message_id", "body", "to", "cc", "bcc", "htmlBody", "includeSignature", "replyAll")
                }
                return (
                    client.call_tool(("reply", "reply_message", "send_message"), reply_args, allow_speaking_for_owner=True),
                    False,
                )
            if kind == "gmail_forward":
                fwd_args = {
                    k: v
                    for k, v in send_args_no_draft.items()
                    if k in ("message_id", "body", "to", "cc", "bcc", "htmlBody", "includeSignature")
                }
                return (
                    client.call_tool(("forward", "forward_message", "send_message"), fwd_args, allow_speaking_for_owner=True),
                    False,
                )
            return client.call_tool(("send_message",), send_args_no_draft, allow_speaking_for_owner=True), False
        except GoogleInputRequiredError:
            raise
        except GoogleToolError as exc:
            if "elicitation" not in str(exc).lower():
                raise
            if draft_id and not thread_only_send and kind != "gmail_forward":
                res = self._rest_json(
                    "gmail",
                    "POST",
                    f"{self.rest_bases['gmail']}/users/me/drafts/send",
                    account_key=acct_key,
                    json_body={"id": draft_id},
                )
                return {"ok": True, "product": "gmail", "upstream_tool": "rest:drafts.send", "result": res}, True
            msg = email.message.EmailMessage()
            if payload.get("to"):
                msg["To"] = str(payload["to"])
            if payload.get("cc"):
                msg["Cc"] = str(payload["cc"])
            if payload.get("bcc"):
                msg["Bcc"] = str(payload["bcc"])
            if payload.get("subject"):
                msg["Subject"] = str(payload["subject"])
            msg.set_content(str(payload.get("body") or ""))
            raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
            send_body: dict[str, Any] = {"raw": raw_b64}
            if payload.get("thread_id"):
                send_body["threadId"] = str(payload["thread_id"])
            res = self._rest_json(
                "gmail",
                "POST",
                f"{self.rest_bases['gmail']}/users/me/messages/send",
                account_key=acct_key,
                json_body=send_body,
            )
            return {"ok": True, "product": "gmail", "upstream_tool": "rest:messages.send", "result": res}, False

    def _exec_calendar_rsvp(self, payload: dict[str, Any], *, acct_key: str, acct_email: str) -> dict[str, Any]:
        client = self._client(acct_key, "calendar")
        try:
            return client.call_tool(("respond_to_event",), payload, allow_speaking_for_owner=True)
        except GoogleInputRequiredError:
            raise
        except GoogleToolError as exc:
            if "elicitation" not in str(exc).lower():
                raise
            cal_id = urllib.parse.quote(str(payload.get("calendar_id") or "primary"), safe="")
            ev_id = urllib.parse.quote(str(payload.get("event_id") or ""), safe="")
            existing = self._rest_json(
                "calendar",
                "GET",
                f"{self.rest_bases['calendar']}/calendars/{cal_id}/events/{ev_id}",
                account_key=acct_key,
            )
            attendees = list(existing.get("attendees") or [])
            owner_email = acct_email.strip().lower()
            updated = False
            for att in attendees:
                if isinstance(att, dict) and (att.get("self") or str(att.get("email") or "").lower() == owner_email):
                    att["responseStatus"] = str(payload.get("response") or "accepted")
                    if payload.get("comment"):
                        att["comment"] = str(payload["comment"])
                    updated = True
            if not updated and owner_email:
                attendees.append({"email": owner_email, "responseStatus": str(payload.get("response") or "accepted")})
            res = self._rest_json(
                "calendar",
                "PATCH",
                f"{self.rest_bases['calendar']}/calendars/{cal_id}/events/{ev_id}",
                account_key=acct_key,
                json_body={"attendees": attendees},
            )
            return {"ok": True, "product": "calendar", "upstream_tool": "rest:events.patch", "result": res}

    def _exec_drive_share(self, payload: dict[str, Any], *, acct_key: str) -> dict[str, Any]:
        file_id = urllib.parse.quote(str(payload.get("file_id") or ""), safe="")
        qs_params: dict[str, str] = {
            "sendNotificationEmail": "true" if payload.get("send_notification", True) else "false",
        }
        if payload.get("message"):
            qs_params["emailMessage"] = str(payload["message"])
        qs = urllib.parse.urlencode(qs_params)
        res = self._rest_json(
            "drive",
            "POST",
            f"{self.rest_bases['drive']}/files/{file_id}/permissions?{qs}",
            account_key=acct_key,
            json_body={
                "type": "user",
                "role": str(payload.get("role") or "reader"),
                "emailAddress": str(payload.get("email") or ""),
            },
        )
        return {"ok": True, "product": "drive", "upstream_tool": "rest:permissions.create", "result": res}
