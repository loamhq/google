"""Pure-stdlib client & card HTML renderer for Loam's plugin pending-cards gateway.

Talks strictly to `$LOAM_PLUGIN_CARDS_URL` (Loam's token-free, plugin-scoped
loopback proxy, e.g. `http://127.0.0.1:8933/v1/plugin-cards/google`). Never
reads `LOAM_BROKER_TOKEN_FILE`, never embeds OAuth tokens or opaque Google
`requestState` in card HTML, and degrades cleanly to a no-op on older Loam
installations where `LOAM_PLUGIN_CARDS_URL` is unset or unreachable.
"""

from __future__ import annotations

import html
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

_PERSONA_SLUG_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_GENERIC_ACTORS = frozenset({"", "agent", "an agent", "engineer", "persona", "cli", "people", "system"})
_RAW_ENUM_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_SNAKE_ID_RE = re.compile(r"\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b(?![^\s]*@)")
_BOLD_RE = re.compile(r"\*\*([^*\n]+)\*\*")

_PRODUCT_KICKERS: dict[str, str] = {
    "gmail": "GMAIL · CONFIRMATION",
    "calendar": "GOOGLE CALENDAR · CONFIRMATION",
    "drive": "GOOGLE DRIVE · CONFIRMATION",
    "people": "GOOGLE CONTACTS · CONFIRMATION",
}

_TOOL_PLAIN_PHRASES: dict[str, str] = {
    "search_threads": "searching Gmail",
    "list_threads": "searching Gmail",
    "get_thread": "reading email threads",
    "get_message": "reading emails",
    "list_labels": "listing Gmail labels",
    "create_label": "creating Gmail labels",
    "delete_label": "deleting Gmail labels",
    "label_thread": "labeling emails",
    "unlabel_thread": "updating email labels",
    "update_message_labels": "updating email labels",
    "trash_thread": "moving emails to Trash",
    "trash_message": "moving emails to Trash",
    "untrash_thread": "restoring emails from Trash",
    "mark_thread_spam": "marking emails as spam",
    "list_filters": "listing Gmail filters",
    "create_filter": "creating Gmail filters",
    "list_drafts": "listing Gmail drafts",
    "get_draft": "reading Gmail drafts",
    "create_draft": "saving Gmail drafts",
    "update_draft": "updating Gmail drafts",
    "send_message": "sending emails",
    "reply": "replying to emails",
    "forward": "forwarding emails",
    "list_calendars": "listing calendars",
    "list_events": "reading calendar events",
    "search_events": "searching calendar events",
    "get_event": "reading calendar events",
    "suggest_time": "checking open meeting times",
    "create_event": "creating calendar events",
    "update_event": "updating calendar events",
    "delete_event": "deleting calendar events",
    "respond_to_event": "responding to calendar invites",
    "search_files": "searching Drive files",
    "list_recent_files": "listing Drive files",
    "get_file_metadata": "checking Drive file details",
    "get_file_permissions": "checking Drive sharing details",
    "read_file_content": "reading Drive files",
    "download_file_content": "reading Drive files",
    "create_file": "creating Drive files",
    "update_file": "updating Drive files",
    "upload_file_revision": "updating Drive files",
    "copy_file": "copying Drive files",
    "trash_file": "moving Drive files to Trash",
    "search_contacts": "searching contacts",
    "get_user_profile": "reading your Google profile",
    "search_directory_people": "searching your directory",
}

_CHOICE_LABELS: dict[str, str] = {
    "ALLOW_ONCE": "Allow once",
    "ALLOW_TOOL_ALWAYS": "Always allow",
    "ALLOW_RESOURCE_ALWAYS": "Always allow for this item",
    "ALLOW_OWNER_ALWAYS": "Always allow for this owner",
    "ALLOW_SENDER_ALWAYS": "Always allow for this sender",
    "ALLOW_ALWAYS": "Always allow",
    "DENY_ONCE": "Decline",
    "DENY_TOOL_ALWAYS": "Never allow",
    "DENY_ALWAYS": "Never allow",
}

_ROLE_LABELS: dict[str, str] = {
    "reader": "Viewer",
    "commenter": "Commenter",
    "writer": "Editor",
}

_RSVP_LABELS: dict[str, str] = {
    "accepted": "Accept",
    "declined": "Decline",
    "tentative": "Tentative",
}


def normalize_persona_slug(raw: str | None) -> str | None:
    """Return a valid Loam persona slug, or None for generic/non-persona callers."""
    s = str(raw or "").strip().lower()
    if not s or s in _GENERIC_ACTORS:
        return None
    return s if _PERSONA_SLUG_RE.fullmatch(s) else None


def format_actor_name(raw: str | None) -> str:
    s = str(raw or "").strip()
    if not s or s.lower() in ("agent", "an agent", "persona", "cli"):
        return "An agent"
    if s == s.lower() and s[0].isalpha():
        return s[0].upper() + s[1:]
    return s


def strip_tool_ids(text: str | None) -> str:
    s = str(text or "").strip()
    if not s or "_" not in s:
        return s
    return _SNAKE_ID_RE.sub(
        lambda m: _TOOL_PLAIN_PHRASES.get(m.group(1), m.group(1).replace("_", " ")),
        s,
    )


def clean_choice_label(option: dict[str, Any], *, product: str = "") -> str:
    """Return a concise, human-readable choice label with zero raw enum constants."""
    val = str(option.get("value") or "").strip()
    up = val.upper()
    if up == "ALLOW_TOOL_ALWAYS":
        return "Always allow"
    if up == "ALLOW_ONCE":
        return "Allow once"
    if up == "DENY_ONCE":
        return "Decline"
    if up == "ALLOW_RESOURCE_ALWAYS" and product == "gmail":
        return "Always allow for this email"
    raw_lbl = str(option.get("label") or "").strip()
    if not raw_lbl or _RAW_ENUM_RE.fullmatch(raw_lbl):
        if up in _CHOICE_LABELS:
            return _CHOICE_LABELS[up]
        words = [w for w in up.lower().split("_") if w]
        if not words:
            return "Allow"
        words[0] = words[0].capitalize()
        return " ".join(words)
    return strip_tool_ids(raw_lbl)


def _escape(text: Any) -> str:
    return html.escape(str(text or ""), quote=True)


def _render_inline_bold(text: str) -> str:
    cleaned = strip_tool_ids(text)
    if not cleaned:
        return ""
    out: list[str] = []
    last = 0
    for m in _BOLD_RE.finditer(cleaned):
        if m.start() > last:
            out.append(_escape(cleaned[last:m.start()]))
        out.append(f"<strong>{_escape(m.group(1))}</strong>")
        last = m.end()
    if last < len(cleaned):
        out.append(_escape(cleaned[last:]))
    return "".join(out)


def _trim_text(text: Any, limit: int = 280) -> str:
    s = str(text or "").strip()
    if len(s) > limit:
        return s[: limit - 1].rstrip() + "…"
    return s


# Transparent single-surface styles inheriting Loam's active theme tokens.
# Zero opaque inner wrapper boxes, zero external network requests, >=44px tap targets.
_CARD_STYLE = """<style>
.g-card{background:transparent;color:var(--paper-ink,var(--ink,inherit));}
.g-meta{display:grid;grid-template-columns:auto 1fr;gap:4px 10px;margin:0 0 12px;font-size:13px;line-height:1.45;}
.g-meta dt{color:var(--paper-ink-3,var(--muted,#6b665d));font-weight:500;white-space:nowrap;}
.g-meta dd{margin:0;color:var(--paper-ink-2,var(--ink,inherit));overflow-wrap:anywhere;}
.g-quote{margin:0 0 12px;padding:2px 0 2px 10px;border-left:2px solid var(--paper-rule-strong,var(--line,currentColor));background:transparent;font-size:13px;line-height:1.48;color:var(--paper-ink-2,var(--muted,inherit));white-space:pre-wrap;overflow-wrap:anywhere;}
.g-quote-lbl{display:block;font-size:11px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--paper-ink-3,var(--muted,#6b665d));margin-bottom:2px;}
.g-quote strong{color:var(--paper-ink,var(--ink,inherit));font-weight:600;}
.g-sub{margin:0 0 10px;font-size:13px;line-height:1.45;color:var(--paper-ink-2,var(--muted,inherit));}
.g-card .btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:2px;}
.g-card .btn{min-height:44px;min-width:44px;padding:8px 16px;}
.g-card .btn.primary{background:var(--latte-espresso,var(--accent,#3c2f26));border-color:var(--latte-espresso,var(--accent,#3c2f26));color:var(--latte-espresso-ink,var(--accent-ink,#ffffff));}
</style>"""


def _card_script(action_id: str) -> str:
    approve_url = json.dumps(f"/x/google/actions/{action_id}/approve")
    dismiss_url = json.dumps(f"/x/google/actions/{action_id}/dismiss")
    return (
        "<script>(function(){"
        f"var approveUrl={approve_url},dismissUrl={dismiss_url};"
        "var btns=Array.prototype.slice.call(document.querySelectorAll('button[data-act]'));"
        "var busy=false;"
        "function lock(active){"
        "busy=true;"
        "btns.forEach(function(b){"
        "b.disabled=true;"
        "if(b===active){b.dataset.orig=b.textContent;b.textContent=b.dataset.busy||'Working…';}"
        "});"
        "}"
        "function unlock(){"
        "busy=false;"
        "btns.forEach(function(b){"
        "b.disabled=false;"
        "if(b.dataset.orig){b.textContent=b.dataset.orig;}"
        "});"
        "}"
        "btns.forEach(function(btn){"
        "btn.addEventListener('click',function(){"
        "if(busy||window.loam.readonly)return;"
        "window.loam.error('');"
        "lock(btn);"
        "var act=btn.dataset.act;"
        "var url=act==='dismiss'?dismissUrl:approveUrl;"
        "var body=act==='choice'?{choice_index:Number(btn.dataset.idx)}:{};"
        "window.loam.send(url,{method:'POST',headers:{'X-Loam-Google-Confirm':'owner'},body:body})"
        ".then(function(res){"
        "if(!res||!res.ok){"
        "var msg=(res&&res.data&&res.data.error)||'Could not complete that Google action. Try again.';"
        "window.loam.error(msg);unlock();return;"
        "}"
        "if(res.data&&res.data.resolved){return;}"
        "if(res.data&&res.data.reprompted){"
        "window.loam.error(res.data.message||'Google asked for one more confirmation. Choose an option above.');"
        "unlock();return;"
        "}"
        "unlock();"
        "}).catch(function(err){"
        "window.loam.error((err&&err.message)||'Could not reach Google right now. Try again.');"
        "unlock();"
        "});"
        "});"
        "});"
        "})();</script>"
    )


def _render_meta_rows(rows: list[tuple[str, str]]) -> str:
    clean = [(k, v.strip()) for k, v in rows if k and v and v.strip()]
    if not clean:
        return ""
    parts = ['<dl class="g-meta">']
    for k, v in clean:
        parts.append(f"<dt>{_escape(k)}</dt><dd>{_escape(v)}</dd>")
    parts.append("</dl>")
    return "".join(parts)


def build_action_card(rec: dict[str, Any]) -> dict[str, Any]:
    """Render `(title, kicker, html)` for either a Google confirmation or speaking-for-owner action.

    Never embeds `requestState`, OAuth tokens, or raw Google enum constants.
    """
    action_id = str(rec.get("id") or "")
    kind = str(rec.get("kind") or "")
    details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
    acct_email = str(rec.get("account") or details.get("account") or "").strip()
    actor = format_actor_name(rec.get("requested_by"))

    if kind == "google_confirmation":
        product = str(details.get("product") or "").strip().lower()
        kicker = _PRODUCT_KICKERS.get(product, "GOOGLE · CONFIRMATION")
        phrase = strip_tool_ids(str(details.get("action_phrase") or "")).rstrip(".")
        if not phrase:
            raw_sum = strip_tool_ids(str(rec.get("summary") or "")).rstrip(".")
            if raw_sum:
                phrase = raw_sum[0].lower() + raw_sum[1:]
            else:
                phrase = f"access {details.get('product_label') or 'Google'}"
        ask = f"{actor} wants to {phrase}"
        title = strip_tool_ids(str(rec.get("summary") or ask))[:140]

        meta_rows: list[tuple[str, str]] = []
        if acct_email:
            meta_rows.append(("Account", acct_email))

        g_msg = str(details.get("message") or "").strip()
        quote_html = ""
        if g_msg:
            quote_html = (
                '<div class="g-quote">'
                '<span class="g-quote-lbl">Google asks</span>'
                f"{_render_inline_bold(_trim_text(g_msg, 360))}"
                "</div>"
            )

        raw_options = details.get("options") if isinstance(details.get("options"), list) else []
        options = [o for o in raw_options if isinstance(o, dict) and str(o.get("value") or "").strip()]
        first_allow_idx = next(
            (i for i, o in enumerate(options) if not (o.get("is_deny") or str(o.get("value") or "").upper().startswith("DENY"))),
            -1,
        )
        has_deny = any(
            bool(o.get("is_deny") or str(o.get("value") or "").upper().startswith("DENY"))
            for o in options
        )

        btn_parts: list[str] = []
        for idx, opt in enumerate(options):
            is_deny = bool(opt.get("is_deny") or str(opt.get("value") or "").upper().startswith("DENY"))
            lbl = clean_choice_label(opt, product=product)
            cls = "btn primary" if idx == first_allow_idx else "btn"
            busy_lbl = "Declining…" if is_deny else "Allowing…"
            btn_parts.append(
                f'<button type="button" class="{cls}" data-act="choice" data-idx="{idx}" '
                f'data-busy="{_escape(busy_lbl)}">{_escape(lbl)}</button>'
            )
        if not has_deny:
            btn_parts.append(
                '<button type="button" class="btn" data-act="dismiss" data-busy="Declining…">Decline</button>'
            )

        body_html = (
            f"{_CARD_STYLE}"
            '<div class="g-card">'
            f'<div class="kicker">{_escape(kicker)}</div>'
            f'<div class="ask">{_escape(ask)}</div>'
            f"{_render_meta_rows(meta_rows)}"
            f"{quote_html}"
            f'<div class="btns">{"".join(btn_parts)}</div>'
            "</div>"
            f"{_card_script(action_id)}"
        )
        return {"title": title, "kicker": kicker, "html": body_html}

    # Speaking-for-owner held actions
    if kind in ("gmail_send", "gmail_reply", "gmail_forward"):
        kicker = "GMAIL · APPROVAL"
        primary_verb = {
            "gmail_send": "Send email",
            "gmail_reply": "Send reply",
            "gmail_forward": "Forward email",
        }[kind]
        busy_verb = "Forwarding…" if kind == "gmail_forward" else "Sending…"
        to = str(details.get("to") or "").strip()
        cc = str(details.get("cc") or "").strip()
        bcc = str(details.get("bcc") or "").strip()
        subject = str(details.get("subject") or "").strip()
        preview = _trim_text(details.get("preview") or "", 280)
        ask = f"{primary_verb} to {to}" if to else primary_verb
        title = str(rec.get("summary") or ask)[:140]
        meta_rows = []
        if acct_email:
            meta_rows.append(("From", acct_email))
        if to:
            meta_rows.append(("To", to))
        if cc:
            meta_rows.append(("Cc", cc))
        if bcc:
            meta_rows.append(("Bcc", bcc))
        if subject:
            meta_rows.append(("Subject", subject))
        if details.get("draft_id"):
            meta_rows.append(("Draft", "Saved in Gmail Drafts"))
        quote_html = (
            f'<div class="g-quote"><span class="g-quote-lbl">Message</span>{_escape(preview)}</div>'
            if preview
            else ""
        )
    elif kind == "calendar_rsvp":
        kicker = "GOOGLE CALENDAR · RSVP"
        primary_verb = "Send RSVP"
        busy_verb = "Sending…"
        ev_sum = str(details.get("event_summary") or "Calendar event").strip()
        resp_raw = str(details.get("response") or "").strip().lower()
        resp_lbl = _RSVP_LABELS.get(resp_raw, resp_raw.capitalize() or "Respond")
        comment = _trim_text(details.get("comment") or "", 240)
        ask = f"{resp_lbl} invite: {ev_sum}"
        title = str(rec.get("summary") or ask)[:140]
        meta_rows = []
        if acct_email:
            meta_rows.append(("Account", acct_email))
        meta_rows.append(("Event", ev_sum))
        meta_rows.append(("Response", resp_lbl))
        quote_html = (
            f'<div class="g-quote"><span class="g-quote-lbl">Note</span>{_escape(comment)}</div>'
            if comment
            else ""
        )
    elif kind == "calendar_invite":
        kicker = "GOOGLE CALENDAR · INVITE"
        primary_verb = "Send invite"
        busy_verb = "Sending…"
        ev_sum = str(details.get("summary") or "Calendar event").strip()
        attendees = details.get("attendees") if isinstance(details.get("attendees"), list) else []
        guests = ", ".join(str(x).strip() for x in attendees if str(x).strip())
        start = str(details.get("start") or "").strip()
        end = str(details.get("end") or "").strip()
        when = f"{start} → {end}" if start and end else (start or end)
        location = str(details.get("location") or "").strip()
        desc = _trim_text(details.get("description") or "", 240)
        ask = f"Send calendar invite: {ev_sum}"
        title = str(rec.get("summary") or ask)[:140]
        meta_rows = []
        if acct_email:
            meta_rows.append(("From", acct_email))
        if guests:
            meta_rows.append(("Guests", guests))
        if when:
            meta_rows.append(("When", when))
        if location:
            meta_rows.append(("Where", location))
        quote_html = (
            f'<div class="g-quote"><span class="g-quote-lbl">Details</span>{_escape(desc)}</div>'
            if desc
            else ""
        )
    elif kind == "drive_share":
        kicker = "GOOGLE DRIVE · SHARE"
        primary_verb = "Share file"
        busy_verb = "Sharing…"
        fname = str(details.get("file_name") or "Drive file").strip()
        target_email = str(details.get("email") or "").strip()
        role_raw = str(details.get("role") or "reader").strip().lower()
        role_lbl = _ROLE_LABELS.get(role_raw, role_raw.capitalize())
        msg_note = _trim_text(details.get("message") or "", 240)
        ask = f"Share “{fname}”"
        title = str(rec.get("summary") or ask)[:140]
        meta_rows = []
        if acct_email:
            meta_rows.append(("Account", acct_email))
        if target_email:
            meta_rows.append(("With", target_email))
        meta_rows.append(("Access", role_lbl))
        quote_html = (
            f'<div class="g-quote"><span class="g-quote-lbl">Note</span>{_escape(msg_note)}</div>'
            if msg_note
            else ""
        )
    else:
        kicker = "GOOGLE · APPROVAL"
        primary_verb = "Approve"
        busy_verb = "Running…"
        ask = str(rec.get("summary") or rec.get("title") or "Approve Google action")
        title = ask[:140]
        meta_rows = [("Account", acct_email)] if acct_email else []
        quote_html = ""

    btn_html = (
        f'<button type="button" class="btn primary" data-act="approve" data-busy="{_escape(busy_verb)}">{_escape(primary_verb)}</button>'
        '<button type="button" class="btn" data-act="dismiss" data-busy="Declining…">Decline</button>'
    )
    body_html = (
        f"{_CARD_STYLE}"
        '<div class="g-card">'
        f'<div class="kicker">{_escape(kicker)}</div>'
        f'<div class="ask">{_escape(ask)}</div>'
        f"{_render_meta_rows(meta_rows)}"
        f"{quote_html}"
        f'<div class="btns">{btn_html}</div>'
        "</div>"
        f"{_card_script(action_id)}"
    )
    return {"title": title, "kicker": kicker, "html": body_html}


def build_resolution_payload(
    rec: dict[str, Any],
    *,
    outcome: str,
    choice_label: str = "",
    cleared_count: int = 0,
) -> dict[str, Any]:
    """Build `(status, kind, summary, resume_prompt)` for resolving a Loam card.

    `outcome` is one of:
      - `'confirmation_approved'`
      - `'confirmation_declined'`
      - `'action_approved'`
      - `'action_declined'`
    """
    kind = str(rec.get("kind") or "")
    details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
    acct_email = str(rec.get("account") or details.get("account") or "").strip()
    acct_suffix = f" on {acct_email}" if acct_email else ""
    plain_sum = strip_tool_ids(str(rec.get("summary") or rec.get("title") or "Google action")).strip()

    if outcome == "confirmation_approved":
        tool_name = str(details.get("tool") or details.get("upstream_tool") or "Google tool").strip()
        lbl = choice_label.strip() or "Allowed"
        summary = f"{lbl} · {plain_sum}"[:240]
        extra = (
            f" ({cleared_count} covered confirmation{'s' if cleared_count != 1 else ''} also cleared.)"
            if cleared_count > 0
            else ""
        )
        resume_prompt = (
            f"The owner approved Google's confirmation ({lbl}) for `{tool_name}`{acct_suffix}. "
            f"Retry the same `{tool_name}` call now (the approved result/permission is cached) "
            f"and finish answering the owner concisely.{extra}"
        )
        return {
            "status": "answered",
            "kind": "approved",
            "summary": summary,
            "resume_prompt": resume_prompt,
        }

    if outcome == "confirmation_declined":
        tool_name = str(details.get("tool") or details.get("upstream_tool") or "Google tool").strip()
        summary = f"Declined · {plain_sum}"[:240]
        resume_prompt = (
            f"The owner declined Google's confirmation for `{tool_name}`{acct_suffix} "
            f"({plain_sum}). Acknowledge briefly and do not retry or re-propose this action."
        )
        return {
            "status": "answered",
            "kind": "declined",
            "summary": summary,
            "resume_prompt": resume_prompt,
        }

    if outcome == "action_approved":
        if kind in ("gmail_send", "gmail_reply", "gmail_forward"):
            to = str(details.get("to") or "").strip()
            subj = str(details.get("subject") or "").strip()
            past = {"gmail_send": "Sent email", "gmail_reply": "Sent reply", "gmail_forward": "Forwarded email"}[kind]
            summary = f"{past} to {to}" if to else past
            if subj and len(summary) + len(subj) + 3 <= 200:
                summary = f"{summary} — {subj}"
            resume_prompt = (
                f"The owner approved and Google completed: {summary}"
                + (f" (from {acct_email})" if acct_email else "")
                + ". Confirm concisely to the owner without proposing it again."
            )
        elif kind == "calendar_rsvp":
            ev = str(details.get("event_summary") or "calendar event").strip()
            resp_raw = str(details.get("response") or "").strip().lower()
            resp_lbl = _RSVP_LABELS.get(resp_raw, resp_raw or "updated")
            summary = f"Sent RSVP ({resp_lbl}): {ev}"[:240]
            resume_prompt = (
                f"The owner approved and Google updated the calendar RSVP ({resp_raw or resp_lbl}) "
                f"for \"{ev}\"{acct_suffix}. Confirm concisely to the owner without proposing it again."
            )
        elif kind == "calendar_invite":
            ev = str(details.get("summary") or "calendar event").strip()
            attendees = details.get("attendees") if isinstance(details.get("attendees"), list) else []
            guests = ", ".join(str(x).strip() for x in attendees if str(x).strip())
            summary = f"Sent calendar invite: {ev}"[:240]
            resume_prompt = (
                f"The owner approved and Google sent the calendar invite \"{ev}\""
                + (f" from {acct_email}" if acct_email else "")
                + (f" to {guests}" if guests else "")
                + ". Confirm concisely to the owner without proposing it again."
            )
        elif kind == "drive_share":
            fname = str(details.get("file_name") or "Drive file").strip()
            target_email = str(details.get("email") or "").strip()
            role = str(details.get("role") or "reader").strip()
            summary = f"Shared \"{fname}\" with {target_email}"[:240] if target_email else f"Shared \"{fname}\""[:240]
            resume_prompt = (
                f"The owner approved and Google shared Drive file \"{fname}\" with {target_email} "
                f"as {role}"
                + (f" from {acct_email}" if acct_email else "")
                + ". Confirm concisely to the owner without proposing it again."
            )
        else:
            summary = f"Approved · {plain_sum}"[:240]
            resume_prompt = (
                f"The owner approved and Google completed: {plain_sum}{acct_suffix}. "
                "Confirm concisely to the owner without proposing it again."
            )
        return {
            "status": "answered",
            "kind": "approved",
            "summary": summary,
            "resume_prompt": resume_prompt,
        }

    # action_declined
    summary = f"Declined · {plain_sum}"[:240]
    resume_prompt = (
        f"The owner declined {plain_sum}{acct_suffix}. "
        "Acknowledge briefly and do not retry or re-propose it."
    )
    return {
        "status": "answered",
        "kind": "declined",
        "summary": summary,
        "resume_prompt": resume_prompt,
    }


def _default_cards_http(
    method: str,
    url: str,
    payload: dict[str, Any] | None,
    timeout_s: float = 8.0,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read(256 * 1024).decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except ValueError:
            body = {"error": raw[:200]}
        return exc.code, body


class LoamCardsClient:
    """Thin loopback client for `$LOAM_PLUGIN_CARDS_URL` (token-free, plugin-scoped)."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        http_fn: Callable[[str, str, dict[str, Any] | None, float], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        raw = base_url if base_url is not None else (os.environ.get("LOAM_PLUGIN_CARDS_URL") or "")
        self.base_url = raw.strip().rstrip("/")
        self._http = http_fn or _default_cards_http

    @property
    def enabled(self) -> bool:
        return bool(self.base_url)

    def create_or_update(
        self,
        rec: dict[str, Any],
        *,
        thread_id: str | None = None,
        persona: str | None = None,
        ttl_seconds: int = 86400,
        notify: bool = True,
    ) -> dict[str, Any] | None:
        """Create or dedupe-update a pending card in Loam; returns the public card dict or None."""
        if not self.enabled:
            return None
        action_id = str(rec.get("id") or "").strip()
        if not action_id:
            return None
        rendered = build_action_card(rec)
        clean_tid = (thread_id or "").strip() or None
        clean_persona = normalize_persona_slug(persona or rec.get("requested_by"))
        body: dict[str, Any] = {
            "external_id": f"google:{action_id}",
            "title": rendered["title"],
            "kicker": rendered["kicker"],
            "html": rendered["html"],
            "send": [],
            "settings_path": "/plugins/google",
            "ttl_seconds": max(60, int(ttl_seconds)),
            "notify": bool(notify),
        }
        if clean_tid:
            body["thread_id"] = clean_tid
            resume_cfg: dict[str, Any] = {
                "post_receipt": True,
                "wake": True,
                "on_statuses": ["answered"],
            }
            if clean_persona:
                resume_cfg["persona"] = clean_persona
            body["resume"] = resume_cfg
        if clean_persona:
            body["persona"] = clean_persona

        try:
            code, resp = self._http("POST", self.base_url, body, 8.0)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None
        if code in (200, 201) and isinstance(resp, dict) and isinstance(resp.get("card"), dict):
            return resp["card"]
        return None

    def update_card(
        self,
        card_id: str,
        rec: dict[str, Any],
        *,
        ttl_seconds: int = 86400,
    ) -> dict[str, Any] | None:
        """Refresh an existing pending card's HTML/title/TTL in place (e.g. after expired requestState)."""
        if not self.enabled or not card_id:
            return None
        rendered = build_action_card(rec)
        body = {
            "title": rendered["title"],
            "kicker": rendered["kicker"],
            "html": rendered["html"],
            "send": [],
            "ttl_seconds": max(60, int(ttl_seconds)),
        }
        url = f"{self.base_url}/{urllib.parse.quote(card_id, safe='')}"
        try:
            code, resp = self._http("PATCH", url, body, 8.0)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None
        if code == 200 and isinstance(resp, dict) and isinstance(resp.get("card"), dict):
            return resp["card"]
        return None

    def resolve_card(
        self,
        card_id: str,
        *,
        status: str = "answered",
        summary: str = "",
        kind: str = "resolve",
        post_receipt: bool = False,
        wake: bool = False,
        persona: str | None = None,
        resume_prompt: str = "",
    ) -> dict[str, Any] | None:
        """Atomically resolve a Loam card; returns `{'ok', 'card', 'woke', 'already_resolved'}` or None."""
        if not self.enabled or not card_id:
            return None
        clean_persona = normalize_persona_slug(persona)
        body: dict[str, Any] = {
            "status": status,
            "summary": summary[:300],
            "kind": kind[:40],
            "post_receipt": bool(post_receipt),
            "wake": bool(wake),
        }
        if clean_persona:
            body["persona"] = clean_persona
        if resume_prompt:
            body["resume_prompt"] = resume_prompt[:4000]
        url = f"{self.base_url}/{urllib.parse.quote(card_id, safe='')}/resolve"
        try:
            code, resp = self._http("POST", url, body, 8.0)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None
        if code == 200 and isinstance(resp, dict):
            return {
                "ok": True,
                "already_resolved": False,
                "card": resp.get("card"),
                "woke": bool(resp.get("woke")),
                "message": resp.get("message"),
            }
        if code == 409:
            existing = self.get_card(card_id)
            return {
                "ok": True,
                "already_resolved": True,
                "card": existing,
                "woke": False,
            }
        return None

    def get_card(self, card_id: str) -> dict[str, Any] | None:
        if not self.enabled or not card_id:
            return None
        url = f"{self.base_url}/{urllib.parse.quote(card_id, safe='')}"
        try:
            code, resp = self._http("GET", url, None, 6.0)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None
        if code == 200 and isinstance(resp, dict) and isinstance(resp.get("card"), dict):
            return resp["card"]
        return None

    def delete_card(self, card_id: str) -> bool:
        """Delete a pending card during lifecycle cleanup (cancel, retire, full-access, disconnect)."""
        if not self.enabled or not card_id:
            return False
        url = f"{self.base_url}/{urllib.parse.quote(card_id, safe='')}"
        try:
            code, _ = self._http("DELETE", url, None, 6.0)
            if code in (200, 204, 404):
                return True
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return False
        # Fallback: resolve as cancelled without receipt or wake.
        res = self.resolve_card(card_id, status="cancelled", post_receipt=False, wake=False)
        return bool(res)
