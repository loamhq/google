---
id: google
name: Google
version: 1.6.0
author: Loam HQ
api: 0
kind: [extension]
description: "Connect Gmail, Google Calendar, Google Drive, and Google Contacts for every agent on this Loam."
icon: assets/icon.svg
places: [settings.section]
server:
  run: python3 server/main.py
touches:
  network:
    - host: join.myloam.space
      why: "Hosted Loams only (when a box relay token is configured): relays OAuth sign-in and token refreshes without storing tokens on the relay, and reports numbers-only daily quota counts. Never contacted on self-hosted Loams."
    - host: accounts.google.com
      why: "Google OAuth sign-in consent screen"
    - host: oauth2.googleapis.com
      why: "Exchanges authorization codes and refreshes tokens in self-hosted mode, and revokes your Google token when you disconnect"
    - host: openidconnect.googleapis.com
      why: "Reads your connected Google account email and profile after sign-in"
    - host: gmailmcp.googleapis.com
      why: "Proxies Gmail MCP tools for reading, organizing, and drafting email"
    - host: calendarmcp.googleapis.com
      why: "Proxies Google Calendar MCP tools for reading, scheduling, and managing your own events"
    - host: drivemcp.googleapis.com
      why: "Proxies Google Drive MCP tools for searching, reading, creating, updating, copying, and trashing files"
    - host: people.googleapis.com
      why: "Proxies Google Contacts search via People MCP and contact list/create/update via People REST"
    - host: gmail.googleapis.com
      why: "Sends an email draft after your approval, removes companion drafts once a held send completes, is cancelled/dismissed, or expires, downloads attachments on MCP-authorized messages to private temporary storage, or cleans up temporary dry-run drafts, labels, and filters created during full-access setup"
    - host: www.googleapis.com
      why: "Applies Drive file sharing permissions after your approval, or cleans up temporary dry-run Calendar events and Drive files created during full-access setup"
  record: none
  memory: none
  server: true
contributes:
  plugin.service:
    - interface: google.workspace
      version: 1
      mount: /service
  agent.tool:
    - name: google
      run: python3 tools/google_mcp.py
      lanes: [persona, engineer]
  agent.prompt:
    - lanes: [persona, engineer]
      file: prompt.md
---

Connect one or more Google accounts in **Settings › Connections › Google** so every agent on your Loam (Claude Code, Codex, Antigravity, OpenCode, and engineers) can work with Gmail, Calendar, Drive, and Contacts.

## What you can do

- **Self-hosted or hosted sign-in.** On a self-hosted Loam, paste or upload your own Google Cloud OAuth 2.0 Web application client JSON in **Settings › Connections › Google** (with step-by-step instructions and your box's redirect URI right on the page). On hosted Loams, sign-in is preconfigured through the hosted relay with no client secret on your box.
- **Multiple accounts.** Connect personal and work Google accounts, pick which account is the default for agents, and reconnect or disconnect any account individually. Every agent tool accepts an optional `account` email and uses your default account when omitted.
- **Inline thread approvals & Settings sync.** Whenever Google asks to confirm a tool call (`needs_confirmation: true`) or an agent queues a speaking-for-owner action (sending email, RSVPing, inviting external guests, or sharing a Drive file), Loam shows a one-tap approval card inline in the active thread and syncs it with **Settings › Notifications** and **Settings › Connections › Google** via Loam's loopback cards endpoint (`$LOAM_PLUGIN_CARDS_URL`). Answering in either place clears both and resumes the agent.
- **One-step full access.** After connecting an account (and from any account card via **Give full access**), Loam previews Google's own prompts across Gmail, Calendar, Drive, and Contacts so a single tap grants persistent `Always allow this tool` access for prompting read and owner-safe write tools (never speaking-for-you tools, and never without your tap), logging granted tools privately (`access_grants.json`, `0600`).
- **Drafts and held actions for anything that speaks for you.** Agents can search, read, label, archive, trash/untrash, filter, and draft email; read and manage your own calendar events; search, read, create, update, copy, and trash Drive files; and search, create, or update Contacts. Agents **never** send, reply to, or forward email, accept/decline calendar invites, email external calendar invitations, or share Drive files on their own — they save a Gmail draft or raise an approval card naming which account it would act as.
- **Tokens stay private on this server.** Your Google OAuth client JSON (`direct_client.json`), access and refresh tokens (`tokens.json`), pending approvals (`pending_actions.json`), access grant logs (`access_grants.json`), and daily counts (`quota.json`) live strictly in this plugin's `0600` private folder (`$LOAM_PLUGIN_PRIVATE`), never in the vault and never shown to any agent.
- **Disconnect cleanly.** Disconnecting an account revokes only that account's token at Google and deletes it from this server. If it was the default, the next account takes over automatically.

---

## Technical details

The plugin server runs on loopback behind Loam's plugin gateway at `/x/google/` (and on `LOAM_PLUGIN_URL` for `tools/google_mcp.py`), and exposes a strictly read-only loopback `google.workspace` v1 service at `/service` for peer Loam apps such as People. It proxies Google's official Workspace MCP servers (`gmailmcp.googleapis.com/mcp/v1`, `calendarmcp.googleapis.com/mcp/v1`, `drivemcp.googleapis.com/mcp/v1`, `people.googleapis.com/mcp/v1`) over Streamable HTTP using MCP protocol `2026-07-28` with stateless form elicitation (`input_required` / `requestState` / `inputResponses`), and uses People REST for contact list/create/update. Downloaded Gmail attachments (`gmail_get_attachment`) are written with `0600` permissions into a private `0700` temporary directory outside the vault (`$TMPDIR/loam-google-attachments-<uid>`) and auto-pruned after 24 hours. Nothing is copied into the vault automatically. On hosted Loams where a box relay token is configured, numbers-only daily request counts per product are reported to `join.myloam.space`; on self-hosted Loams, `join.myloam.space` is never contacted.
