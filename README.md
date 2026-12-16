# Google for Loam

Connect Gmail, Google Calendar, Google Drive, and Google Contacts in **Settings › Connections › Google** so every agent on your Loam (Claude Code, Codex, Antigravity, OpenCode, and engineers) can work with your Google accounts.

## Features

- **Multiple Google accounts:** Connect personal and work accounts, choose a default account for agents, and reconnect or disconnect any account individually. Every tool accepts an optional `account` email.
- **Google Workspace MCP proxy:** Proxies Google's official Workspace MCP servers (`gmailmcp`, `calendarmcp`, `drivemcp`, and `people`) over Streamable HTTP using MCP protocol `2026-07-28` with stateless form elicitation, plus People REST for contact create/update, Gmail REST for approved draft sends, companion draft cleanup, and MCP-authorized attachment downloads, and Drive REST for approved file sharing.
- **Speaking for you waits for your yes:** Direct send, reply, forward, RSVP, external calendar invite, and Drive share actions are blocked for agent calls. Agents leave a Gmail draft or queue a held approval card (`gmail_propose_send`, `calendar_propose_rsvp`, `calendar_propose_invite`, `drive_propose_share`).
- **Inline thread approvals & Settings sync:** Confirmation prompts and held actions appear inline in the active thread and stay synced with **Settings › Notifications** and **Settings › Connections › Google** via Loam's token-free loopback cards endpoint (`$LOAM_PLUGIN_CARDS_URL`). Answering in either place clears both and resumes the agent.
- **One-step full access:** After connecting an account (or via **Give full access** on any account card), preview Google's own confirmation prompts across Gmail, Calendar, Drive, and Contacts and grant persistent `Always allow this tool` choices in one tap.
- **Calendar DLP recovery & Gmail search hydration:** Automatically bisects Calendar windows if a DLP/grounding-restricted event blocks a range, hydrates Gmail search results with real thread counts and latest message details, translates Unix epoch and ISO-8601 Gmail date filters, and saves attachments to a private temporary folder outside the vault.
- **Read-only peer service (`google.workspace` v1):** Exposes `/service/status` and `/service/call` strictly on loopback for peer Loam plugins such as People.

## Self-hosted setup (bring your own Google Cloud app)

On a self-hosted Loam with no hosted relay token, **Settings › Connections › Google** walks you through connecting your own Google Cloud OAuth 2.0 Web client (and any agent on your Loam can guide you through it):

1. Create a project in [Google Cloud Console](https://console.cloud.google.com/).
2. Enable the four APIs and their MCP endpoints:
   - **Gmail:** `gmail.googleapis.com` and `gmailmcp.googleapis.com`
   - **Calendar:** `calendar-json.googleapis.com` and `calendarmcp.googleapis.com`
   - **Drive:** `drive.googleapis.com` and `drivemcp.googleapis.com`
   - **People:** `people.googleapis.com`
3. In **Google Auth Platform › Audience**, set up the consent screen (**External**) and add your Google account under Test users (or publish in production).
4. In **Google Auth Platform › Clients**, create an OAuth 2.0 **Web application** client, tick **Use this client for an AI-powered agent**, and add the authorized redirect URI shown on your Google settings page:
   `https://<your-loam-domain>/x/google/oauth/callback`
5. Download the OAuth client JSON and paste or upload it in **Settings › Connections › Google**.

Once saved, click **Connect Google** to sign in. You can replace or remove the saved client JSON any time from the **Your Google Cloud app** disclosure on the same page.

## Hosted Loams

On hosted Loams, provisioning configures a per-box relay token (`box.token`) and relay URL (`relay.json`) in the plugin's private state folder so sign-in and token refresh work immediately through the stateless relay on `join.myloam.space` without placing Loam's OAuth client secret on your server. The relay stores zero tokens and zero mail; only numbers-only daily API request counts per product are reported there.

On self-hosted Loams without a box relay token, `join.myloam.space` is never contacted.

## Privacy and storage

- All credentials and plugin state live strictly in `$LOAM_PLUGIN_PRIVATE` (`0700` directory, `0600` files): `direct_client.json` (self-hosted OAuth client), `tokens.json` (OAuth tokens keyed by Google `sub`), `pending_oauth.json`, `pending_actions.json`, `access_grants.json`, and `quota.json`. Nothing is written to your vault automatically.
- OAuth client `auth_uri` and `token_uri` are strictly pinned to `accounts.google.com` and `oauth2.googleapis.com`.
- `gmail_get_attachment` writes downloaded attachments (`0600`) to a private `0700` temporary folder outside the vault (`$TMPDIR/loam-google-attachments-<uid>`) and prunes files after 24 hours.
- Settings links to `console.cloud.google.com` and `console.developers.google.com` only open in your browser when you click them; the plugin server does not contact those hosts.

## Development and tests

Python 3.11+ standard library only (no third-party Python packages).

```bash
python3 -m unittest discover -s tests -v
node --check page/main.js
node --test tests/js/google_page.test.mjs
```
