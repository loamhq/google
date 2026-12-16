#!/usr/bin/env python3
"""Thin CLI fallback for calling the local `google` plugin server on loopback.

Usage:
    python3 tools/google_cli.py status
    python3 tools/google_cli.py tools
    python3 tools/google_cli.py call gmail_search_threads --json '{"query": "in:inbox", "max_results": 5}'
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import google_mcp  # noqa: E402


def _resolve_url() -> str:
    env_url = (os.environ.get("LOAM_PLUGIN_URL") or "").strip().rstrip("/")
    if env_url:
        return env_url
    ports_path = Path.home() / ".local" / "state" / "loam" / "plugins" / "ports.json"
    try:
        doc = json.loads(ports_path.read_text(encoding="utf-8"))
        port = (doc.get("ports") or {}).get("google")
        if port:
            return f"http://127.0.0.1:{int(port)}"
    except (OSError, ValueError):
        pass
    return "http://127.0.0.1:9210"


def main() -> int:
    parser = argparse.ArgumentParser(prog="google_cli", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("tools")
    p_call = sub.add_parser("call")
    p_call.add_argument("tool")
    p_call.add_argument("--json", dest="json_args", default="{}")
    args = parser.parse_args()

    if args.cmd == "tools":
        print(json.dumps([t["name"] for t in google_mcp.TOOLS], indent=2))
        return 0

    base = _resolve_url()
    tool_name = "google_status" if args.cmd == "status" else args.tool
    payload = {} if args.cmd == "status" else json.loads(args.json_args)
    body = json.dumps({"tool": tool_name, "arguments": payload, "agent": os.environ.get("LOAM_AGENT") or "cli"}).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/mcp/call",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "X-Loam-Agent": os.environ.get("LOAM_AGENT") or "cli"},
    )
    try:
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            print(resp.read().decode("utf-8", errors="replace"))
            return 0
    except urllib.error.HTTPError as exc:
        print(exc.read().decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
