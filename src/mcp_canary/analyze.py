"""Simple analyzer for canary_events.jsonl."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

_SEVERITY_ORDER = ("info", "medium", "high", "critical")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean_term(value: Any) -> str:
    return _CTRL_RE.sub("", str(value))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-canary-analyze",
        description="Summarize MCP Canary JSONL event logs by session.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default="canary_events.jsonl",
        help="Path to canary_events.jsonl (default: canary_events.jsonl)",
    )
    args = parser.parse_args(argv)

    path = Path(args.path)
    if not path.exists():
        print(f"No log file at {path}", file=sys.stderr)
        return 1

    sessions: dict[str, list[dict[str, Any]]] = defaultdict(list)
    skipped = 0
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if not isinstance(ev, dict):
                skipped += 1
                continue
            sessions[_clean_term(ev.get("session", "unknown"))].append(ev)

    if skipped:
        print(f"Warning: skipped {skipped} malformed or non-object line(s).", file=sys.stderr)

    for sid, events in sessions.items():
        severities = [str(e.get("severity") or "info") for e in events]
        max_sev = max(
            severities,
            key=lambda s: _SEVERITY_ORDER.index(s) if s in _SEVERITY_ORDER else 0,
        )
        print(f"\nSession {sid} — {len(events)} events — max severity: {_clean_term(max_sev)}")
        for e in events:
            raw_flags = e.get("flags")
            if isinstance(raw_flags, list):
                flags = _clean_term(",".join(str(x) for x in raw_flags)) or "-"
            else:
                flags = "-"
            sev = _clean_term(e.get("severity") if e.get("severity") is not None else "?")
            tool = _clean_term(e.get("tool"))
            args_str = _clean_term(e.get("args", {}))
            print(f"  [{sev:8}] {flags:20} {tool} {args_str}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
