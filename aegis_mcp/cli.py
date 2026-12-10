from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from aegis_mcp.core.inspector import ArgumentInspector


def _cmd_inspect_arg(value: str, action: str = "file_read") -> int:
    inspector = ArgumentInspector()
    res = inspector.inspect(action, {"input": value})
    ok = bool(res.safe)
    payload = {"safe": ok, "reason": res.reason, "action": action, "value": value}
    print(json.dumps(payload, ensure_ascii=True))
    return 0 if ok else 1


def _cmd_verify_audit(audit_file: str) -> int:
    path = Path(audit_file)
    if not path.exists():
        print(json.dumps({"ok": False, "error": "FILE_NOT_FOUND", "path": audit_file}))
        return 1

    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    allowed_count = 0
    blocked_count = 0

    for idx, line in enumerate(lines, start=1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            print(json.dumps({"ok": False, "error": f"INVALID_JSON_LINE:{idx}:{exc}"}))
            return 1
        if obj.get("allowed") is True:
            allowed_count += 1
        else:
            blocked_count += 1

    print(
        json.dumps(
            {
                "ok": True,
                "path": str(path),
                "total_events": len(lines),
                "allowed": allowed_count,
                "blocked": blocked_count,
            },
            ensure_ascii=True,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis-mcp", description="Aegis MCP security CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect-arg", help="Inspect an argument string for dangerous or encoded payloads")
    p_inspect.add_argument("value", help="Argument string to inspect")
    p_inspect.add_argument("--action", default="file_read", help="Tool action context (e.g. file_read, shell_exec, outbound_network)")

    p_audit = sub.add_parser("verify-audit", help="Verify and summarize a JSONL audit log file")
    p_audit.add_argument("file", help="Path to JSONL audit log file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "inspect-arg":
        return _cmd_inspect_arg(args.value, action=args.action)
    if args.command == "verify-audit":
        return _cmd_verify_audit(args.file)
    return 1


if __name__ == "__main__":
    sys.exit(main())
