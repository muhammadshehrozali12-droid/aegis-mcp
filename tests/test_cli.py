from __future__ import annotations

import json
from pathlib import Path

from aegis_mcp.cli import main


def test_cli_inspect_arg_blocks_dangerous_and_allows_safe(capsys):
    code_bad = main(["inspect-arg", "--action", "shell_exec", "rm -rf /tmp/x"])
    out_bad = json.loads(capsys.readouterr().out.strip())
    assert code_bad == 1
    assert out_bad["safe"] is False

    code_ok = main(["inspect-arg", "safe_note_123"])
    out_ok = json.loads(capsys.readouterr().out.strip())
    assert code_ok == 0
    assert out_ok["safe"] is True
    assert out_ok["reason"] == "CLEAN_ARGS"


def test_cli_verify_audit_counts_events(tmp_path: Path, capsys):
    log_file = tmp_path / "audit.jsonl"
    log_file.write_text(
        json.dumps({"tool_name": "read_note", "allowed": True, "reason": "ALLOWED"}) + "\n"
        + json.dumps({"tool_name": "run_cmd", "allowed": False, "reason": "DANGEROUS_SHELL_PATTERN:rm -rf"}) + "\n",
        encoding="utf-8",
    )

    code = main(["verify-audit", str(log_file)])
    out = json.loads(capsys.readouterr().out.strip())
    assert code == 0
    assert out["ok"] is True
    assert out["total_events"] == 2
    assert out["allowed"] == 1
    assert out["blocked"] == 1
