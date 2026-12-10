import json
from aegis_mcp.core.audit import AuditLogger


def test_audit_logger_records_and_formats_jsonl():
    logger = AuditLogger()
    ev = logger.record(
        session_id="sess-1",
        tool_name="read_file",
        action="file_read",
        allowed=True,
        reason="CLEAN_ARGS",
    )
    assert ev.session_id == "sess-1"
    assert len(logger.events) == 1
    lines = logger.to_jsonl().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["tool_name"] == "read_file"
    assert parsed["allowed"] is True


def test_audit_logger_persists_events_to_jsonl_file(tmp_path):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=log_file)
    logger.record(
        session_id="sess-2",
        tool_name="run_cmd",
        action="shell_exec",
        allowed=False,
        reason="DANGEROUS_SHELL_PATTERN:rm -rf",
    )
    assert log_file.exists()
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["session_id"] == "sess-2"
    assert parsed["allowed"] is False
