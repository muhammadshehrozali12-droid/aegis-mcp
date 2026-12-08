import json
from aegis_mcp.core.audit import AuditLogger


def test_audit_logger_records_and_formats_jsonl():
    logger = AuditLogger()
    ev = logger.record(
        session_id="sess-9",
        tool_name="read_file",
        action="file_read",
        allowed=True,
        reason="ALLOWED",
    )
    assert ev.session_id == "sess-9"
    assert len(logger.events) == 1

    lines = logger.to_jsonl().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["tool_name"] == "read_file"
    assert parsed["allowed"] is True
