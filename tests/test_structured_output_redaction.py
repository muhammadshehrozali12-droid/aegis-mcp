from aegis_mcp.guard import AegisGuard


def test_structured_dict_and_list_secret_redaction(tmp_path):
    audit_file = tmp_path / "audit.jsonl"
    guard = AegisGuard(audit_log_path=audit_file)

    @guard.protect("read_config")
    def get_config() -> dict:
        return {
            "service": "billing",
            "token": "ghp_1234567890abcdefghijklmnopqrstuvwx",
            "nested": ["normal_value", "sk-proj-1234567890abcdefghijklmnop"],
        }

    result = get_config()

    assert result["service"] == "billing"
    assert "ghp_1234567890abcdefghijklmnopqrstuvwx" not in result["token"]
    assert "sk-proj-1234567890abcdefghijklmnop" not in result["nested"][1]
    assert audit_file.exists()
