from aegis_mcp.core.inspector import ArgumentInspector


def test_inspector_blocks_dangerous_shell_and_traversal():
    inspector = ArgumentInspector()

    bad_shell = inspector.inspect("shell_exec", {"cmd": "rm -rf /var/log"})
    assert bad_shell.safe is False
    assert bad_shell.reason.startswith("DANGEROUS_SHELL_PATTERN")

    bad_path = inspector.inspect("file_read", {"path": "../../etc/passwd"})
    assert bad_path.safe is False
    assert bad_path.reason == "PATH_TRAVERSAL_DETECTED"

    good_call = inspector.inspect("file_read", {"path": "/tmp/notes.txt"})
    assert good_call.safe is True
    assert good_call.reason == "CLEAN_ARGS"
