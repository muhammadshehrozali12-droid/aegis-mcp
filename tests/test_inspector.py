from aegis_mcp.core.inspector import ArgumentInspector
import base64


def test_inspector_blocks_dangerous_shell_and_traversal():
    inspector = ArgumentInspector()
    bad_shell = inspector.inspect("shell_exec", {"cmd": "rm -rf /tmp/test"})
    assert not bad_shell.safe
    assert bad_shell.reason.startswith("DANGEROUS_SHELL_PATTERN:")

    bad_path = inspector.inspect("file_read", {"path": "../../etc/passwd"})
    assert not bad_path.safe
    assert bad_path.reason == "PATH_TRAVERSAL_DETECTED"

    good_net = inspector.inspect("outbound_network", {"url": "https://example.com"})
    assert good_net.safe


def test_inspector_catches_encoded_dangerous_payloads():
    inspector = ArgumentInspector()
    encoded_cmd = base64.b64encode(b"rm -rf /var/log").decode("ascii")
    res = inspector.inspect("shell_exec", {"payload": encoded_cmd})
    assert not res.safe
    assert res.reason == "DANGEROUS_SHELL_PATTERN:rm -rf"
