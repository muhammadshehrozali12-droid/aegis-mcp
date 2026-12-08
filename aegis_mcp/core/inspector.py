from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class InspectionResult:
    safe: bool
    reason: str


class ArgumentInspector:
    """Inspects high-risk tool arguments for obvious dangerous patterns."""

    DANGEROUS_SHELL_TOKENS = (
        "rm -rf",
        "curl | sh",
        "wget | sh",
        "nc -e",
        ":(){ :|:& };:",
        "chmod 777 /",
    )
    TRAVERSAL_MARKERS = ("../", "..\\")

    def inspect(self, action: str, arguments: dict[str, Any]) -> InspectionResult:
        blob = repr(arguments).lower()

        if action == "shell_exec":
            for token in self.DANGEROUS_SHELL_TOKENS:
                if token in blob:
                    return InspectionResult(False, f"DANGEROUS_SHELL_PATTERN:{token}")

        if action in {"file_read", "file_write", "file_delete"}:
            for marker in self.TRAVERSAL_MARKERS:
                if marker in blob:
                    return InspectionResult(False, "PATH_TRAVERSAL_DETECTED")

        if action == "outbound_network":
            if "http://" in blob and "127.0.0.1" not in blob and "localhost" not in blob:
                return InspectionResult(False, "INSECURE_PLAINTEXT_HTTP")

        return InspectionResult(True, "CLEAN_ARGS")
