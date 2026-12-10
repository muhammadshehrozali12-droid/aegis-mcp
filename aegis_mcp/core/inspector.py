from __future__ import annotations

from dataclasses import dataclass
import base64
import re
from typing import Any
from urllib.parse import unquote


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
    _B64_RE = re.compile(r"[A-Za-z0-9+/=]{12,}")

    def _expanded_blob(self, arguments: dict[str, Any]) -> str:
        raw = repr(arguments)
        parts = [raw.lower(), unquote(raw).lower()]
        for match in self._B64_RE.findall(raw):
            try:
                decoded = base64.b64decode(match, validate=True).decode("utf-8", errors="ignore").lower()
                if decoded:
                    parts.append(decoded)
            except Exception:
                continue
        return "\n".join(parts)

    def inspect(self, action: str, arguments: dict[str, Any]) -> InspectionResult:
        blob = self._expanded_blob(arguments)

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
