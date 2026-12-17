from __future__ import annotations
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import unquote, urlparse

SENSITIVE_FILE_PATTERNS = (
    r"(?:^|/)[.]env(?=$|[./-])",
    r"(?:^|/)[.]ssh(?=$|/)",
    r"(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)(?:[.]pub)?$",
    r"(?:^|/)(?:credentials|secrets?|service[-_]?account|kubeconfig)(?:[.](?:json|ya?ml|toml|ini|env))?$",
    r"[.]pem$",
    r"[.]key$",
)

DANGEROUS_COMMAND_PATTERNS = (
    r"\brm\s+-rf\s+/(?:\s|$|\*)",
    r"\bmkfs(?:[.]\w+)?\b",
    r"\bdd\s+if=/dev/(?:zero|random|urandom)\b",
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|python3?)\b",
    r"\bnc(?:at)?\s+[^\n]*-e\b",
    r"\bchmod\s+(?:-R\s+)?0?777\b",
    r"\b(?:drop\s+(?:table|database)|truncate\s+table)\b",
)

SECRET_TOKEN_PATTERNS = (
    r"sk-[A-Za-z0-9_-]{16,}",
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{20,}",
    r"AIza[0-9A-Za-z_-]{20,}",
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
)

@dataclass(frozen=True)
class PolicyProfile:
    name: str
    block_private_and_loopback_hosts: bool = True
    block_sensitive_files: bool = True
    block_dangerous_commands: bool = True
    redact_secrets_in_output: bool = True
    allow_outbound_network: bool = True
    allow_file_write: bool = True
    allow_shell_exec: bool = False

PROFILES: dict[str, PolicyProfile] = {
    "strict": PolicyProfile(name="strict", allow_outbound_network=False, allow_file_write=False, allow_shell_exec=False),
    "balanced": PolicyProfile(name="balanced", allow_outbound_network=True, allow_file_write=True, allow_shell_exec=False),
    "read_only": PolicyProfile(name="read_only", allow_outbound_network=False, allow_file_write=False, allow_shell_exec=False),
}

def get_profile(name: str = "balanced") -> PolicyProfile:
    key = name.strip().lower()
    if key not in PROFILES:
        raise ValueError(f"Unknown policy profile: {name}")
    return PROFILES[key]

def _is_blocked_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]")
    if not cleaned:
        return False
    if cleaned in {"localhost", "metadata.google.internal"}:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified
    except ValueError:
        return False

def evaluate_rule_violations(action: str, payload: str, profile_name: str = "balanced") -> list[str]:
    profile = get_profile(profile_name)
    violations: list[str] = []
    decoded = unquote(payload)
    for text in (payload, decoded):
        if action == "shell_exec" and not profile.allow_shell_exec:
            violations.append("shell_exec is disabled under profile")
        if action == "file_write" and not profile.allow_file_write:
            violations.append("file_write is disabled under profile")
        if action == "outbound_network" and not profile.allow_outbound_network:
            violations.append("outbound_network is disabled under profile")
        if profile.block_sensitive_files:
            if ".." in text.replace("\\\\", "/").split("/"):
                violations.append("path traversal detected")
            for pat in SENSITIVE_FILE_PATTERNS:
                if re.search(pat, text, flags=re.IGNORECASE):
                    violations.append("sensitive file access attempt")
                    break
        if profile.block_dangerous_commands:
            for pat in DANGEROUS_COMMAND_PATTERNS:
                if re.search(pat, text, flags=re.IGNORECASE):
                    violations.append("dangerous command or query pattern detected")
                    break
        if profile.block_private_and_loopback_hosts:
            for match in re.findall(r"https?://[^\s\"<>]+", text, flags=re.IGNORECASE):
                parsed = urlparse(match)
                if parsed.hostname and _is_blocked_host(parsed.hostname):
                    violations.append("blocked internal, loopback, or metadata target")
                    break
    return list(dict.fromkeys(violations))

def sanitize_output_text(text: str, profile_name: str = "balanced") -> tuple[str, list[str]]:
    profile = get_profile(profile_name)
    findings: list[str] = []
    sanitized = text
    for pat in SECRET_TOKEN_PATTERNS:
        if re.search(pat, sanitized):
            findings.append(pat)
            if profile.redact_secrets_in_output:
                sanitized = re.sub(pat, "[REDACTED_SECRET]", sanitized)
    return sanitized, findings


def normalize_profile(profile: str | None) -> str:
    if not profile:
        return "balanced"
    cleaned = str(profile).strip().lower().replace("-", "_")
    if cleaned in {"strict", "balanced", "read_only"}:
        return cleaned
    return "balanced"


def redact_secrets(text: str, profile_name: str = "balanced") -> str:
    if not text:
        return text
    if "sanitize_output_text" in globals():
        cleaned, _ = sanitize_output_text(text, profile_name=profile_name)
        return cleaned
    return text
