from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_args_hash(tool_name: str, arguments: dict[str, Any]) -> str:
    canonical_payload = json.dumps(
        {"tool": tool_name, "arguments": arguments},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical_payload).hexdigest()


@dataclass(frozen=True)
class CapabilityToken:
    token_id: str
    session_id: str
    tool_name: str
    args_hash: str
    issued_at: float
    expires_at: float
    signature_b64: str

    def _signing_bytes(self) -> bytes:
        body = {
            "token_id": self.token_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "args_hash": self.args_hash,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


class CapabilityAuthority:
    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self._used_nonces: set[str] = set()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def issue_token(
        self,
        token_id: str,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        ttl_seconds: float = 5.0,
        now: float | None = None,
    ) -> CapabilityToken:
        issued = time.time() if now is None else now
        expires = issued + ttl_seconds
        args_hash = canonical_args_hash(tool_name, arguments)

        unsigned = CapabilityToken(
            token_id=token_id,
            session_id=session_id,
            tool_name=tool_name,
            args_hash=args_hash,
            issued_at=issued,
            expires_at=expires,
            signature_b64="",
        )
        sig = self._private_key.sign(unsigned._signing_bytes())
        return CapabilityToken(
            token_id=token_id,
            session_id=session_id,
            tool_name=tool_name,
            args_hash=args_hash,
            issued_at=issued,
            expires_at=expires,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )

    def verify_and_consume(
        self,
        token: CapabilityToken,
        expected_session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        now: float | None = None,
    ) -> tuple[bool, str]:
        current_time = time.time() if now is None else now

        if token.token_id in self._used_nonces:
            return False, "TOKEN_REPLAY_DETECTED"

        if current_time > token.expires_at:
            return False, "TOKEN_EXPIRED"

        if token.session_id != expected_session_id:
            return False, "SESSION_MISMATCH"

        if token.tool_name != tool_name:
            return False, "TOOL_MISMATCH"

        expected_hash = canonical_args_hash(tool_name, arguments)
        if token.args_hash != expected_hash:
            return False, "ARGUMENT_TAMPERING_DETECTED"

        try:
            sig_bytes = base64.b64decode(token.signature_b64.encode("ascii"))
            self._public_key.verify(sig_bytes, token._signing_bytes())
        except (InvalidSignature, ValueError):
            return False, "INVALID_SIGNATURE"

        self._used_nonces.add(token.token_id)
        return True, "VERIFIED"
