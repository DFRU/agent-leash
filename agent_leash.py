"""agent_leash: a minimal "mechanical leash" for tool-using AI agents.

Two ideas in about 150 lines:

1. Pre-action enforcement. Every tool call is checked against a pre-authorized
   scope *before* it runs. Anything outside the scope is blocked (fail-closed).
2. Tamper-evident evidence. Every attempted call -- allowed or blocked -- is
   written to an append-only log where each record carries the SHA3-256 hash of
   the previous record and an Ed25519 signature. Editing, deleting or
   reordering any record breaks verification at that exact point.

What this does NOT prove (see README "Threat model"): it cannot detect events a
compromised host never wrote, and a party holding the signing key can rewrite
the whole chain. External anchoring (e.g. RFC 3161 timestamps) narrows that gap.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

GENESIS = "0" * 64


def _canonical(obj: dict[str, Any]) -> bytes:
    """Deterministic JSON so the same record always hashes the same way."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _digest(body: dict[str, Any]) -> str:
    return hashlib.sha3_256(_canonical(body)).hexdigest()


class ScopeViolation(Exception):
    """Raised when an agent tries a tool call outside its pre-authorized scope."""


@dataclass
class Scope:
    """What an agent may do, decided before it acts.

    allowed_tools maps a tool name to an optional argument check. If the check
    returns False, the call is blocked even though the tool itself is allowed.
    """

    allowed_tools: dict[str, Callable[[dict[str, Any]], bool] | None] = field(
        default_factory=dict
    )

    def permits(self, tool: str, args: dict[str, Any]) -> tuple[bool, str]:
        if tool not in self.allowed_tools:
            return False, f"tool '{tool}' is not in the pre-authorized scope"
        check = self.allowed_tools[tool]
        if check is not None and not check(args):
            return False, f"arguments for '{tool}' fail the scope check"
        return True, "within scope"


class EvidenceLog:
    """Append-only, hash-chained, signed JSONL log."""

    def __init__(self, path: str | Path, key: Ed25519PrivateKey):
        self.path = Path(path)
        self.key = key
        self.prev = self._last_hash()

    def _last_hash(self) -> str:
        # Always read the chain head from disk, never from memory alone, so a
        # restarted process cannot fork the chain.
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS
        last = self.path.read_text().strip().splitlines()[-1]
        return json.loads(last)["hash"]

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        body = {"ts": time.time(), "prev": self._last_hash(), "event": event}
        h = _digest(body)
        sig = self.key.sign(bytes.fromhex(h)).hex()
        record = {**body, "hash": h, "sig": sig}
        with self.path.open("a") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        self.prev = h
        return record


def verify(path: str | Path, public_key: Ed25519PublicKey) -> tuple[bool, str]:
    """Check every link and signature. Returns (ok, message)."""
    prev = GENESIS
    lines = Path(path).read_text().strip().splitlines()
    for i, line in enumerate(lines, start=1):
        rec = json.loads(line)
        body = {k: rec[k] for k in ("ts", "prev", "event")}
        if rec["prev"] != prev:
            return False, f"record {i}: chain broken (prev hash does not match record {i - 1})"
        if _digest(body) != rec["hash"]:
            return False, f"record {i}: contents altered (hash mismatch)"
        try:
            public_key.verify(bytes.fromhex(rec["sig"]), bytes.fromhex(rec["hash"]))
        except InvalidSignature:
            return False, f"record {i}: signature invalid"
        prev = rec["hash"]
    return True, f"OK: {len(lines)} records verified"


class Leash:
    """Wraps tools: check scope first, log every attempt, then (maybe) run."""

    def __init__(self, scope: Scope, log: EvidenceLog, tools: dict[str, Callable[..., Any]]):
        self.scope, self.log, self.tools = scope, log, tools

    def call(self, tool: str, **args: Any) -> Any:
        allowed, reason = self.scope.permits(tool, args)
        self.log.append({"tool": tool, "args": args, "decision": "allow" if allowed else "block", "reason": reason})
        if not allowed:
            raise ScopeViolation(reason)
        return self.tools[tool](**args)
