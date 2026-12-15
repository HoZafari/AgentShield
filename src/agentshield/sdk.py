"""Strict proposal boundary. Model output never supplies identity or authority."""
from dataclasses import dataclass
import json
from typing import Callable

@dataclass(frozen=True)
class Proposal:
    tool: str
    action: str
    resource: str
    payload: bytes

def parse_proposal(raw: bytes) -> Proposal:
    if type(raw) is not bytes or len(raw) > 65536:
        raise ValueError("invalid proposal size")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    def reject_constant(value):
        raise ValueError("nonfinite JSON")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                         parse_constant=reject_constant)
        if type(obj) is not dict or set(obj) != {"tool", "action", "resource", "payload"}:
            raise ValueError("unexpected proposal fields")
        for field in ("tool", "action", "resource"):
            value = obj[field]
            if type(value) is not str or not 1 <= len(value) <= 256 or not value.isascii() or any(
                not (c.isalnum() or c in "._:/-") for c in value
            ):
                raise ValueError("invalid operation identifier")
        payload = json.dumps(obj["payload"], sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii")
        if len(payload) > 65536:
            raise ValueError("payload too large")
        return Proposal(obj["tool"], obj["action"], obj["resource"], payload)
    except (UnicodeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid proposal") from exc

class SecureAdapter:
    """Trusted application supplies an authorizer and executor, never the model.

    The authorizer must bind the exact proposal and authenticated context.
    The executor must independently verify and consume the resulting proof.
    No fallback or automatic retry is performed.
    """
    def __init__(self, authorize: Callable, execute: Callable):
        self._authorize = authorize
        self._execute = execute

    def invoke(self, raw: bytes):
        proposal = parse_proposal(raw)
        grant = self._authorize(proposal)
        if type(grant) is not str or not grant:
            raise PermissionError("authorization denied")
        return self._execute(grant, proposal)
