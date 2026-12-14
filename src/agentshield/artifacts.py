"""Verify exact immutable bytes against independently trusted SHA-256 pins."""
from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from types import MappingProxyType


class ArtifactPolicy:
    def __init__(self, pins: Mapping[str, str], max_bytes: int = 64 * 1024 * 1024):
        if type(max_bytes) is not int or not 1 <= max_bytes <= 1024 * 1024 * 1024:
            raise ValueError("invalid size limit")
        for name, digest in pins.items():
            if (type(name) is not str or not name or type(digest) is not str
                    or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
                raise ValueError("invalid trusted artifact pin")
        self._pins = MappingProxyType(dict(pins))
        self._max_bytes = max_bytes

    def verify(self, name: str, data: bytes) -> bytes:
        if type(data) is not bytes or len(data) > self._max_bytes:
            raise ValueError("immutable artifact exceeds input policy")
        expected = self._pins.get(name)
        if expected is None or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected):
            raise PermissionError("artifact not approved or changed")
        return data
