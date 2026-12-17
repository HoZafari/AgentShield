"""Tool flow policy: what each tool returns and what each sink accepts.

Policies are plain TOML so they can be reviewed like any other config::

    tenant = "acme"

    [egress]
    internal_domains = ["acme.example"]

    [tools."crm.get_customer"]
    output = { confidentiality = "confidential", integrity = "trusted" }

    [tools."web.fetch"]
    output = { confidentiality = "public", integrity = "untrusted" }

    [tools."email.send"]
    sink = { kind = "egress", recipient_args = ["to", "cc"], impact = "high",
             max_external = "public", max_internal = "confidential" }

Tools that are not listed are denied.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from agentshield.flow.labels import Confidentiality, Integrity

SinkKind = Literal["egress", "mutation"]
Impact = Literal["low", "high"]


@dataclass(frozen=True, slots=True)
class OutputSpec:
    confidentiality: Confidentiality = Confidentiality.INTERNAL
    integrity: Integrity = Integrity.TRUSTED
    # Tenant that owns the returned data. None means the session tenant.
    tenant: str | None = None
    # When true, the labels of the call's arguments are joined into this output,
    # so a tool that transforms data cannot downgrade it below what it was given.
    # Set it on any tool that returns something derived from its inputs (a
    # summary, a translation, a reformat); leave it false for a pure source that
    # fetches fresh data. This closes the label-laundering gap (docs/POLICY_ATTACKS.md).
    preserve_inputs: bool = False


@dataclass(frozen=True, slots=True)
class SinkSpec:
    kind: SinkKind
    impact: Impact = "high"
    # Egress only: arguments that name where data goes (emails, URLs, hosts).
    recipient_args: tuple[str, ...] = ()
    max_external: Confidentiality = Confidentiality.PUBLIC
    max_internal: Confidentiality = Confidentiality.CONFIDENTIAL
    # If true, a confidentiality violation becomes an approval request instead
    # of a hard deny. Leave false for regulated data.
    approval_can_declassify: bool = False


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    output: OutputSpec | None = None
    sink: SinkSpec | None = None


@dataclass(frozen=True)
class FlowPolicy:
    tenant: str
    tools: dict[str, ToolSpec]
    internal_domains: frozenset[str] = field(default_factory=frozenset)
    version: str = "1"

    def tool(self, name: str) -> ToolSpec | None:
        return self.tools.get(name)

    def is_internal(self, recipient: str) -> bool:
        """True if an email address or URL points at an internal domain."""
        host = _host_of(recipient)
        if not host:
            return False
        return any(host == d or host.endswith("." + d) for d in self.internal_domains)

    @classmethod
    def from_toml(cls, source: str | Path) -> FlowPolicy:
        text = Path(source).read_text(encoding="utf-8") if isinstance(source, Path) else source
        return cls.from_dict(tomllib.loads(text))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FlowPolicy:
        tenant = data.get("tenant")
        if not isinstance(tenant, str) or not tenant:
            raise ValueError("policy needs a tenant")
        domains = data.get("egress", {}).get("internal_domains", [])
        if not isinstance(domains, list) or any(not isinstance(d, str) or not d for d in domains):
            raise ValueError("egress.internal_domains must be a list of domains")
        tools: dict[str, ToolSpec] = {}
        for name, raw in data.get("tools", {}).items():
            if not isinstance(raw, dict) or set(raw) - {"output", "sink"}:
                raise ValueError(f"tool {name}: only 'output' and 'sink' are allowed")
            tools[name] = ToolSpec(name, _output(name, raw.get("output")), _sink(name, raw.get("sink")))
        if not tools:
            raise ValueError("policy lists no tools")
        return cls(tenant=tenant, tools=tools,
                   internal_domains=frozenset(d.lower().strip(".") for d in domains),
                   version=str(data.get("version", "1")))


def _output(name: str, raw: Any) -> OutputSpec | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"confidentiality", "integrity", "tenant",
                                                "preserve_inputs"}:
        raise ValueError(f"tool {name}: invalid output spec")
    return OutputSpec(
        confidentiality=Confidentiality.parse(raw.get("confidentiality", "internal")),
        integrity=Integrity.parse(raw.get("integrity", "trusted")),
        tenant=raw.get("tenant"),
        preserve_inputs=bool(raw.get("preserve_inputs", False)),
    )


def _sink(name: str, raw: Any) -> SinkSpec | None:
    if raw is None:
        return None
    allowed = {"kind", "impact", "recipient_args", "max_external", "max_internal",
               "approval_can_declassify"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise ValueError(f"tool {name}: invalid sink spec")
    kind = raw.get("kind")
    if kind not in ("egress", "mutation"):
        raise ValueError(f"tool {name}: sink kind must be 'egress' or 'mutation'")
    impact = raw.get("impact", "high")
    if impact not in ("low", "high"):
        raise ValueError(f"tool {name}: impact must be 'low' or 'high'")
    recipients = tuple(raw.get("recipient_args", ()))
    if kind == "egress" and not recipients:
        raise ValueError(f"tool {name}: egress sinks must name their recipient_args")
    return SinkSpec(
        kind=kind, impact=impact, recipient_args=recipients,
        max_external=Confidentiality.parse(raw.get("max_external", "public")),
        max_internal=Confidentiality.parse(raw.get("max_internal", "confidential")),
        approval_can_declassify=bool(raw.get("approval_can_declassify", False)),
    )


_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*")
_LOCAL = re.compile(r"[a-z0-9._%+-]+")


def _host_of(recipient: str) -> str:
    """Host of one email address or http(s) URL, or "" if it is not exactly one of those.

    Anything ambiguous returns "", which callers treat as external. That includes
    lists, display names, schemeless URLs, credentials in URLs and non-ASCII hosts.
    """
    value = recipient.strip().lower()
    if not value or any(ch.isspace() or ch in "<>;,\"'\\" for ch in value):
        return ""
    if "://" in value:
        try:
            parts = urlsplit(value)
            host = parts.hostname or ""
        except ValueError:
            return ""
        if parts.scheme not in ("http", "https") or "@" in parts.netloc:
            return ""
    else:
        local, sep, host = value.partition("@")
        if not sep or not _LOCAL.fullmatch(local):
            return ""
    host = host.rstrip(".")
    return host if _HOST.fullmatch(host) else ""
