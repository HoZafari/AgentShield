"""The AgentShield control catalog and its mapping to the OWASP LLM Top 10.

A compliance or assurance reviewer asks a specific question: which risks does
this tool actually address, and with what control? This module answers it from
one machine-readable source (``controls.json``) rather than prose, so the
coverage table cannot drift from the code that claims it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path

_DATA = Path(__file__).resolve().parent / "controls.json"


@dataclass(frozen=True)
class Control:
    id: str
    name: str
    module: str
    kind: str          # preventive | detective
    summary: str
    owasp: tuple[str, ...]


@dataclass(frozen=True)
class Catalog:
    owasp: dict[str, str]              # id -> name, e.g. "LLM01" -> "Prompt Injection"
    controls: tuple[Control, ...]

    def control(self, control_id: str) -> Control | None:
        return next((c for c in self.controls if c.id == control_id), None)


@cache
def load_catalog() -> Catalog:
    raw = json.loads(_DATA.read_text(encoding="utf-8"))
    owasp = dict(raw["owasp_llm_top_10_2025"])
    controls = tuple(
        Control(c["id"], c["name"], c["module"], c["kind"], c["summary"], tuple(c["owasp"]))
        for c in raw["controls"]
    )
    _validate(owasp, controls)
    return Catalog(owasp, controls)


def _validate(owasp: dict[str, str], controls: tuple[Control, ...]) -> None:
    if len({c.id for c in controls}) != len(controls):
        raise ValueError("duplicate control id in controls.json")
    for c in controls:
        if c.kind not in ("preventive", "detective"):
            raise ValueError(f"{c.id}: kind must be preventive or detective")
        if not c.owasp:
            raise ValueError(f"{c.id}: maps to no OWASP category")
        for item in c.owasp:
            if item not in owasp:
                raise ValueError(f"{c.id}: unknown OWASP id {item!r}")


def owasp_coverage() -> dict[str, list[Control]]:
    """Every OWASP LLM Top 10 id mapped to the controls that address it.

    Categories with no control map to an empty list, so a reader sees the gaps
    as plainly as the coverage.
    """
    catalog = load_catalog()
    coverage: dict[str, list[Control]] = {item: [] for item in catalog.owasp}
    for control in catalog.controls:
        for item in control.owasp:
            coverage[item].append(control)
    return coverage


def coverage_markdown() -> str:
    """The coverage as a markdown table: OWASP risk -> controls that address it."""
    catalog = load_catalog()
    coverage = owasp_coverage()
    lines = ["| OWASP LLM Top 10 (2025) | AgentShield controls |", "|---|---|"]
    for item, name in catalog.owasp.items():
        controls = coverage[item]
        cell = ", ".join(c.name for c in controls) if controls else "_not addressed_"
        lines.append(f"| {item} {name} | {cell} |")
    return "\n".join(lines)
