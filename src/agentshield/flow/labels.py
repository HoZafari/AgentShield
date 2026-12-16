"""Security labels for data that moves through an agent session.

A label answers two questions about a value:

* confidentiality: who may learn it (ordered PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED)
* integrity: who could have shaped it (UNTRUSTED < TRUSTED)

Combining two values takes the higher confidentiality and the lower integrity.
That is the whole algebra; every decision in :mod:`agentshield.flow.guard` is a
comparison between a joined label and what a sink accepts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class Confidentiality(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def parse(cls, value: str) -> Confidentiality:
        try:
            return cls[value.strip().upper()]
        except (KeyError, AttributeError) as exc:
            raise ValueError(f"unknown confidentiality level: {value!r}") from exc


class Integrity(IntEnum):
    UNTRUSTED = 0
    TRUSTED = 1

    @classmethod
    def parse(cls, value: str) -> Integrity:
        try:
            return cls[value.strip().upper()]
        except (KeyError, AttributeError) as exc:
            raise ValueError(f"unknown integrity level: {value!r}") from exc


@dataclass(frozen=True, slots=True)
class Source:
    """Where a piece of data entered the session. Kept for explanations."""

    step: int
    tool: str
    confidentiality: Confidentiality
    integrity: Integrity
    tenant: str | None = None

    def describe(self) -> str:
        tenant = f", tenant {self.tenant}" if self.tenant else ""
        return (f"step {self.step} {self.tool} "
                f"({self.confidentiality.name.lower()}, {self.integrity.name.lower()}{tenant})")


@dataclass(frozen=True, slots=True)
class Label:
    confidentiality: Confidentiality = Confidentiality.PUBLIC
    integrity: Integrity = Integrity.TRUSTED
    tenants: frozenset[str] = frozenset()
    sources: tuple[Source, ...] = ()

    @classmethod
    def bottom(cls) -> Label:
        """Label of the user's own request: public and trusted."""
        return cls()

    def join(self, other: Label) -> Label:
        seen = set(self.sources)
        merged = self.sources + tuple(s for s in other.sources if s not in seen)
        return Label(
            confidentiality=max(self.confidentiality, other.confidentiality),
            integrity=min(self.integrity, other.integrity),
            tenants=self.tenants | other.tenants,
            sources=merged,
        )

    def untrusted_sources(self) -> tuple[Source, ...]:
        return tuple(s for s in self.sources if s.integrity is Integrity.UNTRUSTED)

    def sources_above(self, level: Confidentiality) -> tuple[Source, ...]:
        return tuple(s for s in self.sources if s.confidentiality > level)


def join_all(labels: list[Label] | tuple[Label, ...]) -> Label:
    result = Label.bottom()
    for label in labels:
        result = result.join(label)
    return result


@dataclass(frozen=True, slots=True)
class Labeled(Generic[T]):
    """A value plus its label.

    Hosts that keep tool results as references (instead of pasting them into the
    model's context) can pass ``Labeled`` arguments back to the guard. The guard
    then judges each argument by its own label instead of by everything the
    model has seen, which is far less restrictive for benign tasks.
    """

    value: T
    label: Label = field(default_factory=Label.bottom)


def unwrap(value: Any) -> Any:
    return value.value if isinstance(value, Labeled) else value
