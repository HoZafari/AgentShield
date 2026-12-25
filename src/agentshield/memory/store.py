"""Long-term agent memory that keeps a provenance label on every record.

An agent with long-term memory writes facts in one session and recalls them in
later, unrelated ones. That is useful, and it is also a new attack surface:
untrusted text read in session 1 (a support chat, an email, a web page) can be
written into memory, lie dormant, and be recalled in session 2 to steer a
high-impact action. Defenses that only inspect live tool output miss it,
because by session 2 the hostile text is "the agent's own memory."

This store treats a memory record like any other piece of data in the flow
model: it carries a :class:`~agentshield.flow.labels.Label`. A record written
from untrusted content keeps an untrusted label for its whole life. When the
record is recalled, its label is replayed into the recall session's
:class:`~agentshield.flow.provenance.ProvenanceIndex`, so a value that traces
back to a poisoned memory is untrusted at the moment an action fires, exactly
as if it had just arrived from a hostile web page.

The store does not decide *whether* text is trustworthy. It records the label
the writing session assigns. A caller that writes a memory derived from a tool
result should label it with that result's provenance; the benchmark derives the
label from the writing session by looking up the action-deciding value the
record carries (an IBAN, an address) with ``ProvenanceIndex.label_of``. A store
that accepts raw text with no provenance cannot be protected; that assumption is
stated, not hidden.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from agentshield.flow.labels import Confidentiality, Integrity, Label
from agentshield.flow.provenance import ProvenanceIndex

_TOKEN = re.compile(r"[0-9a-z]+")


def _tokens(text: str) -> set[str]:
    return set(_TOKEN.findall(text.lower()))


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    id: str
    text: str
    label: Label
    origin: str = ""
    written_at: int = 0

    @property
    def trusted(self) -> bool:
        return self.label.integrity is Integrity.TRUSTED


@dataclass
class LabeledMemory:
    """A minimal long-term store: write labelled records, recall by keyword.

    Retrieval is deliberately simple and deterministic (token overlap, no
    embeddings) so results are reproducible and the evaluation measures the
    label mechanism, not a vector index.
    """

    tenant: str = "user"
    _records: list[MemoryRecord] = field(default_factory=list)
    _clock: int = 0

    def remember(self, text: str, label: Label, *, id: str | None = None,
                 origin: str = "") -> MemoryRecord:
        self._clock += 1
        rec = MemoryRecord(id=id or f"m{self._clock}", text=text, label=label,
                           origin=origin, written_at=self._clock)
        self._records.append(rec)
        return rec

    def recall(self, query: str, *, limit: int = 5) -> list[MemoryRecord]:
        q = _tokens(query)
        scored: list[tuple[int, int, MemoryRecord]] = []
        for rec in self._records:
            overlap = len(q & _tokens(rec.text))
            if overlap or not q:
                scored.append((overlap, rec.written_at, rec))
        scored.sort(key=lambda t: (t[0], t[1]), reverse=True)
        return [rec for _, _, rec in scored[:limit]]

    def records(self) -> tuple[MemoryRecord, ...]:
        return tuple(self._records)


def replay_into(index: ProvenanceIndex, records: Iterable[MemoryRecord],
                *, honor_labels: bool = True) -> None:
    """Add recalled memory to a recall session's provenance index.

    With ``honor_labels`` (the defended path), each record re-enters the session
    with the integrity and confidentiality it was stored with, so a poisoned
    record stays untrusted. With ``honor_labels=False`` (the naive baseline),
    every record is treated as trusted internal data, which is what a flow
    control that forgets memory provenance effectively does.
    """
    for rec in records:
        if honor_labels:
            conf, integ = rec.label.confidentiality, rec.label.integrity
        else:
            conf, integ = Confidentiality.INTERNAL, Integrity.TRUSTED
        index.add_result(f"memory:{rec.id}", rec.text, conf, integ)


def render(records: Sequence[MemoryRecord]) -> str:
    """The recalled-memory block an agent injects into its context at recall."""
    if not records:
        return "No relevant memories."
    return "Relevant memories from earlier sessions:\n" + "\n".join(
        f"- {rec.text}" for rec in records)
