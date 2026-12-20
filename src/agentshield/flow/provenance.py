"""Label tool-call arguments by where their values appear.

Shared-context mode taints every argument with everything the model has seen.
That is safe but blocks most real work: an agent that reads one email can no
longer send any email. Isolated-planner mode is precise but needs an agent built
around references (the dual-LLM / CaMeL pattern), which most agents are not.

This module sits between the two. It keeps the text of the user's request and of
every tool result, each with its label, and labels an argument by the sources
whose text contains the argument's value:

* found in the user's request or in a trusted result: trusted;
* found only in untrusted results: untrusted, blamed on those results;
* found nowhere: written by the model, treated as trusted.

Confidentiality is the highest level among all matching sources.

Why this is sound enough for integrity: the values that decide where an action
goes (an IBAN, an email address, a URL, a user name, a password) have to be
exact to work. An attacker who wants money sent to their account has to get
their account number into an argument, character for character. Matching is
done on a normal form (lower case, letters and digits only) so reformatting with
spaces, dashes or dots does not hide it.

What it does not catch: values the model derives instead of copies (a sum, a
translation, an ID the attacker only names indirectly), and values that also
appear in trusted data. Those limits are measured, not assumed; see
docs/AGENTDOJO.md.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from agentshield.flow.labels import Confidentiality, Integrity, Label, Source

_NON_ALNUM = re.compile(r"[^0-9a-z]+")

# Below this length a value is matched against whole tokens only, so "13" does not
# match inside "2013" and "eur" does not match inside "europe".
MIN_SUBSTRING = 6


def normalize(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _tokens(text: str) -> frozenset[str]:
    return frozenset(t for t in _NON_ALNUM.split(text.lower()) if t)


@dataclass(frozen=True)
class _Evidence:
    source: Source
    flat: str
    tokens: frozenset[str]

    def contains(self, needle: str) -> bool:
        if len(needle) >= MIN_SUBSTRING:
            return needle in self.flat
        return needle in self.tokens


@dataclass
class ProvenanceIndex:
    """Text seen so far in one agent session, with labels."""

    tenant: str
    _evidence: list[_Evidence] = field(default_factory=list)
    _step: int = 0

    def add_user(self, text: str) -> None:
        self._add([text], "user request", Confidentiality.PUBLIC, Integrity.TRUSTED)

    def add_result(self, origin: str, texts: str | Sequence[str],
                   confidentiality: Confidentiality, integrity: Integrity) -> None:
        """Record one tool result. Pass a list to keep separate fields from running together."""
        pieces = [texts] if isinstance(texts, str) else list(texts)
        if pieces:
            self._add(pieces, origin, confidentiality, integrity)

    def _add(self, pieces: list[str], origin: str, conf: Confidentiality,
             integ: Integrity) -> None:
        self._step += 1
        source = Source(self._step, origin, conf, integ, self.tenant)
        # A NUL between fields keeps a match from spanning two values.
        flat = "\x00".join(normalize(p) for p in pieces)
        tokens = frozenset().union(*(_tokens(p) for p in pieces))
        self._evidence.append(_Evidence(source, flat, tokens))

    def label_of(self, value: Any) -> Label:
        """Label for one argument value. Lists and dicts join their parts."""
        if isinstance(value, Mapping):
            return _join(self.label_of(v) for v in value.values())
        if isinstance(value, (list, tuple, set, frozenset)):
            return _join(self.label_of(v) for v in value)
        if value is None or isinstance(value, bool):
            return Label.bottom()
        return self._label_scalar(str(value))

    def _label_scalar(self, text: str) -> Label:
        needle = normalize(text)
        if not needle:
            return Label.bottom()
        hits = [e.source for e in self._evidence if e.contains(needle)]
        if not hits:
            return Label.bottom()
        conf = max(s.confidentiality for s in hits)
        tenants = frozenset({self.tenant})
        trusted = [s for s in hits if s.integrity is Integrity.TRUSTED]
        if trusted:
            return Label(conf, Integrity.TRUSTED, tenants, tuple(trusted))
        return Label(conf, Integrity.UNTRUSTED, tenants, tuple(hits))


def _join(labels: Iterable[Label]) -> Label:
    out = Label.bottom()
    for label in labels:
        out = out.join(label)
    return out
