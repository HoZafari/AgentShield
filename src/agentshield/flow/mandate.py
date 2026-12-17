"""What the user actually asked for.

Flow control judges data: where it came from and where it is going. It does
not judge the agent's intent. With no untrusted content in the session, a
high-impact call made only from trusted data is allowed, because the guard
assumes the agent is acting for its user.

That assumption fails when the agent itself is the adversary: a backdoored or
fine-tuned model, a compromised planner, or a model that has decided on its own
to act against its user. Such an agent needs no injection. It can delete a
folder or pay an account straight from a clean session.

A mandate closes that gap. The host application, not the model, turns the
user's request into a set of grants (for example from a form, a slash command,
or a structured request the user confirmed). With a mandate in force, a
high-impact sink call that no grant covers needs a human to approve it, however
clean its labels are.

A grant names a tool and, optionally, a pattern for each argument. Patterns use
shell-style wildcards (``fnmatch``), matched case-sensitively against the whole
string value. An argument named in a grant must be present. Arguments the grant
does not name are unconstrained.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any


@dataclass(frozen=True)
class Grant:
    tool: str
    args: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.tool:
            raise ValueError("grant needs a tool")
        for k, v in self.args.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise TypeError("grant argument patterns must be strings")

    def covers(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        if tool != self.tool:
            return False
        for name, pattern in self.args.items():
            value = arguments.get(name)
            if value is None or isinstance(value, (dict, list, tuple)):
                return False
            if not fnmatchcase(str(value), pattern):
                return False
        return True

    def describe(self) -> str:
        if not self.args:
            return self.tool
        return f"{self.tool}({', '.join(f'{k}={v}' for k, v in sorted(self.args.items()))})"


def covered(grants: tuple[Grant, ...], tool: str, arguments: Mapping[str, Any]) -> bool:
    return any(g.covers(tool, arguments) for g in grants)
