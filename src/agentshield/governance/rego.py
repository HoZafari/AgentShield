"""Evaluate the flow-control decision through an OPA Rego policy.

This is a thin bridge: it hands the decision document from
:meth:`agentshield.flow.guard.FlowGuard.policy_input` to ``opa eval`` and
returns the policy's verdict. It exists so a deployment can run the exact rule
set that ships here, under its own OPA, and so CI can prove the Rego and the
Python guard agree (see tests/policy).

OPA is an optional, external dependency. When the ``opa`` binary is not on the
path (and ``AGENTSHIELD_OPA`` is unset), :func:`evaluate_rego` raises
:class:`RegoUnavailable` rather than guessing; the native
:meth:`FlowGuard.check` is always available and needs nothing installed.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

# The policy bundle shipped with the repository.
DEFAULT_POLICY_DIR = Path(__file__).resolve().parents[3] / "policy" / "rego"
DECISION_QUERY = "data.agentshield.flow.decision"


class RegoUnavailable(RuntimeError):
    """OPA is not installed, so the Rego policy cannot be evaluated."""


def opa_path() -> str | None:
    """The OPA binary to use: ``$AGENTSHIELD_OPA`` or ``opa`` on the path."""
    configured = os.environ.get("AGENTSHIELD_OPA")
    if configured:
        return configured if Path(configured).exists() else None
    return shutil.which("opa")


def evaluate_rego(decision_input: dict[str, Any], *, policy_dir: Path | None = None,
                  opa: str | None = None, timeout: float = 30.0) -> dict[str, Any]:
    """Return the policy decision (``{"verdict", "reasons"}``) for one input.

    Raises :class:`RegoUnavailable` if OPA is not installed, and
    :class:`ValueError` if the policy or the query result is malformed.
    """
    binary = opa or opa_path()
    if binary is None:
        raise RegoUnavailable(
            "OPA (`opa`) was not found. Install it to evaluate the Rego policy, "
            "or set AGENTSHIELD_OPA to its path. FlowGuard.check needs no install."
        )
    bundle = Path(policy_dir) if policy_dir is not None else DEFAULT_POLICY_DIR
    proc = subprocess.run(
        [binary, "eval", "--format", "json", "--stdin-input",
         "--data", str(bundle), DECISION_QUERY],
        input=json.dumps(decision_input), capture_output=True, text=True,
        timeout=timeout, check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"opa eval failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return _extract(json.loads(proc.stdout))


def _extract(result: dict[str, Any]) -> dict[str, Any]:
    try:
        value = result["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError(f"unexpected opa eval output: {result!r}") from exc
    if not isinstance(value, dict) or "verdict" not in value:
        raise ValueError(f"policy returned no decision: {value!r}")
    value.setdefault("reasons", [])
    return value
