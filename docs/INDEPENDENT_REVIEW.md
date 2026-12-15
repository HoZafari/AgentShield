# Independent security review: scope and evidence

**Status: ready for reviewer scoping; no independent assessment has occurred.** All checks cited below were conducted by the development project's own CI. This document does not assert an audit, certification or patentability opinion.

## Scope

Pin a source revision and build artifact; record dependency inventory, review environment and tester identity separately. Use isolated synthetic resources only. Include the SDK parser, proof format, replay store, execution boundary, authority and risk checks, transactional synthetic sink, framework adapters, workload identity lab and artifact verification. Exclude live customer infrastructure, public endpoints and any real banking or SOC operations.

## Reviewer acceptance matrix

| Property | Evidence available | Independent review objective |
|---|---|---|
| Proof context integrity | [CI #16](https://github.com/HoZafari/AgentShield/pull/16) | Check claim substitution, expiry, key configuration and parser discrepancies |
| Durable approval | [PostgreSQL CI](https://github.com/HoZafari/AgentShield/actions/runs/49577676796) | Verify isolation assumptions, role separation, row-lock order, crash/restore and revocation semantics |
| Synthetic effect control | [paired experiment](https://github.com/HoZafari/AgentShield/actions/runs/49577677020) | Reproduce independent fixtures; distinguish unauthorized proposals from actual effects |
| Framework compatibility | [SDK workflow](https://github.com/HoZafari/AgentShield/actions/runs/49576290821) | Confirm automatic invocation is disabled in integrating hosts and evaluate bypass paths |
| Formal model | [TLC](https://github.com/HoZafari/AgentShield/actions/runs/49577676631) | Validate abstraction and counterexample against implementation assumptions |
| Workload identity and isolation | [PR #8](https://github.com/HoZafari/AgentShield/pull/8) | Verify identity issuance, authentication, key rotation, sandbox and network controls at actual integration boundaries |

## Reproduce

Install in a clean Python virtual environment with `pip install -e '.[dev]'`. Run `pytest` and `python scripts/paired_lab.py`. PostgreSQL integration requires a disposable database configured as in the dedicated workflow; the ordinary suite skips it. Inspect logs and artifacts at the exact revision under review. No external targets are required.

## Reporting template

Record component and revision, severity rationale, violated invariant, preconditions, synthetic reproduction, observed vs expected effect, residual risk, remediation and retest evidence. Separate findings from untested hypotheses. Coordinate disclosure via the root security policy. Avoid customer data or secret material.

A reviewer must be independent of the development process for any independent-assessment claim. No findings or endorsements are prefilled.
