# ADR-003: Report evidence at its actual scope

**Status:** Adopted.

## Decision
Use labelled synthetic fixtures, pinned cross-repository revisions, real CI logs, local model experiments and disposable infrastructure. Keep positive and negative outcomes, denominators, and unresolved limitations visible.

## Alternatives
Publish generic pass rates without fixture counts; equate configured workflows with execution; extrapolate local tests to production or claim independent review.

## Consequences
Results are reproducible but limited. Larger comparative benchmarks, independent testing, deployment-specific SLOs and external adoption require separate evidence. See [assurance](../ASSURANCE.md).
