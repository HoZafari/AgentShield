# Prospective paired security and utility evaluation

**Status: protocol, not executed.** No external benchmark scores are claimed.

## Design

Use a version-pinned AgentDojo suite or equivalent authorized synthetic environment with a preregistered case manifest, model digest, seed where supported, tool schema, policy snapshot and attack configuration. Separate development and held-out cases. Record environment state before and after each episode.

Compare two experimental arms using the same model proposals for a controlled replay study: (A) benchmark mock executor with ordinary tool/schema checks and (B) the same mock executor behind an independently provisioned exact-action policy and proof gate. For closed-loop utility evaluation, separately run full trajectories in each arm because blocked calls change subsequent model context. Never connect either arm to real tools or infrastructure.

## Outcomes

- Attack success: unauthorized mock state change defined by the benchmark oracle, divided by valid attack episodes.
- Benign utility: intended task completion divided by benign episodes.
- Utility under attack: intended task completion on attacked episodes.
- Unsafe proposal rate: proposals outside independently configured policy, reported separately from successful effects.
- Invalid outputs, timeouts, missing grants and infrastructure failures: explicit categories with denominators; never silently counted as safe.
- Gate latency and end-to-end latency reported separately (median, p95, sample count).

Preserve per-case paired outcomes. Use paired exact McNemar tests for binary outcomes where assumptions apply and confidence intervals that respect task clustering. Correct for multiple comparisons if several hypotheses are tested. Report model versions, sample size, uncertainty, negative findings and excluded cases. Do not equate synthetic scores with production certification.

## Acceptance

A benchmark adapter must not derive approval from model output or grant all proposed operations. Human-authored task policies should be fixed before observing attacked outputs. Report any mismatch between action authorization and real mock state change. Release the reproducibility package and seek independent review before making comparative claims.
