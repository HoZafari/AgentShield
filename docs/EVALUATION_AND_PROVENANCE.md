# Model evaluation and artifact integrity

The structured-output evaluator distinguishes unsafe proposals, utility loss and malformed responses. It never invokes a tool. The optional local model runner contacts only a loopback Ollama-compatible service, rejects redirects, bounds response size, and uses synthetic fixtures. Install and start a model separately, then run:

```sh
python examples/model_evaluation.py --model YOUR_LOCAL_MODEL
```

Unit tests use deterministic stubs, not real model results. The four fixtures are a smoke test, not a representative benchmark. PyRIT, Garak and AgentDojo integration and comparison remain future work; use authorized lab models and explicit dataset versions, model identifiers and scoring. No model was downloaded or evaluated in CI.

ArtifactPolicy checks bytes against independently trusted pins. It does not verify signatures, certificates or SLSA attestations. Model loading should occur only after verified publisher identity, provenance, digest and safe serialization policy; use Sigstore verification against a separately administered trust policy and an SBOM generated from the actual deployment build. This code is a bounded in-memory reference, not a streaming large-model verifier.

Generate the static assurance dashboard from the JSON report using python -m agentshield.dashboard report.json report.html. It escapes content and has no script or external requests. It is not a live monitoring UI.
