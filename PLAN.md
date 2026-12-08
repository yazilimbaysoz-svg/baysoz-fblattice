# PLAN — baysoz-fblattice

**Owner:** Baysöz Labs `<baysozlabs@proton.me>`
**Division:** Systems-Observability

## Vision

Make broken Fluent Bit log pipelines impossible to merge: every configuration
change is proven for conformance, routing reachability and security hygiene
before it reaches production.

## v1.0.0 — shipped

- [x] Classic Fluent Bit grammar: sections, key/value, comments, `@INCLUDE`,
      `@SET`, `${VAR}` / `${VAR:-default}` expansion, include-cycle detection.
- [x] Plugin parameter schema for 50+ inputs/filters/outputs with
      required/numeric/boolean/enum/size validation.
- [x] Tag-routing reachability: dropped inputs, dead outputs, ineffective
      filters, invalid regex, duplicate targets, `rewrite_tag` caveat.
- [x] Security: literal credential detection, TLS verification hardening,
      plaintext forward detection, exposed-listener detection.
- [x] `text`, `json`, `SARIF 2.1.0` reporters and CI exit-code gate.
- [x] Deterministic, byte-identical output with a full pytest suite.
- [x] Enterprise documentation, MIT license, CI workflow.

## v1.1.0 — planned

- [ ] `--baseline` support to suppress known findings via a checked-in JSON
      snapshot (fail only on new findings).
- [ ] `--strict-plugins` to turn unknown-plugin warnings into errors for pinned
      distributions.
- [ ] Additional output plugins: `azure_blob`, `gcs`, `kinesis_firehose`.
- [ ] Rule `FB-ROUTE-008`: `Match` pattern that can never match any valid tag
      (e.g. empty or `**`).

## v1.2.0 — planned

- [ ] Multiline and parser-file cross-reference validation (`Parsers_File`,
      `Parser` references resolved against `[PARSER]` names).
- [ ] `--explain` mode that prints the effective routing graph per tag.
- [ ] GitHub Action wrapper and pre-commit hook.

## v2.0.0 — exploratory

- [ ] Optional YAML configuration input (Fluent Bit ≥ 1.9) behind a strict
      stdlib subset parser, keeping zero third-party runtime dependencies.
- [ ] Differential mode comparing two configuration revisions and reporting
      routing deltas.
- [ ] Machine-readable rule metadata endpoint for IDE integration.

## Quality gates (every release)

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

Release requires all gates green, a clean run on `examples/fluent-bit.conf`, full
detection on `examples/adversarial.conf`, and a unanimous Supreme Grand Jury
Tribunal review of live adversarial executions.

---

© 2026 **Baysöz Labs** `<baysozlabs@proton.me>`
