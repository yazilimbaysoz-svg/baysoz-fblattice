# baysoz-fblattice

**Offline Fluent Bit configuration conformance, tag-routing reachability and
secret/TLS security oracle** with deterministic `text`, `json` and `SARIF 2.1.0`
CI gates.

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-fblattice/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-fblattice/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://sarifweb.azurewebsites.net)
[![Baysöz Labs](https://img.shields.io/badge/Bays%C3%B6z%20Labs-baysozlabs%40proton.me-purple.svg)](mailto:baysozlabs@proton.me)

> **Baysöz Labs** — `baysozlabs@proton.me` — https://github.com/yazilimbaysoz-svg

`fblattice` is a zero-dependency, offline, deterministic static analyser for
[Fluent Bit](https://fluentbit.io) classic configuration files. It parses the
real `[SECTION]` / `Key Value` grammar (including `@INCLUDE`, `@SET` and
`${VAR}` expansion), validates plugin parameters against a built-in schema,
simulates tag routing across inputs, filters and outputs to prove records cannot
be silently dropped, and enforces secrets/TLS hygiene. It never starts a
service, never opens a socket and never calls an LLM.

## Why it exists

Log pipelines fail quietly. A mistyped `Match`, an output that no input can
reach, or a `tls.verify Off` left in a FireLens task definition will happily
ship nothing — or ship it in plaintext — while every dashboard stays green.
`fblattice` turns those silent failures into deterministic, reviewable CI
findings with stable line numbers and SARIF output for GitHub code scanning.

See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) and
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full rationale and design.

## Highlights

- **30 deterministic rules** across conformance, routing and security.
- **Real tag-routing simulation** with `*` wildcard and `Match_Regex` support,
  detecting dropped inputs, dead outputs, ineffective filters and duplicate
  delivery.
- **Plugin parameter schema** for 50+ built-in inputs, filters and outputs with
  required/numeric/boolean/enum/size validation.
- **Secret leak detection** and **TLS verification hardening** (`tls.verify Off`,
  `insecure_skip_verify On`, plaintext forward output, exposed listeners).
- **Deterministic output**: no timestamps, stable ordering, byte-identical runs.
- **Three reporters**: human `text`, machine `json`, and `SARIF 2.1.0` for
  GitHub code scanning, all fully offline.
- **Zero runtime dependencies** — Python 3.13+ standard library only.

## Install

```bash
# with uv (recommended)
uv venv
uv pip install baysoz-fblattice

# or from source
uv venv
uv pip install -e .
```

## Usage

```bash
# analyse a single file
fblattice check fluent-bit.conf

# analyse a directory of pipelines (helper parsers.conf is skipped automatically)
fblattice check ./conf/

# machine-readable outputs
fblattice check fluent-bit.conf --format json
fblattice check fluent-bit.conf --format sarif --output fblattice.sarif

# gate CI on warnings as well as errors
fblattice check ./conf/ --fail-on warning

# inspect the rule catalog
fblattice rules
fblattice rules --format json

# attribution and version
fblattice --version
```

`fblattice <path>` is shorthand for `fblattice check <path>`.

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | No finding at or above the `--fail-on` threshold |
| `1`  | One or more findings at or above the threshold |
| `2`  | Usage error (no configuration files found) |

`--fail-on` accepts `error` (default), `warning`, `info` or `none`.

## Real CLI output

```text
$ fblattice check examples/adversarial.conf
fblattice 1.0.0 — Fluent Bit configuration conformance, routing & security oracle
Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-fblattice

Files scanned: 1
Sections: FILTER=1 INPUT=2 OUTPUT=2 SERVICE=1

[WARNING] FB-CONF-002 (conformance) examples/adversarial.conf:5
  Flush value '0' is not a positive integer number of seconds.
  hint: Use a positive integer such as Flush 5.

[WARNING] FB-CONF-003 (conformance) examples/adversarial.conf:6
  Log_Level 'verbose' is not recognised.
  hint: Use off, error, warn, info, debug or trace.

[WARNING] FB-ROUTE-005 (routing) examples/adversarial.conf:13
  [INPUT] plugin 'forward' has no Tag.
  hint: Add a Tag so records can be routed to filters and outputs.

[ERROR] FB-CONF-016 (conformance) examples/adversarial.conf:17
  Environment variable 'FB_FORWARD_KEY' is referenced but not defined.
  hint: Export FB_FORWARD_KEY or provide a ${{FB_FORWARD_KEY:-default}} fallback.

[WARNING] FB-ROUTE-003 (routing) examples/adversarial.conf:19
  [FILTER] plugin 'grep' matches no input tag and never executes.
  hint: Align the filter Match with an input Tag.

[ERROR] FB-SEC-002 (security) examples/adversarial.conf:29
  'tls.verify' disables TLS certificate verification.
  hint: Set TLS verification on and supply a trusted CA bundle.

[ERROR] FB-SEC-001 (security) examples/adversarial.conf:30
  Sensitive parameter 'Password' holds a literal credential value.
  hint: Supply this value through an environment variable reference such as ${FB_SECRET}.

[WARNING] FB-ROUTE-001 (routing) examples/adversarial.conf:32
  [OUTPUT] plugin 'forward' matches none of the declared input tags and will never receive records.
  hint: Align the output Match with an input Tag.

[WARNING] FB-SEC-003 (security) examples/adversarial.conf:32
  The forward output ships records without TLS.
  hint: Enable tls On and configure tls.verify / CA for the forward protocol.

Summary: 3 error(s), 6 warning(s), 0 info — FAIL
```

```text
$ fblattice check examples/fluent-bit.conf --fail-on warning
fblattice 1.0.0 — Fluent Bit configuration conformance, routing & security oracle
Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-fblattice

Files scanned: 1
Sections: FILTER=1 INPUT=1 OUTPUT=1 SERVICE=1

No findings. Every conformance, routing and security check passed.
Summary: 0 error(s), 0 warning(s), 0 info — PASS
```

```text
$ fblattice --version
fblattice 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
```

## Architecture

```
          ┌─────────────┐     ┌──────────────┐     ┌────────────┐
  files → │   parser    │ →   │  rules       │ →   │  engine    │
          │ @INCLUDE    │     │ conformance  │     │ discovery  │
          │ @SET/${VAR} │     │ routing      │     │ merge      │
          └─────────────┘     │ security     │     └─────┬──────┘
                              └──────────────┘           │
                                                         ▼
                                     ┌──────────────────────────────┐
                                     │ reporters: text / json / SARIF │
                                     └──────────────────────────────┘
```

| Module | Responsibility |
|--------|----------------|
| `model.py` | Immutable `Finding`, `Entry`, `Section`, `Config`, `Severity`. |
| `parser.py` | Classic Fluent Bit grammar, `@INCLUDE`, `@SET`, `${VAR}` expansion. |
| `registry.py` | Plugin parameter schemas, sensitive keys, rule catalog. |
| `rules.py` | Conformance, routing-reachability and security checks. |
| `engine.py` | Discovery, orchestration and deterministic merge. |
| `report.py` | `text`, `json`, `SARIF 2.1.0` renderers. |
| `cli.py` | `fblattice` command line, exit-code gate. |

Full details in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Rule families

| Prefix | Family | Examples |
|--------|--------|----------|
| `FB-CONF` | Conformance | missing `[SERVICE]`, unknown plugin, bad numeric/bool/enum/size, include errors |
| `FB-ROUTE` | Routing | dropped inputs, dead outputs, ineffective filters, invalid regex, duplicate outputs |
| `FB-SEC` | Security | literal secrets, disabled TLS verification, plaintext forward, exposed listeners |

Run `fblattice rules` for the complete, self-documenting catalog.

## CI integration

```yaml
- name: Fluent Bit configuration gate
  run: |
    fblattice check ./conf/ --format sarif --output fblattice.sarif --fail-on warning
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6
  with:
    sarif_file: fblattice.sarif
```

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## License

MIT © 2026 **Baysöz Labs** `<baysozlabs@proton.me>`. See [`LICENSE`](LICENSE).
