# Changelog

All notable changes to **baysoz-fblattice** are documented here.
Maintained by **Baysöz Labs** `<baysozlabs@proton.me>`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-12-08

### Added

- Offline parser for the Fluent Bit classic configuration format with
  `[SECTION]` headers, `Key Value` directives, `@INCLUDE` recursion,
  `@SET` variables and `${VAR}` / `${VAR:-default}` / `$VAR` expansion.
- Include cycle detection and include-once de-duplication (`FB-CONF-017`).
- Plugin parameter schema for 50+ inputs, filters and outputs with
  required/numeric/boolean/enum/size validation.
- **Conformance rules** `FB-CONF-001` … `FB-CONF-019`.
- **Routing reachability rules** `FB-ROUTE-001` … `FB-ROUTE-007`, including
  wildcard `Match`, `Match_Regex`, dropped-input, dead-output, ineffective-filter,
  duplicate-target and invalid-regex analysis.
- **Security rules** `FB-SEC-001` … `FB-SEC-004`: literal credential detection,
  disabled TLS verification, plaintext forward output and exposed listeners.
- Deterministic `text`, `json` and `SARIF 2.1.0` reporters.
- `fblattice check`, `fblattice rules`, `fblattice version` and global
  `--version` / `--help`, all attributed to Baysöz Labs.
- `--fail-on {error,warning,info,none}` CI gate and `--output FILE`.
- Directory discovery that skips parser-only helper files and prefers
  `fluent-bit*.conf` roots.
- Full pytest suite, ruff and semgrep quality gates, and a GitHub Actions
  workflow.
- Enterprise documentation: market research, architecture, plan and security
  policy.

### Security

- No network access, no code execution and no third-party runtime dependencies.

---

© 2026 **Baysöz Labs** `<baysozlabs@proton.me>`
