# Security Policy — baysoz-fblattice

**Maintainer:** Baysöz Labs `<baysozlabs@proton.me>`

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | ✅ |

## Reporting a vulnerability

Email **`baysozlabs@proton.me`** with a description, a minimal reproducer and the
affected version. Please do not open a public issue for security reports. We aim
to acknowledge within 72 hours and to ship a fix or mitigation within 30 days for
confirmed issues.

## Design security posture

`baysoz-fblattice` is a static analyser and is deliberately constrained:

- **No network access.** The tool never opens a socket, resolves DNS, or contacts
  any remote service. It cannot exfiltrate the configuration it reads.
- **No code execution.** Configuration values are treated as opaque strings.
  Lua, OTTL and regex payloads are never executed; `Match_Regex` is only compiled
  by Python's `re` engine for validity, never applied to untrusted external data.
- **No heavy services or local models.** Pure Python standard library.
- **Read-only filesystem use.** The parser only reads the user-supplied root file
  and its `@INCLUDE` targets, plus optionally writes a single report file when
  `--output` is given.
- **Deterministic output.** No timestamps or process metadata leak into reports.

## Handling of secrets

The tool *detects* literal secrets but never logs their values into report
messages — findings reference the **parameter name** and source location only.
Analysts should still treat generated reports as sensitive when a configuration
is committed with secrets.

## Supply chain

- No third-party runtime dependencies (`dependencies = []`).
- Development dependencies are limited to `pytest`.
- The CI workflow installs from PyPI/uv and runs `ruff` and `semgrep` on every
  push and pull request.
- Adversarial fixtures (which intentionally contain insecure patterns) are
  excluded from generic secret scans via `.semgrepignore`.

## Threat model boundaries

`fblattice` is a *linting* oracle. It reduces the chance of misconfiguration but
does not replace runtime monitoring, secret managers, network policy or a
dedicated SAST/DAST pipeline. It should run as one layer in a defence-in-depth
strategy.

---

© 2026 **Baysöz Labs** `<baysozlabs@proton.me>`
