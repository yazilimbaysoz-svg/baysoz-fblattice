# Market Research — Fluent Bit configuration assurance

**Author:** Baysöz Labs `<baysozlabs@proton.me>`
**Division:** Systems-Observability
**Status:** Approved for the 2026–2027 release window

## 1. Executive summary

Fluent Bit is the de-facto telemetry shipper of the cloud-native ecosystem. It is
a CNCF project, embedded by every major managed Kubernetes and serverless
logging product, and present in essentially every "logs → Loki / Elasticsearch /
OpenSearch / S3 / Splunk / Datadog" pipeline. Yet the **configuration surface is
validated almost exclusively at runtime**: a pipeline that routes records to no
output, references an undefined environment variable, disables TLS verification
or hard-codes a credential will only reveal itself when logs stop arriving — or
when a security review catches it.

`baysoz-fblattice` closes that gap with an **offline, deterministic, zero-service**
oracle that proves conformance, tag-routing reachability and credential/TLS
hygiene before deployment. It is purpose-built for CI gates and SARIF code
scanning, and it complements (never duplicates) the existing Baysöz Labs
observability portfolio.

## 2. Market signals (live evidence)

Signals gathered with `gh search repos` / `gh search issues` on GitHub during
this release cycle:

| Signal | Evidence |
|--------|----------|
| Adoption | `fluent/fluent-bit` — **8,229 stars**, actively maintained; official docs, Helm charts (`fluent/helm-charts`, 473★) and Kubernetes daemonset tooling (`fluent/fluent-bit-kubernetes-logging`, 466★). |
| Managed distribution | `aws/aws-for-fluent-bit` — **523★**; the default ECS FireLens and EKS log path. |
| Metadata drop bug | `cozystack/cozystack` — *"fluent-bit kubernetes filter default `Buffer_Size` (32k) drops metadata on tenant kube-apiserver pods"*. |
| Insecure TLS default | `aws/firelens-datajet` — *"Try to remove tls.verify false in Fluent Bit configs"*. |
| Connectivity failure | `openchoreo/openchoreo` — *"Fluent Bit cannot reach the kubelet on DOKS, so logs are empty"*. |
| Silent delivery loss | `engram-app/Engram` — *"Staging logs are not shipped to Loki"*; `iam-veeramalla/observability-zero-to-hero` — misconfigured `fluent-bit config`. |
| Migration pressure | `paruff/fawkes` — *"retire or finish the Fluent Bit → OpenTelemetry Collector move"*. |

Two conclusions follow directly:

1. **Failure is silent and recurring.** The dominant failure modes are *routing*
   (records reach no output), *parameter* (defaults that drop metadata) and
   *security* (`tls.verify false` shipped to production) — exactly the three rule
   families this tool implements.
2. **There is no dedicated offline static oracle.** A search for
   "observability config linter" returns no projects in this space; the official
   toolchain offers only `fluent-bit --dry-run`, which requires the binary, the
   plugin set and the runtime environment, and reports a single pass/fail line
   without routing analysis, line-accurate findings or SARIF.

## 3. Competitive and portfolio gap analysis

The Baysöz Labs showcase already contains roughly ninety systems-observability
and supply-chain oracles. A coverage audit shows strong overlap on the *backends*
and *collectors* but **zero coverage of Fluent Bit**:

| Area already covered | Representative projects |
|----------------------|-------------------------|
| Log query & parsing | `baysoz-logqlgate`, `baysoz-groklattice`, `baysoz-logcanon` |
| Metrics & alerting | `baysoz-metriccanon`, `baysoz-queryoracle`, `baysoz-alertpath-oracle`, `baysoz-burnlattice` |
| Traces & profiles | `baysoz-tracecontinuity`, `baysoz-profilediff`, `baysoz-tailcanon` |
| OTel Collector | `baysoz-otelgate`, `baysoz-ottlproof`, `baysoz-otelenv`, `vectorlattice` |
| Kubernetes control plane | `baysoz-rbacpaths`, `baysoz-netpol-oracle`, `baysoz-admissioncel`, `baysoz-crdlattice` |
| Supply chain & CI | `baysoz-provenancegate`, `baysoz-actionlock`, `pwnwitness` |

**Not covered anywhere in the portfolio:** the *log shipper configuration itself*.
`vectorlattice` analyses Vector topologies; no project parses the Fluent Bit
classic grammar, validates its plugin parameters, or simulates its tag router.
`baysoz-fblattice` therefore fills a genuine, unserved niche rather than cloning
an existing oracle.

## 4. Personas and jobs to be done

| Persona | Job to be done | Value of `fblattice` |
|---------|----------------|----------------------|
| Platform / SRE engineer | "Prove this DaemonSet will actually ship logs before rollout." | Routing reachability + dropped-input detection. |
| Security engineer | "Stop plaintext credentials and `tls.verify Off` reaching prod." | Secret and TLS rules, SARIF in code scanning. |
| DevOps / release engineer | "Gate every logging config change in CI." | Deterministic exit codes, JSON/SARIF, zero services. |
| Observability architect | "Migrate safely and inventory pipelines." | Stable findings, rule catalog, include resolution. |

## 5. Why this is a 2026–2027 product

- **Telemetry ingestion is being consolidated and hardened.** Organisations are
  migrating between Fluent Bit, Fluentd and the OpenTelemetry Collector while
  auditors demand evidence of transport encryption and secret handling.
- **Policy-as-code is now table stakes.** Teams expect configs to fail the build,
  not the pager. An offline oracle that emits SARIF drops straight into the same
  workflow as CodeQL/Trivy.
- **Air-gapped and regulated environments** cannot run SaaS validators or phone
  home. A pure-Python, standard-library-only tool runs anywhere `python` runs.
- **Agentic CI needs deterministic tools.** No LLM, no network, no nondeterminism
  — every byte of output is reproducible, so it is safe to run unattended.

## 6. Differentiation

| Capability | `fluent-bit --dry-run` | Generic YAML linters | `baysoz-fblattice` |
|-----------|:----------------------:|:--------------------:|:------------------:|
| Runs without the Fluent Bit binary | ✗ | ✓ | ✓ |
| Canonical classic `.conf` grammar + `@INCLUDE`/`@SET`/`${VAR}` | ✓ | ✗ | ✓ |
| Tag-routing reachability (dropped input / dead output) | ✗ | ✗ | ✓ |
| Plugin parameter schema validation | partial | ✗ | ✓ |
| Secret & TLS hardening | ✗ | partial | ✓ |
| Line-accurate findings + SARIF 2.1.0 | ✗ | partial | ✓ |
| Byte-identical deterministic output | ✗ | ✗ | ✓ |
| Zero runtime dependencies / offline | ✗ | varies | ✓ |

## 7. Risks and mitigations

| Risk | Mitigation |
|------|------------|
| False positives from unsupported plugins | Unknown plugins produce a single informational-style `FB-CONF-007` warning and skip deep parameter checks. |
| Runtime tag rewrites change reachability | When a `rewrite_tag` filter is present, dropped-input findings are downgraded to `info` with an explicit caveat. |
| Version drift in plugin parameters | The schema is intentionally conservative; only well-known parameters are type-checked. |
| Secret scanning false positives | Credential detection targets a curated key set and ignores `${...}` indirection and `_file` path parameters. |

## 8. Success criteria

- Zero findings on the clean reference pipeline (`examples/fluent-bit.conf`).
- Full detection of the adversarial fixture across all three rule families.
- Deterministic `text` / `json` / `SARIF` output verified by the test suite.
- Passes `pytest`, `ruff --select E,F,W,S,B` and `semgrep p/default` with zero
  findings before publication.

---

© 2026 **Baysöz Labs** `<baysozlabs@proton.me>` — https://github.com/yazilimbaysoz-svg
