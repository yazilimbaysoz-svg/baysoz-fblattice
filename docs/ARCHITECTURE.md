# Architecture — baysoz-fblattice

**Author:** Baysöz Labs `<baysozlabs@proton.me>`

## 1. Goals and non-goals

**Goals**

- Statically analyse Fluent Bit *classic* configuration (`.conf`) fully offline.
- Produce deterministic, line-accurate findings with stable rule identifiers.
- Prove tag-routing reachability between inputs, filters and outputs.
- Detect credential and TLS hygiene regressions.
- Emit `text`, `json` and `SARIF 2.1.0`, gated by exit codes for CI.

**Non-goals**

- Starting Fluent Bit, loading plugins or sending any network traffic.
- Parsing YAML configuration or executing Lua/OTTL snippets.
- Acting as a full Fluent Bit grammar oracle for every third-party plugin.
- Modelling dynamic tag mutation beyond a conservative `rewrite_tag` caveat.

## 2. Data flow

```
 user paths
    │
    ▼
┌─────────────┐   Config(files, sections, parse_findings)
│  parser.py  │──────────────────────────────────────────┐
└─────────────┘                                           │
    │ @INCLUDE recursion, @SET, ${VAR} expansion          │
    ▼                                                      ▼
┌─────────────┐  sections  ┌──────────────┐  findings  ┌──────────┐
│  model.py   │──────────▶ │   rules.py   │──────────▶ │ engine.py│
│ Section/    │            │ conformance  │            │ merge +  │
│ Entry/      │            │ routing      │            │ sort     │
│ Finding     │            │ security     │            └────┬─────┘
└─────────────┘            └──────────────┘                 │
                                                            ▼
                                              ┌───────────────────────────┐
                                              │ report.py                 │
                                              │ text │ json │ SARIF 2.1.0 │
                                              └───────────────────────────┘
```

The parser is the only component that touches the filesystem, and only to read
the configuration files and `@INCLUDE` targets the user pointed it at.

## 3. Parsing model

### 3.1 Grammar

Fluent Bit's classic format is line-oriented:

- **Section header** — `[SERVICE]`, `[INPUT]`, `[FILTER]`, `[OUTPUT]`,
  `[PARSER]`, `[MULTILINE_PARSER]`. Unknown or malformed headers become
  `FB-CONF-004`.
- **Key/value** — `Key <whitespace> Value...`; the value runs to end of line and
  may contain spaces (`Record host $host`). Keys are stored lower-cased for
  case-insensitive lookup, with the original spelling retained for messages.
- **Comments** — full-line `#` only (inline `#` is preserved so values such as
  URIs are not truncated).
- **`@INCLUDE <path>`** — resolved relative to the including file, recursively,
  with cycle detection and include-once de-duplication (`FB-CONF-017`).
- **`@SET <name> <value>`** — defines a substitution variable that takes
  precedence over the process environment.
- **`${VAR}`, `${VAR:-default}`, `$VAR`** — expanded at parse time; a missing
  variable without a default expands to empty and raises `FB-CONF-016`.

### 3.2 Data structures

- `Entry(key, value, line, raw_key)` — one directive with its source line.
- `Section(kind, line, file, entries)` — an ordered block with
  `get`, `entry`, `has`, `plugin`, `duplicate_keys` helpers.
- `Config(sections, files, parse_findings)` — a logical configuration consisting
  of a root file plus everything it includes.
- `Finding(...)` — frozen, with `sort_key()` for reproducibility.

## 4. Rule engine

Rules are pure functions of `Config` and return `list[Finding]`. Each rule pulls
its severity/category/title from the static `RULE_CATALOG` so that reports and
SARIF can never drift from the checks.

### 4.1 Conformance (`FB-CONF-*`)

Service defaults, plugin name presence, deprecated aliases, required parameters,
numeric/boolean/enumerated/size typing against the plugin schema, duplicate keys,
and include errors.

### 4.2 Routing (`FB-ROUTE-*`)

The router models Fluent Bit's tag semantics:

- Each `[INPUT]` contributes a `Tag`.
- Each `[FILTER]`/`[OUTPUT]` matches via `Match` (space-separated globs where
  `*` matches any run of characters) **or** `Match_Regex` (Python `re`
  full-match).
- An **input is dropped** when no output matches its tag (`FB-ROUTE-002`).
- An **output is dead** when no input tag can reach it (`FB-ROUTE-001`).
- A **filter is ineffective** when no input tag matches it (`FB-ROUTE-003`).
- Duplicate `(plugin, match, host, port, path, uri)` outputs are flagged
  (`FB-ROUTE-006`).
- If any `rewrite_tag` filter is present, dropped-input findings are downgraded
  to `info` because tags may change at runtime.

### 4.3 Security (`FB-SEC-*`)

- Literal values in a curated set of credential keys (`password`, `shared_key`,
  `token`, `secret_key`, …) are flagged unless they are `${...}` references or
  `_file` path parameters (`FB-SEC-001`).
- `tls.verify Off`, `tls.verify false` and `insecure_skip_verify On` are
  flagged (`FB-SEC-002`).
- A `forward` output without `tls On` is flagged (`FB-SEC-003`).
- Network listeners explicitly bound to `0.0.0.0`/`::` without TLS or
  authentication are flagged (`FB-SEC-004`).

## 5. Determinism guarantees

- No timestamps, hostnames, PIDs or random values appear in any report.
- Findings are sorted by `(file, line, rule_id, message)`.
- JSON keys follow a fixed insertion order; SARIF rules are sorted by id.
- `analyze_paths` merges findings and de-duplicates by
  `(rule_id, file, line, message)`.

The test suite asserts byte-identical renders across repeated runs.

## 6. Reporters

| Format | Consumer | Notes |
|--------|----------|-------|
| `text` | humans / CI logs | header with attribution, per-finding block, summary |
| `json` | automation | schema documented inline; includes summary and result |
| `sarif` | GitHub code scanning | `runs[0].tool.driver` carries vendor, contact and the full rule catalog |

## 7. Exit-code gate

`--fail-on` maps to a severity rank (`error=3`, `warning=2`, `info=1`,
`none=0`). The command exits `1` when any finding meets or exceeds the threshold,
`0` otherwise, and `2` when no configuration roots are discovered.

## 8. Performance and limits

The tool is single-process and linear in total configuration size. It is designed
for files ranging from a few lines to a few thousand sections. Include recursion
is bounded by the include-once set and cycle detection.

## 9. Extension points

1. Add a plugin to `PLUGINS` in `registry.py` to enable parameter validation.
2. Add a rule id to `RULE_CATALOG` and emit it from a check function.
3. Extend `_glob_match`/`_section_matches` for additional routing semantics.
4. Add a renderer in `report.py` and wire it into `cli.py`.

---

© 2026 **Baysöz Labs** `<baysozlabs@proton.me>` — https://github.com/yazilimbaysoz-svg
