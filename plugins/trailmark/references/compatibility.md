# Trailmark Compatibility

Use a current published Trailmark release. The plugin accepts newer 0.x releases
and 1.0 when they supply the APIs and graph fields a workflow uses. Tests cover
published releases through 0.10.0. Tests for future versions exercise version
handling only. The plugin version is independent of the package version.

## Select the Runtime

Trailmark requires Python 3.12+. Use the runtime selected by the skill. When
installation is allowed, `uv tool install trailmark` provides the CLI and
`uv tool upgrade trailmark` updates it. The summary and structural skills use
existing installations only.

Use the same launcher for version checks and graph construction. Pair
`uv run trailmark --version` with `uv run trailmark analyze` or
`trailmark --version` with `trailmark analyze`. For Python reports record
`importlib.metadata.version("trailmark")` inside the process that builds the
graph. A tool installation has its own Python environment.
Run standalone snippets with `uv run --no-project --with trailmark python -`,
and run bundled PEP 723 helpers with `uv run --no-project <script> ...`.
Use `uv run --refresh ...` when an existing resolver cache needs refreshing.

The context-slicing and finding-triage helpers require `trailmark>=0.5`.
The diagram wrapper requires `trailmark>=0.4`, and `taint-trace` requires
`trailmark>=0.8.0`. Each constraint specifies a minimum. Check the methods,
CLI options, and output fields used by the selected workflow. If one is missing,
report the missing capability and upgrade or use a documented fallback. Do not
downgrade a working installation merely to match an old example.

## Preserve Evidence Across Upgrades

- Discover languages with `trailmark.parse.supported_languages()` and
  `detect_languages()`. Use `--language auto` for an unknown tree, or an explicit
  language list for a reproducible scope. New frontends can widen auto mode.
- Record `summary()`, `source_policy()`, `parse_diagnostics()`, and
  `call_resolution()` when available. Report zero inspected files and parser
  failures as coverage gaps. First-use grammar downloads need network access.
  Bundled grammars may need a C compiler and a writable installation.
- Rebuild graphs after changing parser versions. Do not reuse old node IDs in
  links, annotations, source mappings, or finding packets without rebinding them.
  In particular, 0.10 changes C-family module and qualified declaration IDs.
- Treat `to_json()` as the lightweight graph export. Its current schema is 1 and
  additive fields are allowed. Reloadable `to_snapshot()` output is a separate
  format and requires an exact Trailmark package-version match. Rebuild snapshots
  after upgrading, and generate both sides of a diff with the same runtime and
  source-selection policy.
- Keep unresolved calls, proxy targets, reference edges, parse gaps, and evidence
  confidence visible. A callable reference or an entrypoint candidate is not an
  execution path. Graph reachability does not prove attacker control or a taint
  flow.

## Compare Native Evidence

Build both source trees in one process with `scripts/compare_evidence.py`.
A checkout and a published package can share a version string while exposing
different capabilities. Check native failure diffs and `error_trace`
independently. If the diff has no `error_evidence` changes, the helper
compares two temporary Python sources that differ by one `await`. It parses
the sources without executing them. In `review.json`, `failure_diff_available`
is `true` when the runtime reports the change, `false` when a successful
probe yields no such evidence and `null` when the probe fails. This tests
runtime support only. Check coverage for the actual language and sources.

Preserve `exception_events` even on runtimes that lack `error_evidence`.
Older runtimes may omit `call_sites` or
`relationship_guards`. An absent field leaves that comparison unknown.
Lightweight graph exports support supplemental subgraph comparisons.

## Features Added After 0.5

| Minimum | Useful capabilities | When to use them |
|---------|---------------------|------------------|
| 0.6 | Rust/Verus extraction and lexical-scope improvements | Rebuild Rust graphs and refresh position-sensitive IDs. |
| 0.7 | Source-file coverage, parse and call-resolution diagnostics, Solidity state reads/writes, more frontends | Explain coverage gaps and distinguish persistent-state relationships from calls. |
| 0.7.1 | `source_policy()`, `entrypoint_evidence()`, `entrypoint_candidates()`, named source roots, reference discovery | Preserve provenance and distinguish confirmed entrypoints from unresolved candidates. |
| 0.8 | `exception_events()`, `exception_support()`, native binary evidence, newer PHP call forms | Inspect exception and binary boundaries; install the optional `trailmark[binary]` extra for native binaries. |
| 0.9 | More proof/specification frontends | Discover supported languages instead of copying a fixed parser list. |
| 0.9.1 | Reloadable analysis snapshots | Preserve full analysis state with the exact package version that produced it. |
| 0.10 | `call_sites()`, `caller_inventory()`, constraint evidence APIs, optional parser backends, evidence-aware diffs | Inspect operand bindings, caller gaps, explicit preconditions, and changes to analysis evidence. |

Consult the installed command's `--help` and the release's upstream documentation
before using optional APIs. Record unavailable features as limitations and
leave their results unknown.
