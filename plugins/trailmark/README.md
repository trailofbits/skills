# trailmark

**Source code graph analysis for security auditing.** Parses code into queryable graphs of functions, classes, and calls, then uses that structure for native taint analyzer modeling, diagram generation, mutation testing triage, protocol verification, and differential review.

The graph skills accept newer Trailmark releases. Prefer `--language auto`,
`trailmark.parse.detect_languages()`, and
`QueryEngine.preanalysis()` for the core workflow. Record the selected runtime
and check optional APIs before using them.

`taint-trace` uses `trailmark>=0.8.0` from the package index and checks the
required graph APIs directly. Its launcher needs `uv`; native taint analyzers are
separate dependencies. See the [backend catalog](skills/taint-trace/references/catalog.md)
for language routes and capability requirements.

## Compatibility

See the [shared compatibility guide](references/compatibility.md) for supported
minimums, runtime selection, newer APIs, and graph/snapshot migration rules.
The runtime requirements allow newer 0.x releases and 1.0. The helpers check
the capabilities they use. Tests exercise published releases through 0.10.0
and simulate future version strings against the current graph format.

### Changes in 0.14.0

The graph skills accept newer Trailmark versions and check the APIs each
workflow needs. `graph-evolution` now saves the native diff, reports changes
to failure handling and build conditions, and compares caller traces for
selected origins. Use `--trace-pair` for a verified move. The review gate
flags missing evidence when it prevents a decision.

## Prerequisites

[Trailmark](https://pypi.org/project/trailmark/) ([source](https://github.com/trailofbits/trailmark)) must be installed:

```bash
uv tool install trailmark
# Python snippets: uv run --with trailmark python -   (a tool env is not importable)
```

## Skills

| Skill | Description |
|-------|-------------|
| `trailmark` | Build and query multi-language source/binary code graphs with pre-analysis passes, version feature gates, proxy nodes, type/reference queries, cross-language link configuration, and structural traversal helpers |
| `slicing-code-context` | Build bounded graph-informed source packets and delegate focused work to constrained subagents |
| `diagramming-code` | Generate Mermaid diagrams from code graphs (call graphs, class hierarchies, complexity heatmaps, data flow); v0.4 native diagram support is feature-gated |
| `crypto-protocol-diagram` | Extract protocol message flow from source code or specs (RFC, ProVerif, Tamarin) into sequence diagrams |
| `genotoxic` | Triage mutation testing results using graph analysis — classify survived mutants as false positives, missing tests, or fuzzing targets |
| `vector-forge` | Mutation-driven test vector generation — find coverage gaps via mutation testing, then generate Wycheproof-style vectors that close them |
| `graph-evolution` | Compare native graph evidence across two revisions, including failure handling, caller traces and build guards |
| `trailmark-review-gate` | Apply PASS/WARN/FAIL/UNKNOWN structural gate rules to branch, PR, fix, or release diffs |
| `mermaid-to-proverif` | Convert Mermaid sequence diagrams into ProVerif formal verification models |
| `audit-augmentation` | Project SARIF, weAudit, and v0.4 binary-analysis graph findings onto code graphs as annotations and subgraphs |
| `trailmark-finding-triage` | Triage one finding, SARIF result, weAudit annotation, suspicious function, or report excerpt with reachability, taint, privilege-boundary, and blast-radius evidence; `scripts/evidence_packet.py` builds the evidence for several file/line findings from one graph |
| `trailmark-variant-neighborhood` | Expand one seed issue into graph-derived variant candidates for variant-analysis, Semgrep, CodeQL, or manual review |
| `taint-trace` | Repair native modeling and precision gaps using graph and source evidence, then run an existing taint analyzer |
| `trailmark-summary` | Quick structural overview (auto-detected languages, entry points, dependencies) for vivisect/galvanize |
| `trailmark-structural` | Full structural analysis with all pre-analysis passes (blast radius, taint, privilege boundaries, complexity) |

## Taint Analysis Workflow

Invoke `/trailmark:taint-trace` for guidance or `/trailmark:taint-trace-run` for
staged inventory, capability fixtures, baseline, modeling, native analysis, and
reporting. Workflow arguments are a JSON object:

```json
{
  "target": ".",
  "languages": ["php"],
  "backends": {"php": "psalm"},
  "focus": ["execute_query"]
}
```

Languages default to `auto`; backend overrides and sink focus are optional.
The skill supplies its `skill_dir` when invoking the workflow; checkout users can
also supply that absolute skill directory explicitly. The workflow otherwise
resolves only known installed plugin caches.

Artifacts live under the target's `.trailmark/taint-trace/runs/`. Reports separate
analyzed, limited, skipped, and failed components and retain native findings,
traces, model provenance, and unresolved graph gaps. Trailmark provides structural
evidence; the native analyzer computes taint flows. Single-function analysis is
explicitly limited, and a fully skipped run cannot report success. The skill does
not execute the target application.

Models record a specific native modeling-gap hypothesis as well as source evidence.
Reports distinguish native warning records from unique flows and leave model benefit
unmeasured without comparison evidence. Startup controls cover backend-supported
discovery isolation; inspect explicit executable hooks before running analyzers.

Ordinary checks use deterministic fixtures. Enable native backend tests explicitly:
`TAINT_TRACE_PSALM`, `TAINT_TRACE_JOERN`, `TAINT_TRACE_SEMGREP`, and
`TAINT_TRACE_OPENGREP` select executable paths; `1` selects the executable on PATH
for Semgrep or OpenGrep. Run standalone capability contracts with the commands in
[artifact handling](skills/taint-trace/references/artifacts.md). The built-in Joern
probe covers 12 graphable languages and checks native cross-function traces and
context-specific escaping.
Psalm 5/6 retain explicit taint mode; Psalm 7 also supports its default combined
analysis and independently probed precise modeling features. The native CI matrix
runs Psalm 5.26.1, 6.20.10, 7.0.0, and 7.1.0 on PHP 8.3. Trailmark 0.8.0 supplies
PHP pipe invocation and partial-application reference support.

## Directory Structure

```text
trailmark/
├── .claude-plugin/
│   └── plugin.json
├── agents/
│   └── code-slice-worker.md          # Bounded worker, no repository tools.
│                                     # Dispatch as `trailmark:code-slice-worker`
├── README.md
├── references/compatibility.md
├── scripts/
│   ├── structural.py                 # Structural report with optional evidence file
│   └── trailmark_evidence.py         # Shared inventory sampling and limitations
├── workflows/
│   └── taint-trace-run.js            # /trailmark:taint-trace-run
├── tests/
│   └── taint-trace-run.test.mjs       # Staged lifecycle contracts
└── skills/
    ├── trailmark/                    # Core graph querying
    ├── slicing-code-context/         # Bounded source slicing and worker delegation
    ├── diagramming-code/             # Mermaid diagram generation
    │   └── scripts/diagram.py
    ├── crypto-protocol-diagram/      # Protocol flow extraction
    │   └── examples/
    ├── genotoxic/                    # Mutation testing triage
    ├── vector-forge/                 # Mutation-driven test vector generation
    │   └── references/
    ├── graph-evolution/              # Structural diff
    │   └── scripts/graph_diff.py
    ├── trailmark-review-gate/         # Structural review gates
    ├── mermaid-to-proverif/          # Sequence diagram → ProVerif
    │   └── examples/
    ├── audit-augmentation/           # SARIF/weAudit integration
    ├── trailmark-finding-triage/      # Single-finding evidence packets
    ├── trailmark-variant-neighborhood/ # Variant candidate neighborhoods
    ├── taint-trace/                  # Graph-backed native taint models and runner
    │   ├── references/              # Load only the selected backend
    │   └── scripts/                 # Context, capability, native evidence, validation
    ├── trailmark-summary/            # Quick overview for vivisect/galvanize
    └── trailmark-structural/         # Full structural analysis
```

## Related Skills

| Skill | Use For |
|-------|---------|
| `mutation-testing` | Guidance for running mutation frameworks (mewt, muton) — use before genotoxic for triage |
| `differential-review` | Text-level security diff review — complements graph-evolution's structural analysis |
| `audit-context-building` | Deep architectural context before vulnerability hunting |
| `variant-analysis` | Search for related candidates after trailmark-finding-triage identifies a repeatable root cause |
