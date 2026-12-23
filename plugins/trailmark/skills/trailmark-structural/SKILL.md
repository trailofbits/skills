---
name: trailmark-structural
description: "Runs full Trailmark structural analysis by building a graph, running `preanalysis()`, and reporting hotspots, taint, blast radius, privilege boundaries, attack surface, proxy counts, type/reference summaries, entrypoint evidence, and source-coverage diagnostics when available. Use when vivisect needs detailed structural data for a target. Triggers: structural analysis, blast radius, taint analysis, complexity hotspots, proxy nodes, type references."
allowed-tools: Bash Read Grep Glob
---

# Trailmark Structural Analysis

Use the [shared compatibility guide](../../references/compatibility.md) for
runtime selection, current APIs, and upgrade-sensitive node identities.

Builds a Trailmark graph and runs `engine.preanalysis()` to compute all
four pre-analysis passes. Optional methods enrich the same output on newer
releases; missing methods are reported as unavailable, not as empty evidence.

## When to Use

- Vivisect Phase 1 needs full structural data (hotspots, taint, blast radius, privilege boundaries)
- Detailed pre-analysis passes for a specific target scope
- Generating complexity and taint data for audit prioritization
- Inspecting proxy/unresolved-call counts, subgraph edges, or type-reference
  summaries when Trailmark 0.4.0+ is installed

## When NOT to Use

- Quick overview only (use `trailmark-summary` instead)
- Ad-hoc code graph queries (use the main `trailmark` skill directly)
- Target is a single small file where structural analysis adds no value

## Rationalizations to Reject

| Rationalization | Why It's Wrong | Required Action |
|-----------------|----------------|-----------------|
| "Summary analysis is enough" | Summary skips taint, blast radius, and privilege boundary data | Run full structural analysis when detailed data is needed |
| "One pass is sufficient" | Passes cross-reference each other — taint without blast radius misses critical nodes | Run all four passes |
| "Tool isn't installed, I'll analyze manually" | Manual analysis misses what tooling catches | Report "trailmark is not installed" and return |
| "Empty pass output means the pass failed" | Some passes produce no data for some codebases (e.g., no privilege boundaries) | Return full output regardless |
| "A v0.4 field is always present" | Users may still have Trailmark 0.2.x installed | Probe with `hasattr()` before querying v0.4-only methods |

## Usage

The target directory is passed via the `args` parameter.

## Execution

Select a Python interpreter that already imports Trailmark. For a standard
`uv tool install trailmark` installation on macOS or Linux, set
`TRAILMARK_PYTHON="$(uv tool dir)/trailmark/bin/python"`. For a project
environment, use the absolute path to its Python executable. If neither is
available, report the missing runtime and stop. Leave installation to the user.

Set `STRUCTURAL_SCRIPT` to the absolute path of the bundled
[structural report helper](../../scripts/structural.py). Run it with the selected
interpreter. It detects languages and builds the graph in the same process.

```bash
"$TRAILMARK_PYTHON" "$STRUCTURAL_SCRIPT" "{args}"
```

To save complete source, diagnostic, call-resolution and entrypoint inventories,
add `--out <report.json>` with a path outside the target tree. The console shows
up to ten records from each inventory. The existing hotspot, proxy, attack
surface and subgraph samples stay bounded in both outputs. Use
`evidence_totals` to distinguish samples from complete lists and
`source_status_counts` to see how many paths the parser inspected or skipped.
Check `limitations` for missing coverage or failed queries. A null field
means the runtime lacked that evidence.

The output should include:
- `trailmark_version` from the interpreter that built this graph
- `languages`
- `summary`
- `preanalysis`
- `hotspots` (possibly empty)
- `proxy_nodes` (empty on v0.2.x or when there are no unresolved calls; on
  0.5.0+ may include `proxy.external:*` entries declared in
  `.trailmark/links.toml`)
- `subgraphs` with counts and sample IDs

On Trailmark 0.5.0+, `attack_surface` entries may carry an `attributes`
object (e.g. `solidity_visibility`, `solidity_overridden_by`). Pass it
through unchanged — downstream consumers use it to rank entrypoints.

Return the inline JSON even when a subgraph is empty. Include the path to the
full report if requested.
