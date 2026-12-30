---
name: graph-evolution
description: >
  Compares Trailmark code graphs at two source code snapshots (git commits,
  tags, or directories) to surface security-relevant structural changes.
  Reviews failure propagation, error handlers, conditional compilation,
  caller paths, complexity, blast radius, taint and privilege boundaries.
  Use when comparing code between commits or tags, analyzing structural
  evolution, detecting attack surface growth, reviewing what changed between
  audit snapshots, or finding security-relevant changes that text diffs miss.
---

# Graph Evolution

Use the [shared compatibility guide](../../references/compatibility.md). Build
both revisions with the same Trailmark runtime and source-selection policy.
Rebuild version-bound snapshots after an upgrade. The graph diff helper rejects
exports with different recorded versions. If a legacy export lacks a version,
the helper warns. Confirm its provenance or regenerate the pair before reporting
changes.

## When to Use

- Comparing two git refs to understand what structurally changed
- Auditing a range of commits for security-relevant evolution
- Detecting new attack paths created by code changes
- Finding functions whose blast radius or complexity grew silently
- Identifying taint propagation changes across refactors
- Checking how a changed handler, discarded error or build guard affects a caller
- Pre-release structural comparison (tag-to-tag or branch-to-branch)

## When NOT to Use

- Line-level code review (use `differential-review` for text-diff analysis)
- Single-snapshot analysis (use the `trailmark` skill directly)
- Diagram generation from a single snapshot (use the `diagramming-code` skill)
- Mutation testing triage (use the `genotoxic` skill)

## Rationalizations to Reject

| Rationalization | Why It's Wrong | Required Action |
|-----------------|----------------|-----------------|
| "We just need the structural diff, skip pre-analysis" | Without pre-analysis, you miss taint changes, blast radius growth, and privilege boundary shifts | Run `engine.preanalysis()` on both snapshots |
| "Text diff covers what changed" | Text diffs miss new attack paths, transitive complexity shifts, and subgraph membership changes | Use structural diff to complement text diff |
| "Only added nodes matter" | Removed security functions and shifted privilege boundaries are equally dangerous | Review removals and modifications, not just additions |
| "Low-severity structural changes can be ignored" | INFO-level changes (dead code removal) can mask removed security checks | Classify every change, review removals for replaced functionality |
| "One snapshot's graph is enough for comparison" | Single-snapshot analysis can't detect evolution — you need both before and after | Always build and export both graphs |
| "Tool isn't installed, I'll compare manually" | Manual comparison misses what graph analysis catches | Install trailmark first |
| "The diff came back empty, so nothing changed structurally" | The default language is Python. A different language can yield empty results or a parse error. | Pass `--language` and check coverage for both snapshots |

---

## Prerequisites

Choose one installation for the comparison. For a standard uv tool
installation on macOS or Linux, use the following commands.
If Trailmark is missing, install it with `uv tool install trailmark` first.

```bash
TRAILMARK_BIN="$(uv tool dir)/trailmark/bin"
"$TRAILMARK_BIN/trailmark" --version
```

For a project environment, set `TRAILMARK_BIN` to its executable directory.
Confirm that the version recorded in both graphs matches the CLI.

## Where to Start

- For two Git refs, start at Phase 1.
- For two directories, start at Phase 2.
- For lightweight exports, recover the sources if possible. Phase 3 explains
  which comparisons the exports support.

## Workflow

```
Graph Evolution Progress:
- [ ] Phase 1: Create snapshots (git worktrees)
- [ ] Phase 2: Build, analyze and compare both graphs
- [ ] Phase 3: Inspect evidence and trace selected failures
- [ ] Phase 4: Interpret diff and generate report
- [ ] Phase 5: Clean up worktrees
```

### Phase 1: Create Snapshots

Use git worktrees to get clean copies of each ref without disturbing
the working tree.

```bash
# Create temp directories for worktrees
BEFORE_DIR=$(mktemp -d)
AFTER_DIR=$(mktemp -d)

# Create worktrees (run from repo root)
git worktree add --detach "$BEFORE_DIR" "{before_ref}"
git worktree add --detach "$AFTER_DIR" "{after_ref}"
```

If comparing two directories instead of git refs, skip this phase and
use the directory paths directly in Phase 2.

### Phase 2: Build and Compare Both Graphs

Use the directories from Phase 1 or set `BEFORE_DIR` and `AFTER_DIR` to the
two source trees. Keep the output outside both trees.

```bash
WORK_DIR=$(mktemp -d)
"$TRAILMARK_BIN/python" "{baseDir}/../../scripts/compare_evidence.py" \
    "$BEFORE_DIR" "$AFTER_DIR" --language auto --out "$WORK_DIR"
```

The helper runs pre-analysis on both graphs. It saves the native
`after.diff_against(before)` result in `trailmark_diff.json`, a review index
and coverage inventories in `review.json`, and two versioned graph exports.
Use the native result for all evidence, including unfamiliar fields.

Check the summaries, source selection, parse diagnostics, expected declarations
and unresolved calls on both sides. If auto detection missed a language,
rebuild both with the same explicit language or comma-separated list. Stop
and report failed builds or missing inputs. An inspected file can legitimately
contain zero declarations.

### Phase 3: Inspect Evidence and Explain Changes

Compare nodes, edges, entrypoints, annotations and subgraphs. Inspect the
following even when the call graph looks identical.

| Native field | Review question |
|---|---|
| `nodes.modified[].changes.error_evidence` | Did propagation, result checks, discards, handler exits or execution context change? |
| `nodes.modified[].changes.exception_events` | Which exception or handler changed? |
| `call_sites` | Did the call move into a different execution context or gain a conditional guard in its binding attributes? |
| `relationship_guards` | Which non-call relationship changed its build conditions? Compare endpoint IDs, kind and occurrence. |

Use `review.json` to find changed owners, then read the before and after
records. The call-site and relationship counts include both removals and
additions. Replacing one guard can contribute two records. A missing section,
a null evidence record and a recorded empty list carry different information.
Check `failure_diff_available` before interpreting an empty `failure_changes`.
Only `true` confirms the runtime can compare failure evidence. A caller trace
can still be available on an older runtime. Report gaps and limitations.
Binding confidence describes the destination. Guards describe when the
source occurrence exists. Neither establishes the active build configuration.

When a change can affect callers, identify the **origin** of the failure.
For example, moving `target()` outside a handler changes `app:caller` while
`app:target` still raises the exception. Repeat Phase 2 with
`--trace app:target`. Use one flag per selected origin. The helper requires
an exact node ID on each side and rejects a match by name or suffix alone.
If the origin moved, verify both declarations in the source and pass
`--trace-pair app:target moved:target` for that origin. The helper records
the mapping in `trace_pairs` and indexes the traces by the original ID.

Compare the two `error_trace` results in `review.json` at depth 8 and up to
100 paths per origin. In this example a path may change from `returned` to
`graph_boundary`. Report the observed outcomes, gaps, candidates and
truncation. A boundary leaves behavior beyond the graph unknown. Do not
infer a changed outcome from a line shift.

For a supplemental subgraph membership report, use the exports from Phase 2.

```bash
uv run "{baseDir}/scripts/graph_diff.py" \
    --before "$WORK_DIR/before_graph.json" \
    --after "$WORK_DIR/after_graph.json" > "$WORK_DIR/subgraph_diff.json"
```

If only lightweight exports are available, label the comparison partial.
They cannot reconstruct the full native evidence or caller traces.

### Phase 4: Interpret Diff and Generate Report

Use the native evidence and any supplemental subgraph changes to write the report.
See [references/report-format.md](references/report-format.md) for
the full template.

**Interpretation priorities (highest to lowest):**

1. **New tainted paths** — nodes entering the `tainted` subgraph,
   especially if they also appear in added edges targeting sensitive
   functions
2. **Privilege boundary changes** — new or removed trust transitions
   from the native entrypoint/edge diff plus the subgraph diff
3. **Attack surface growth** — new entrypoints, especially
   `untrusted_external`, from `trailmark_diff.json`
4. **Blast radius increases** — nodes entering `high_blast_radius`
5. **Complexity spikes** — CC increases > 3 on tainted or
   entrypoint-reachable nodes
6. **Structural additions** — new nodes and edges (review needed)
7. **Structural removals** — verify removed security functions were
   replaced

Cross-reference structural changes with `git diff {before_ref}..{after_ref}`
to add source-level context to findings.

**Severity classification:**

| Severity | Structural Signal |
|----------|------------------|
| CRITICAL | New tainted path to sensitive function, removed auth boundary |
| HIGH | New entrypoint + high blast radius, large CC increase on tainted node |
| MEDIUM | New trust-boundary-crossing edges, moderate CC increase |
| LOW | Added nodes without entrypoint reachability |
| INFO | Dead code removal, complexity reductions |

For detailed metric definitions, see
[references/evolution-metrics.md](references/evolution-metrics.md).

### Phase 5: Clean Up

Remove only worktrees created in Phase 1 after writing the report.

```bash
git worktree remove "$BEFORE_DIR"
git worktree remove "$AFTER_DIR"
```

---

## Diff Reference

```
"$TRAILMARK_BIN/trailmark" diff --json --language auto BEFORE AFTER
uv run {baseDir}/scripts/graph_diff.py [OPTIONS]
```

Always specify `--language`. The default is `python`. Use `auto` to merge
supported languages or an explicit list such as `python,rust` to keep the
scope fixed. Confirm coverage on both sides before interpreting an empty diff.

The CLI can also show the native comparison. Review node, edge and entrypoint
changes alongside error, call-site and conditional evidence where available.

Use `graph_diff.py` to inspect changes in pre-analysis subgraphs such as
`tainted`, `high_blast_radius` and `privilege_boundary`.

| Argument | Default | Description |
|----------|---------|-------------|
| `--before` | required | Path to the "before" graph JSON |
| `--after` | required | Path to the "after" graph JSON |
| `--indent` | `2` | JSON output indentation |

`graph_diff.py` input format: Trailmark JSON exports from `engine.to_json()`.
`graph_diff.py` output: JSON structural diff for nodes, edges, and subgraphs.

---

## Quality Checklist

Before delivering the report:

- [ ] Both graphs built successfully (check summaries)
- [ ] Pre-analysis ran on both snapshots
- [ ] Native diff reviewed, including call sites, failures, guards and coverage gaps
- [ ] Trace outcomes and limitations recorded for affected callers
- [ ] All subgraph changes interpreted (tainted, blast radius, etc.)
- [ ] Critical findings include evidence (node IDs, edge diffs)
- [ ] Severity levels assigned to all findings
- [ ] Source-level context added via git diff cross-reference
- [ ] Worktrees cleaned up (or temp dirs removed)
- [ ] Report written to `GRAPH_EVOLUTION_*.md`

---

## Integration

**trailmark skill:**
Phase 2 uses the trailmark API for graph building and pre-analysis.
All trailmark query patterns work on either snapshot's engine.

**differential-review skill:**
Use graph-evolution for structural analysis, differential-review for
line-level code review. The two are complementary — graph-evolution
finds attack paths that text diffs miss, while differential-review
provides git blame context and micro-adversarial analysis.

**trailmark-review-gate skill:**
Use trailmark-review-gate after graph-evolution when a branch, pull request,
fix commit, or release diff needs a PASS/WARN/FAIL/UNKNOWN structural review
packet. The gate applies deterministic review rules to graph-evolution output;
it does not replace human review.

**genotoxic skill:**
If graph-evolution reveals new high-CC tainted nodes, feed them to
genotoxic for mutation testing triage.

**diagramming-code skill:**
Generate before/after diagrams to visualize structural changes.
Use `call-graph` or `data-flow` diagrams focused on changed nodes.

---

## Supporting Documentation

- **[references/evolution-metrics.md](references/evolution-metrics.md)** —
  What each structural metric means and why it matters for security
- **[references/report-format.md](references/report-format.md)** —
  Report template, severity classification, and example findings
