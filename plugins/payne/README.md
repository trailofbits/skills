# Payne

![A telescope and prism split starlight into the letters PAYNE](payne.svg)

**Pipeline for Auditing Your Next Experiment**

Payne reviews a project's design, tests, and existing maintenance issues at a
specific revision. It proposes changes and regression checks while leaving the
source and the issue tracker untouched.

The name honors [Cecilia Payne-Gaposchkin](https://www.sciencehistory.org/education/scientific-biographies/cecilia-payne-gaposchkin/),
who used stellar spectra to determine what stars contain.

## Start a review

Install the `payne` plugin from the Trail of Bits marketplace. Use the
[payne skill](skills/payne/SKILL.md) in Claude Code or Codex. You need Git for a
versioned checkout, uv, Python 3.11 or newer, and the public
[Trailmark CLI](https://github.com/trailofbits/trailmark) on your PATH.

```sh
uv tool install trailmark
trailmark --version
```

For example, from a checkout of Go at revision `0b9bcbc58c4c`:

> Use Payne to review src/encoding/csv. Check the documented column numbering
> against the reader and its tests, including issue #62147. Save the report
> outside the checkout. Use my local Go image for the documented package tests.

A [source citation](https://github.com/golang/go/blob/0b9bcbc58c4cf127d5a42989d08cc0236faa71cc/src/encoding/csv/reader.go#L70)
establishes that the column is a one-based byte index. The closed state of
[issue #62147](https://github.com/golang/go/issues/62147) alone cannot establish
which convention this version documents.

Payne asks what would look the same if a claim were false. A reader that
counted characters would pass the same ASCII tests as one that counted bytes.
Which input would separate the two? In `é"x`, the quote is the second character
and starts at byte three in UTF-8. A regression test can now distinguish them.

## What Payne reviews

Payne inventories one directory tree, fingerprints its contents, and builds a
single Trailmark graph. It records file coverage, cross-file calls, unresolved
calls and parser diagnostics. The graph helps connect code to tests. Unresolved
calls leave questions open.

### How Payne covers a project

Payne starts with an [independent overview](skills/payne/references/coverage.md)
of the public contract. The reader selects up to three examples, starting
with your priorities. Each example pairs a concrete input with a documented
expectation and identifies one or two implementation files. An unsupported
priority stays open. Component readers work independently from related groups
of at most six files. Frequent calls help group files together. Path order breaks ties and
keeps disconnected files, tests and documentation in scope.

Component readers cite a line and explain what it establishes for **each file**.
For empty files, they explain the file's role and Payne verifies its size.
When they cannot assess a file, they explain the omission. The report counts
files with review evidence separately from files that Trailmark parsed.

Integration readers compare two or three groups at a time against the
overview. They trace calls between groups, citing both ends, and look for
assumptions that disagree. For example, a parser may return a byte offset
while its caller uses that offset as a character index. Both components could
pass their own ASCII tests. The next reader considers a larger group until
one review spans the scope. For a single component, the writer compares the
two perspectives directly.

Payne reserves room for one early integration review in each group of nine
survey calls when a call or example connects components. It favors the selected
examples in order, then the most distinct directed file pairs. The original
plan breaks ties. Other components can wait
for the next invocation. The report shows integration progress separately
because citing every file can leave a call between groups unchecked.

Each concern gets an ID. The writer carries every ID into a testable maintenance
claim for the [Contrarian review](skills/payne/references/contrarian.md).
The challenger sees the claims and citations without the earlier reviews.
The adjudicator considers both accounts, records corrections, and proposes
fixes and regression checks. No other plugin is required.

For each example the writer follows the input through the relevant components.
What would the user see? Which observation distinguishes that result from a
plausible alternative? Would an existing assertion catch the difference?
The reader predicts how the same assertion would fare with each implementation.
Payne compares those predictions. If both pass or both fail, the assertion
misses the difference.
The adjudicator decides whether the source supports or contradicts the
expectation, or leaves it unresolved. The report separates these judgments
from evidence of execution. Payne can confirm a failed assertion from a matching
pytest traceback. A passing suite, a named test or an incomplete log leaves
execution of the particular assertion unconfirmed.

### How the spot checks work

Payne runs its [adaptation of let-fate-decide](skills/payne/scripts/draw_cards.py)
once per fresh review. The 12 Houses spread selects distinct questions about
work already done. For example, a reader might check whether a passing test
uses the local package or a dependency. The major card's orientation directs
attention to ordinary use or exceptions. Only source evidence can settle a claim.

After the writer and again after the challenger, Payne sends up to three
questions to parallel readers. Each has one claim, at most three files and
90 seconds. The challenger sees no earlier spot checks. The adjudicator
must address each reported gap by ID. Unanswered questions keep the review
partial. These checks and the three principal readers take five to nine calls
in addition to the coverage reviews. A 20-file project needs eight coverage
readers (one overview, four components, three integrations), for a total of
13 to 17 calls before retries. Resume preserves completed batches and the draw.

### Inputs

- **Priorities.** Optionally supply a UTF-8 JSON file with one to three distinct
  strings of up to 500 characters each, in order of importance. For example,
  `["Column numbering for a field after a multibyte character"]`. The overview
  uses documentation and tests to fill remaining slots when possible.
- **Source.** The default scope is the working tree, including local edits and
  untracked files that Git does not ignore. Payne excludes symlinks and common
  build, cache and vendor directories. The manifest lists the exclusions.
  A revision argument checks HEAD. It never changes branches. Payne labels
  a directory outside Git `unversioned` and a branch awaiting its first
  commit `unborn`. A broken HEAD stops the review.
- **Issues.** Supply a local JSON export, or use the default read-only GitHub
  lookup for the checkout's origin with an authenticated `gh`. The lookup covers
  the 100 most recently updated issues and up to ten linked pull requests each.
  Truncation is a coverage gap. To limit scope to a specific issue, save a
  JSON array with `number`, `title`, `state` (`OPEN` or `CLOSED`), `body`, and `url`.
  An empty array explicitly supplies no issues.
- **Tests.** Specify a trusted local Docker image and the documented test
  command as an argument array. Payne runs it from `/project` against a disposable
  copy that preserves repository-relative paths. Include required manifests in
  the selected scope. The container has no network and cannot pull images.
  Choose an image with dependencies already installed. Set `TMPDIR` to a
  Docker-shared directory if needed. The timeout is ten minutes and the log
  retains the last 16 KiB. If the log exceeds that limit, Payne records the
  omitted byte count and keeps the review partial. Without a suitable runner
  Payne records the gap.
  To verify execution, Payne looks for individual results from `go test -v`
  or a summary from `python -m unittest`, `pytest` or `python -m pytest`.
  It also recognizes commands prefixed with `env NAME=value`. For Go, use
  `-count=1` to avoid cached results. Empty or skipped suites, unrecognized
  commands and missing results leave the run **inconclusive**. The assessment
  preserves the exit code and output and stays partial. A failing test still
  provides evidence. When unittest reports only failures or errors, Payne
  checks the tracebacks for the test method or teardown. A skip may refer to
  one subtest. Payne looks for a positive result elsewhere and leaves the
  evidence open if the output shows only skips. If one Go package runs tests
  and another fails to build, Payne records the failed command and a gap for
  the build failure or for the log that could no longer show it.
- **Privacy.** Issue bodies, source excerpts and test output can reach the
  configured model and the local report. Choose appropriate inputs and a
  private output directory. Review artifacts before sharing them.

### Working with other public skills

If you already have a dossier from `audit-context-building`, pass it as
`context` (a UTF-8 file of up to 32,000 characters). The writer follows up on
assumptions and open questions in the current source. A dossier cannot replace
source citations. To replay a spread from `let-fate-decide`, pass its default
12 Houses JSON as `draw`. Omit both inputs when resuming.

When a named pull request or commit warrants a historical comparison,
`regression-hunt` can take that change and the disputed behavior. For a
separately authorized repair, give `patching-bugs` one known bug, the source
revision, its evidence and the recommended regression check. Payne stops at
the proposal. Both follow-ups are separate workflows.

## Read the result

Each output parent contains a directory keyed by revision and source fingerprint.

| File | Contents |
| --- | --- |
| `report.md` | Coverage, conclusions, limitations, proposed fixes and regression checks |
| `assessment.json` | Inventory, graph summary, review groups, file observations, test and issue evidence, draw and decisions |
| `manifest.json` | Scope, versions, timestamps, coverage counts, files without evidence and next required step |

**Complete** means all assigned reviews finished, every file has a component
observation backed by a citation or a verified empty file, every selected
example has a decision supported by evidence, and no recorded gap
remains. A citation establishes which line a
reader considered. It cannot establish that the reader found every mistake.
Check the test result separately. **Partial** preserves useful work when evidence
or a reader is missing. **Blocked** means Trailmark could not establish the
required structural evidence.

To continue an interrupted review, supply its `assessment.json` as `resume` and
choose a new output parent. Repeat the original root and scope. Payne checks
the revision, scope, file contents and executable permissions before reusing
the evidence. It checks the saved draw, reconciles parse diagnostics and
omitted files with the recorded gaps, verifies the issue records and checks
test results against the saved command, exit code and output. Start fresh if a checkpoint
lacks this evidence or after changing sources, refreshing
issues, repairing a blocked collection or adding a test environment.

Payne 0.1.0 writes schema 3 checkpoints. Use `resume` to continue one of
these reviews. To repeat the reader rounds with the
same evidence, supply `reuse_collection` instead. This accepts schema 2 or 3
and revalidates the collection before scheduling a fresh overview. Neither
option changes the original run. Resume keeps the saved priorities. With
`reuse_collection`, supply new priorities or let the overview select examples.
The checkpoint schema is independent of the plugin version.

## Calcifier recipe

The [Python recipe](skills/payne/.calcifier/recipe.py) requires Python 3.13+
and [Calcifier 0.2.0](https://github.com/trailofbits/calcifier/releases/tag/v0.2.0).
Configure a `worker` with the `read` capability using an [agent-config v1 file](https://github.com/trailofbits/calcifier/blob/v0.2.0/docs/providers.md).
Run from the plugin directory. Review the recipe and pinned helpers before
granting trust. Use `--trust` only for the reviewed version.
Set `PROJECT` and `FRESH_OUTPUT` to absolute paths. The recipe also accepts
`scope`, `revision`, `issues`, `draw`, `context`, `priorities`, `resume` and `reuse_collection`
as separate `--input name=value` arguments.
For example, add `--input image=golang:1.24 --input 'command=["go","test","-v","-count=1","./..."]'`
for a Go module that documents that command and has that image available locally.
The recipe runs up to three readers at once. Each invocation allows 18 calls
and one hour. It reserves nine calls for the principal readers and spot checks.
If the next coverage batch would exceed its allowance, the recipe returns the
partial report and a resume path. Repeat the original `--input root=PATH` and
any `--input scope=SUBDIRECTORY`. Add `--input resume=PATH` and choose a new
output directory. If the controller rejects a reader's evidence, the recipe
reports the error and the path to the last saved assessment.
The assessment keeps the full review history.
`survey.json` holds the most recent coverage batch from that invocation.

```sh
recipe=skills/payne/.calcifier/recipe.py
calcifier lint "$recipe" --portable
calcifier exec "$recipe" --agent-config "$CONFIG" --trust \
  --input root="$PROJECT" --output-dir "$FRESH_OUTPUT"
```

For maintainers, edit the skill and its resources first. The bundled draw
preserves the default spread from the [public script](https://github.com/trailofbits/skills/blob/98b01ec8ffb376e942daf85678a400321cc08613/plugins/let-fate-decide/skills/let-fate-decide/scripts/draw_cards.py).
Use the public plugin for `--content` readings. Payne only needs card identities
and orientations. Regenerate the recipe with a configuration that also defines
a `compiler` role.

```sh
calcifier calcify skills/payne/SKILL.md --agent-config "$CONFIG" --require-compiled
bash tests/run-all.sh
```

Inspect the reports on real inputs after regeneration. A successful compilation
only establishes that the recipe passed the compiler's checks. See the
[validation notes](tests/README.md) for examples and their limitations.
