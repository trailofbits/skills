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

Payne fingerprints the selected files and builds one Trailmark graph. The
report separates files parsed, files readers examined and calls they traced
across files. A reader can cite every file and still miss a disagreement
between a caller and its callee.

1. The [overview reader](skills/payne/references/coverage.md) chooses up to
   three examples, starting with your priorities. Each pairs an input and a
   documented expectation with one or two implementation files. A priority
   without supporting evidence stays open.
2. Independent readers examine groups of up to six files. Frequent calls help
   group related files. Path order breaks ties and keeps disconnected files,
   tests and documentation in scope. For each file the reader cites a line,
   explains the role of a verified empty file or records an omission.
3. Integration readers compare two or three groups at a time. They cite both
   ends of each call between groups and check that the assumptions agree.
   The process repeats until one review spans the scope. With a single group,
   the writer compares the overview and the component review directly.
4. The writer turns each concern into a testable claim. A challenger sees the
   claims and citations independently of the earlier reviews. The adjudicator
   weighs both accounts and proposes fixes and regression checks. See the
   [review instructions](skills/payne/references/contrarian.md).

### How Payne spends nine survey calls

Each invocation allows nine survey readers, including the overview. Payne
starts with the highest-priority example that crosses components. It follows
both sides to their smallest shared review, counting shared prerequisites once.
A large comparison can continue after resume.

With the calls left, Payne fits other selected comparisons in priority order,
then integrations with the most distinct directed file pairs. It fills spare
slots with component reviews. For example, two integrations with three
components each fit exactly after the overview. If survey work remains,
`next` is `resume` and the controller withholds new assignments.

### How the spot checks work

After the writer and again after the challenger, up to three readers each
check one claim against at most three files in 90 seconds. The bundled
[draw](skills/payne/scripts/draw_cards.py) selects distinct questions once per
fresh review. A reader might ask whether a passing test used the local package
or an installed dependency. Only source evidence can settle the claim.

The challenger sees no earlier spot checks. The adjudicator must address each
gap by ID. The three main readers and both rounds of spot checks take five to
nine calls in addition to the survey. A 20-file project needs eight survey
readers, for a total of 13 to 17 calls before retries.

## Inputs

- **Source.** Select a local project and an optional relative subdirectory.
  Payne includes local edits and untracked files Git accepts. It skips
  symlinks and common build, cache and vendor directories. The manifest lists
  the exclusions. Submodules and nested repositories leave a gap. Review
  their checkouts separately. A supplied revision must match HEAD. A broken
  HEAD or an incomplete inventory stops the run.
- **Priorities.** Supply an optional UTF-8 JSON array of one to three distinct
  strings in priority order, each up to 500 characters. For example,
  `["Column numbering after a multibyte character"]`.
- **Issues.** By default, Payne uses authenticated `gh` and the fetch URL from
  `git remote get-url origin`. It requests the 100 most recently updated
  issues and up to ten linked pull requests per issue. Truncation leaves a
  gap. To select issues yourself, supply a JSON array of records with `number`,
  `title`, `state` (`OPEN` or `CLOSED`), `body` and `url`. Use `[]` for none.
  Exclude pull-request records. Web and REST issue URLs must match the issue
  number and any GitHub origin, including when the URL uses an explicit default
  port. A linked pull request can come from another repository.
- **Context and draw.** The writer can use an existing `audit-context-building`
  dossier (UTF-8, up to 32,000 characters). Verify its assumptions against the
  source. To repeat a draw, supply the default `let-fate-decide` 12 Houses JSON.
- **Privacy.** Issue bodies, source excerpts and test output can reach the
  configured model and the local report. Choose a private output directory
  and review the artifacts before sharing them.

### Running project tests

Provide a trusted local Docker image with dependencies installed and the
documented command as an argument array. Include the manifests in scope.
Payne verifies the contents and executable bits of each disposable copy
before running Trailmark or Docker. The container runs in `/project` without
network access or image pulls. Set `TMPDIR` to a Docker-shared directory if needed.

The timeout is ten minutes. Payne retains the last 16 KiB of output and
reports any omitted bytes. Without a suitable runner, omit both inputs.
Empty or skipped suites, unsupported commands and missing evidence leave
execution **inconclusive**. A mixed run can show both a test result and a gap.

| Runner | How to get useful evidence |
| --- | --- |
| `go test -v -count=1` | Use fresh verbose results. Payne matches framed test events to timed package results and fresh log headers. A package with skips cannot establish execution alone. Truncation or a failure hidden by a zero exit makes the run inconclusive. Avoid benchmarks, JSON output, explicit test logs and custom `-args`. |
| `python -m unittest` | Payne passes the original arguments to `unittest.main`. It records method outcomes, skipped methods and fixture skips separately. A cleanup error after a skipped method cannot establish that the test ran. |
| `pytest` or `python -m pytest` | Keep short or long tracebacks. Allow the temporary plugin to request its own JUnit report. Existing output settings, disabled JUnit, external option files and collection-only commands leave execution unconfirmed. |

A temporary [Python probe](skills/payne/scripts/runner_probe.py) checks method
entry without replacing an existing profiler. A synchronous wrapper can
return or discard a coroutine. Payne checks the selected callable and leaves
ambiguous results unconfirmed. With `FunctionTestCase`, a logging helper
cannot stand in for the supplied function. The pytest plugin preserves the
image or command's Python path and records counts and failure hashes before
discarding the XML.

### What an assertion establishes

For each example the writer predicts how the same assertion would fare in
the current implementation and a plausible alternative. Different results
distinguish the implementations. Equal results miss the difference. Payne
checks Python `assert` statements and common unittest and pytest checks against
the cited line. Where it cannot verify the syntax, it keeps the predictions
and reports an unknown effect.

A passing suite cannot establish that an individual assertion ran. To
contradict a predicted pass, Payne needs a matching pytest traceback and JUnit
failure for one observed case, with a single `assert` directly in that test's
body. Helpers, loops and parameterized cases can share a line across inputs.
Payne lists the cases that failed there in `coverage.behavior_tests[].failed_cases`
and leaves the individual example unconfirmed. It also abstains when it
cannot parse the source or the file exceeds 256 KiB.

## Read the result

Choose an output parent outside the entire Git worktree, even for a module.
Each run has a directory keyed by revision and source fingerprint.

| File | Contents |
| --- | --- |
| `report.md` | Coverage, conclusions, limitations, proposed fixes and regression checks |
| `assessment.json` | Inventory, graph, review history, test and issue evidence, draw and decisions |
| `manifest.json` | Scope, versions, timestamps, coverage counts, evidence gaps and next step |

**Complete** means all assigned reviews finished, each file has evidence,
each selected example has a supported decision and no recorded gap remains.
Check the test result separately. **Partial** preserves work while a reader
or evidence is missing. **Blocked** means Trailmark could not establish
structural evidence. Every concrete node needs an inspected source file.
A graph containing only unresolved symbols cannot establish coverage.

The report quotes significant whitespace and preserves command arguments.
A historical comparison can pass a named change to `regression-hunt`.
For a separately authorized repair, give `patching-bugs` the revision,
evidence and proposed regression check. Payne stops at the proposal.

### Continue or repeat a review

Use a fresh output parent, the same root and scope, and the saved
`assessment.json`. Omit `issues`, `image`, `command`, `context` and `draw`.

| Option | Saved evidence | Reader work |
| --- | --- | --- |
| `resume` | Schema 3 | Continue with the saved priorities, order and completed batches. |
| `reuse_collection` | Schema 2 or 3 | Start new readers with the current schedule and optional new priorities. |

Payne 0.1.0 writes schema 3. Both routes verify the checkout, Git origin,
inventory, graph, draw, issue records and test results. Equivalent GitHub
SSH and HTTPS origins work. Start fresh after moving the checkout, changing
forks or inputs, or repairing a blocked collection.

Older checkpoints missing the project digest or per-file node counts remain
partial. A missing or changed Python probe checksum preserves the original
record but leaves execution inconclusive. Recollect to close those gaps.
The command checksum detects changes to the image name and arguments. It
cannot authenticate checkpoints or identify a new image behind an old tag.

## Calcifier recipe

The [Python recipe](skills/payne/.calcifier/recipe.py) requires Python 3.13+
and [Calcifier 0.2.0](https://github.com/trailofbits/calcifier/releases/tag/v0.2.0).
Configure a `worker` with the `read` capability using an [agent-config v1 file](https://github.com/trailofbits/calcifier/blob/v0.2.0/docs/providers.md).
Run from the plugin directory. Review the recipe and pinned helpers before
granting trust. Use `--trust` only for the reviewed version.
Set `PROJECT` and `FRESH_OUTPUT` to absolute paths. Keep `FRESH_OUTPUT` outside
the entire checkout, even when `PROJECT` names one module. The recipe also accepts
`scope`, `revision`, `issues`, `draw`, `context`, `priorities`, `resume` and `reuse_collection`
as separate `--input name=value` arguments. For a directory named `-legacy`,
use `--input scope=-legacy` with Calcifier or `--scope=-legacy` with the controller.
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
