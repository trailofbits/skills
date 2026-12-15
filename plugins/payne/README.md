# Payne

Payne reviews a project's design, tests, and existing maintenance issues at a
specific revision. It proposes changes and regression checks while leaving the
source and the issue tracker untouched. The name honors [Cecilia Payne-Gaposchkin](https://www.sciencehistory.org/education/scientific-biographies/cecilia-payne-gaposchkin/),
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

## What Payne reviews

Payne inventories one directory tree, fingerprints its contents, and builds a
single Trailmark graph. It records file coverage, cross-file calls, unresolved
calls and parser diagnostics. The graph helps connect code to tests. Unresolved
calls leave questions open.

The built-in [Contrarian review](skills/payne/references/contrarian.md) uses
three fresh contexts. The writer documents testable statements. The challenger
sees the statements and citations without the writer's argument. The adjudicator
reviews both accounts, records corrections, and proposes concrete follow-up.
A missing reader leaves the assessment partial. No other plugin is required.

### How the spot checks work

Payne runs the public [let-fate-decide drawing script](skills/payne/scripts/draw_cards.py)
once per fresh review. The 12 Houses spread selects distinct questions about
work already done. For example, a reader might check whether a passing test
uses the local package or a dependency. The major card's orientation directs
attention to ordinary use or exceptions. Only source evidence can settle a claim.

After the writer and again after the challenger, Payne sends up to three
questions to parallel readers. Each has one claim, at most three files and
90 seconds. The challenger sees no earlier spot checks. The adjudicator
must address each reported gap by ID. Unanswered questions keep the review
partial. A normal review takes five to nine reader calls before retries.
Resume preserves the draw, assignments and completed rounds.

### Inputs

- **Source.** The default scope is the working tree, including local edits and
  untracked files that Git does not ignore. Payne excludes symlinks and common
  build, cache and vendor directories. The manifest lists the exclusions.
  A revision argument checks HEAD. It never changes branches.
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
  retains the last 16 KiB. Without a suitable runner Payne records the gap.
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
| `report.md` | Conclusions, limitations, proposed fixes and regression checks |
| `assessment.json` | Inventory, graph summary, test and issue evidence, draw, reviews and spot checks |
| `manifest.json` | Scope, versions, timestamps, assignments, progress and next required step |

**Complete** means the review finished without a recorded coverage gap. Check
the test result and unresolved claims separately. **Partial** preserves useful
work when evidence or a reader is missing. **Blocked** means Trailmark could
not establish the required structural evidence.

To continue an interrupted review, supply its `assessment.json` as `resume` and
choose a new output parent. Payne checks the revision, scope and file contents,
then reuses the original evidence. Start fresh after changing sources, refreshing
issues, repairing a blocked collection or adding a test environment.

## Calcifier recipe

The [Python recipe](skills/payne/.calcifier/recipe.py) requires Python 3.13+
and [Calcifier 0.2.0](https://github.com/trailofbits/calcifier/releases/tag/v0.2.0).
Configure a `worker` using an [agent-config v1 file](https://github.com/trailofbits/calcifier/blob/v0.2.0/docs/providers.md).
Run from the plugin directory. Review the recipe and pinned helpers before
granting trust. Use `--trust` only for the reviewed version.
Set `PROJECT` and `FRESH_OUTPUT` to absolute paths. The recipe also accepts
`scope`, `revision`, `issues`, `draw`, `context` and `resume` as separate `--input name=value` arguments.
For example, add `--input image=golang:1.24 --input 'command=["go","test","./..."]'`
for a Go module that documents that command and has that image available locally.
The recipe saves each reader's JSON alongside the three primary artifacts.

```sh
recipe=skills/payne/.calcifier/recipe.py
calcifier lint "$recipe" --portable
calcifier exec "$recipe" --agent-config "$CONFIG" --trust \
  --input root="$PROJECT" --output-dir "$FRESH_OUTPUT"
```

For maintainers, edit the skill and its resources first. Keep the bundled
`draw_cards.py` byte-identical to the public let-fate-decide script in this
repository. A test checks for drift. Payne uses only its default draw function.
Regenerate with a configuration that also defines a `compiler` role.

```sh
calcifier calcify skills/payne/SKILL.md --agent-config "$CONFIG" --require-compiled
uv run --no-project --with pytest --with-requirements tests/requirements-test.txt python3 -m pytest -q tests
```

Inspect the reports on real inputs after regeneration. A successful compilation
only establishes that the recipe passed the compiler's checks. See the
[validation notes](tests/README.md) for two examples and their limitations.
