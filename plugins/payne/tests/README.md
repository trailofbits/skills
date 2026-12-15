# Payne validation

## Check the first nine survey calls

From the repository root, run the 37-file regression alone or repeat the
comparison across project sizes, including resume and the independent check
of the example itself.

```sh
plugins/payne/tests/run-all.sh -k 37-first --tb=short
plugins/payne/tests/run-all.sh -k checkout
plugins/payne/tests/run-all.sh -k 'behavior or assertion'
```

The [checkout fixture](test_payne.py) prices one item at 125 cents.
The receipt formatter expects dollars. All ten component tests pass, yet
`checkout(1)` displays $125.00 instead of $1.25. A separate copy of the
project adds an assertion for that purchase. Only that assertion fails.
Changing one line to convert cents to dollars makes all eleven tests pass.
The helper tests see the same inputs on both revisions.
In a separate control the checkout converts units correctly, but the price
changes to 100 cents. All five pricing tests and the purchase test fail.
The five formatter tests still pass because they supply their own amounts.

The recipe receives the same 11 directed call pairs at all three sizes.
One unrelated file, `label_24.py`, separates the two smallest projects. The first ten pairs
connect tests to individual helpers. The remaining pair connects checkout
to pricing. The offline worker checks the calls in each actual assignment
before returning a scripted response.

| Project and run | Files cited | Integration reviews finished | Pairs with both files cited by the assigned reader | Checkout call reviewed |
| --- | ---: | ---: | ---: | --- |
| 36 files, first run | 36/36 | 2/3 | 11/11 | Yes |
| 37 files, first run | 37/37 | 1/4 | 11/11 | Yes |
| 37 files, after resume | 37/37 | 4/4 | 11/11 | Yes |
| 43 files, first run | 41/43 | 1/4 | 11/11 | Yes |
| 43 files, after resume | 43/43 | 4/4 | 11/11 | Yes |

Previously, 37 files used eight calls and left no room for a batch of three.
The recipe cited every file and missed the checkout call. With 43 files,
the components alone would use all eight calls after the overview. Scheduling
the integration early leaves two unrelated files pending. All first runs
remain partial. The scripted worker tests assignment and citation coverage.

## Check the behavior comparison

The CLI and recipe tests also cover the checkout with the conversion present
and absent. The recipe starts from a schema 2 collection, discards the old
responses and accepts a new priority for the receipt total. Both routes
produce the same Markdown. Only the unconverted checkout contradicts the
contract. In both versions the formatter assertion is predicted to pass
with either implementation. The controller records that it misses the
difference. Only a matching traceback from the separate purchase test lets
Payne credit a particular failed assertion.

The tests exercise invalid and duplicate priorities, a missing contract,
citations outside the project, changes to an example on resume, and an
adjudicator correcting an apparent strength. Payne rejects a response that
omits an example. An unresolved comparison keeps the assessment partial.

### Separate reader accuracy from scheduling

To check the writer, pair each project size with its corrected copy. Keep
the same priority, draw, helper tests and survey observations. Withhold
the purchase test. Give each fresh reader just one snapshot and its
writer packet. Check that the paired inputs differ only in the conversion.
Score the predicted price, the assertion the reader credits, and acceptance
by the controller separately.

In a local run with `gpt-oss:20b`, Trailmark 0.8.0 and scripted survey
observations, writers identified two of three incorrect totals and all
three correct totals. Five of six records passed validation immediately.
One needed a citation correction. The accepted writer in the 36-file
mismatch predicted $1.25. The separate purchase test showed $125.00.
Some writers also credited the formatter test for detecting a change in
pricing. The 100-cent control above disproves that prediction.

These measurements cover one writer round on variations of a single
example. They say little about other projects or the final adjudication.

## Evidence checks

In an offline container, Go's CSV package returned exit code zero for both
`go test -run '^TestAbsent$' ./...` and `go test -v -count=1 ./...`. The first
printed `[no tests to run]`. Payne marked it inconclusive and accepted the
second run's individual test results. Python 3.12's `unittest discover`
returned five for an empty selection and zero for one passing test. Payne
also distinguished those runs.

Two Python cases each reported one test and one failure. The first assertion
failed in `setUp` before the test ran. The second failed in the test method.
Payne used the traceback to credit only the second case. In a two-package
Go module, one test passed and the other package failed to compile. Payne
recorded the failed command and a gap for the package that could not build.
When the passing package printed 21,000 extra characters after the build
failure, the retained log lost the diagnostic. The count of omitted bytes
kept the assessment partial.

Python can count one method and two skipped subtests. Individual passes
and tracebacks still count as evidence. One passing and one skipped subtest
produced the same output as the skipped subtest alone, even with `-v`.
Payne left that case inconclusive.

Copies of a completed review lost the gap for unavailable tests or partial
issue collection. The controller refused both checkpoints. It also stopped
when a Git branch contained a malformed reference or pointed to a missing
commit. A newly initialized repository still produced an inventory.

## Coverage reviews

A 12-file Python example modeled checkout at a stationery shop. The pricing
test expected 125 cents for a pencil. The receipt test supplied 1.25 dollars.
Neither test called checkout. The documented price was $1.25.

With Trailmark 0.8.0, Payne grouped the files into two components of six.
An overview reader and both component readers worked independently. The
overview reader identified a price of $125.00 at checkout. The receipt reader
identified a possible units mismatch but could not establish the units on
the pricing side. The integration reader traced the single call across
groups and confirmed that checkout forwarded cents to a dollar formatter.
The controller accepted evidence for all 12 files and passed nine concerns
to the writer, including overlapping observations about test coverage.

This exercise stopped before drafting claims. The readers examined source
and test assertions. The project tests did not run. One planted discrepancy
cannot establish how often these reviews detect real mistakes.

The offline regression suite uses scripted responses to isolate the coverage
rules. In a 20-file case, citing a file in the overview cannot replace a
missing component observation. One explicit omission keeps the review partial
at 19 of 20 even after resume and adjudication. A 40-file case crosses the
Calcifier reader allowance and compares the resumed report with the CLI report.
Separate tests account for all 122 directed file pairs in a 61-file graph.

## Two focused reviews

Both reviews used Trailmark 0.8.0, one exported issue and a saved
let-fate-decide spread. Each input contained seven unmodified files from
the indicated revision. These were extracts without Git metadata, so both
reports limit conclusions to the files supplied.

| Source | Evidence and limitations | Result |
| --- | --- | --- |
| [Calcifier](https://github.com/trailofbits/calcifier/tree/0db009b83ec7ffb5e47f0ccfbe6bf77a6638258a) and [issue 23](https://github.com/trailofbits/calcifier/issues/23) | Output preflight, its tests and recipe documentation. One parse diagnostic. The extract lacked the dependencies and modules needed for the documented test run. | Partial, three claims accepted. Clarify when directory exclusions apply. |
| [Go CSV](https://github.com/golang/go/tree/0b9bcbc58c4cf127d5a42989d08cc0236faa71cc/src/encoding/csv) and [issue 62147](https://github.com/golang/go/issues/62147) | Package sources, tests and license. The local tests passed in an offline Go container. The external examples import the installed standard library. | Partial, four claims accepted. Check partial records on errors and document carriage-return handling. |

Each review used a writer, challenger, six independent spot checks and an
adjudicator. The writer and challenger responses came from earlier independent
reads of the same snapshots. Fresh readers took the spot checks and adjudication.
From preparation to adjudication, the two overlapping runs took 111 seconds
for Calcifier and 107 seconds for Go. These times include coordination and
exclude the earlier reads.

Eleven checks supported the claim under review. One reader pointed out that a
test starting with an existing directory cannot prove when the code creates a
missing one. The challenger had also raised this objection. The adjudicator
explained which separate test supplies that evidence. Neither review required
a verdict change or left an unresolved claim. This small sample does not
establish whether randomized checks improve accuracy.

## Replaying the earlier evidence

Calcifier 0.2.0 compiled a locally supplied Python draft through its command
adapter. Portable lint passed. The compiler dry run could not verify the final
checksums because it suppresses commands that write reports.

Before schema 3, recipe executions repeated collection and replayed the
nine saved responses per project with a local read-only worker. The worker matched the
assignments to the recorded inputs. Both runs verified all three artifacts.
Replay took 1.10 seconds for Calcifier and 5.46 seconds for Go, including
the isolated Go test run. These times exclude model inference.

The Markdown and recipe routes produced byte-identical reports. The two JSON
artifacts matched after removing timestamps. No source edits or issue updates
were made. Provider configuration, trust records and run data stay outside
the plugin.

## Regression tests

Run the [plugin tests](../README.md#calcifier-recipe) with Python 3.13 or newer
to include the offline recipe test. The tests exercise a corrected overstatement
about whitespace, missing evidence, invalid citations, blocked collection,
interruption, changed sources and unresolved spot checks. They also require
the adjudicator to address a reported gap on the correct claim. The draw
comparison checks the entire default spread against the public script using
the same shuffle choices and card orientations.
