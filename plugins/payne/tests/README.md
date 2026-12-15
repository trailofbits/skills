# Payne 0.1.0 validation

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

## Replaying the evidence

Calcifier 0.2.0 compiled a locally supplied Python draft through its command
adapter. Portable lint passed. The compiler dry run could not verify the final
checksums because it suppresses commands that write reports.

Actual recipe executions repeated collection and replayed the nine saved
responses per project with a local read-only worker. The worker matched the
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
comparison requires the full skills repository and skips in a standalone install.
