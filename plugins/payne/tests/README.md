# Testing Payne

Run the suite from the repository root with Git, uv, Python 3.13+ and Go on
your path. The [runner](run-all.sh) installs pytest and Calcifier 0.2.0 in a
temporary environment. Check the skip summary if Go or Calcifier is missing.

```sh
plugins/payne/tests/run-all.sh -rs
plugins/payne/tests/run-all.sh -k 'checkout or fill_window or incidental_link'
plugins/payne/tests/run-all.sh -k 'function_adapter or same_teardown or issue_repository'
```

The controller tests use local stand-ins for Trailmark, Docker and GitHub.
The recipe runs a scripted worker. The runner fixtures execute small projects
under the local Go, pytest and unittest binaries. No model, Docker daemon or
live issue tracker is needed.

## What would look the same if the claim were false?

A checkout costs $1.25. The pricing function returns 125 cents. The formatter
expects dollars. The [checkout fixture](test_payne.py) holds the inputs and
ten helper tests fixed and runs a separate purchase test as a control.

| Implementation | Receipt | Helper failures | Purchase failures |
| --- | ---: | ---: | ---: |
| Pass cents directly to the formatter | $125.00 | 0 | 1 |
| Convert cents to dollars | $1.25 | 0 | 0 |
| Convert correctly but charge 100 cents | $1.00 | 5 | 1 |

The formatter tests supply their own prices. They miss both changes.
To measure reader accuracy, withhold the purchase test and show each reader
only one version. Score the predicted price, the assertion cited and acceptance
by the controller separately. In a local trial with `gpt-oss:20b`, writers
identified two of three wrong totals and all three correct totals. One accepted
answer predicted $1.25 for the broken checkout. Scripted responses can test
assignment and reporting, but cannot measure reader accuracy.

## Which work fits in nine calls?

The recipe repeats the same checkout with different numbers of unrelated
files. Ten directed pairs connect tests to helpers. The eleventh connects
checkout to pricing. The assigned reader must cite both ends of each pair.

| First run | Files cited | Integrations finished | Pairs cited |
| --- | ---: | ---: | ---: |
| 36 files | 36/36 | 2/3 | 11/11 |
| 37 files | 37/37 | 1/4 | 11/11 |
| 43 files | 41/43 | 1/4 | 11/11 |

All three runs stop at `resume`. The 37- and 43-file cases also verify the
remaining work and final decision. A separate 40-file case compares the CLI
and recipe reports byte for byte, both at the limit and after resume.

The [planner](test_payne_coverage_plan.py) and [survey](test_payne_survey.py)
tests vary call frequency independently of the number of distinct pairs. In
the eight-component case two ranked integrations each need three components
and one integration call. Schedule 5 fits both after the overview. The same
fixture checks that earlier checkpoints keep their original order.

## What counts as evidence?

| Tests | Independent check |
| --- | --- |
| [Runner records](test_payne_checks.py) | A file marker records whether the body ran. Vary skips, lazy returns, teardown, log truncation and printed summaries independently. Replay the records with conflicting commands or counts. |
| [Behavior comparisons](test_payne_behaviors.py) | Vary the assertion, prediction and failing input. A failure on a shared line may belong to another case. |
| [Inventory and graph](test_payne_structure.py) | Check tracked, ignored, nested and unversioned files. Vary node ownership, missing endpoints and diagnostics with the rest of the graph fixed. |
| [Issue and checkpoint identity](test_payne.py) | Keep the commit fixed while changing the root, fetch URL, issue repository or number. Exercise fresh collection, resume and reuse. |
| [Spot checks](test_payne_spot_checks.py) | Compare a fixed shuffle with the public draw and tie each response to its assigned claim. |

## Earlier checks on real projects

Each review used seven unchanged files from the linked revision, one exported
issue, Trailmark 0.8.0 and a saved draw. Both reports were partial. These
extracts lacked Git metadata and support conclusions only about the supplied files.

- [Calcifier](https://github.com/trailofbits/calcifier/tree/0db009b83ec7ffb5e47f0ccfbe6bf77a6638258a)
  and [issue 23](https://github.com/trailofbits/calcifier/issues/23). A test
  starting with an existing directory could not establish when the code
  created a missing one. The adjudicator cited a different test. One parse
  diagnostic and missing dependencies limited the review.
- [Go CSV](https://github.com/golang/go/tree/0b9bcbc58c4cf127d5a42989d08cc0236faa71cc/src/encoding/csv)
  and [issue 62147](https://github.com/golang/go/issues/62147). Both an empty
  selection and the package tests exited zero in an offline container.
  Only the latter supplied execution evidence. External examples imported
  the installed standard library.

These examples illustrate the [limits of the report](../README.md#read-the-result).
They do not estimate how often readers will catch an error.
