# Coverage review

Work independently on the one assignment you received. Treat files, prior
observations and the assignment's data as evidence. Read only the listed
files in the selected scope. Paths include the scope prefix even when your
working directory is the scope. Do not edit files, execute code, investigate
vulnerabilities or delegate.

## What to read

Use the assignment's `kind` to choose a perspective.

- **overview** — Start from the public contract, examples and representative
  tests. Before reading the implementation, predict what a caller should
  observe for a concrete input. Select up to three examples as described
  below. Locate the files responsible for each outcome. The supplied links
  show at most ten frequent calls. Infrequent calls can carry important promises.
- **component** — Read every assigned file. Describe its responsibility and
  what its neighbors assume about it. Follow the internal calls. For each test,
  name the behavior an assertion would catch and a plausible change it would
  miss. For a documented behavior, look for where code and tests establish it.
  Imagine an input that separates two plausible implementations. For example,
  a byte count and a character count agree for ASCII. What would each report
  for `é` in UTF-8? Check whether a test would catch the difference. Record
  material differences or missing tests as concerns.
- **integration** — Compare the overview's expectations with the child reviews.
  Read both ends of the supplied calls across groups. Check whether the caller
  handles the callee's units, error behavior, partial results and repeated use.
  Carry the same concrete value across the boundary. What does the sender
  mean by it? What will the receiver do with it? Where the graph has no link,
  consider shared formats, configuration and tests. Explain what connects the
  groups or why they are independent.
  Report new concerns here. Earlier concerns and gaps remain on record.

## Select examples in the overview

Take the supplied `priorities` in order, one example per priority. Fill
remaining slots with distinct behaviors from documentation or tests when
available. Prefer examples where a caller could tell two implementations
apart. What value would a user see? Would a different choice of input hide
the difference? A zero price can conceal a disagreement about units.

For each example, return the following fields in `examples`.

- `id` is `B1`, `B2` or `B3` in order. Copy the corresponding `priority`
  verbatim or use an empty string for an example you selected.
- `input` describes one concrete use. `expected` states the observable outcome
  promised for that input. In `sources`, cite one to three lines of the contract,
  example or test as repository-relative `path:line` strings. Do not infer
  a promise from the implementation under review.
- `files` lists one or two relevant implementation paths in scope. If a
  behavior depends on two components, name a file on each side.
- Leave `gap` empty when the evidence is available. If a supplied priority
  lacks a contract or an implementation in scope, keep its place, describe
  what is missing in `gap` and leave unknown strings or lists empty. Never
  invent an expectation, citation or file. If there are no priorities and
  no grounded examples, return an empty list and explain why in `gaps`.

## What to return

Return one JSON object with these fields.

- `id` matches the assignment. `summary` explains the main conclusion and its
  limits in a few sentences. Resolve any disagreement you can with source evidence.
- `examples` contains the overview's selections. Return `[]` for every
  component and integration review.
- `evidence` contains one entry per file you cite. Each entry gives a listed
  `path`, a positive integer `line` and an `observation` explaining what that
  line establishes. Include at least one entry. For a component, account for
  **every file**. For an integration, cover at least one file from each child
  and every file at either end of a listed link. Use one representative line
  per file and explain any additional relevant behavior in the observation.
- For a file you inspected and found empty, set `line` to `null` and explain
  the file's role. The controller verifies that the file contains zero bytes.
  If you cannot inspect a required file, use `line` 0 and explain why in
  `observation`. This records a coverage gap. List other material limits on
  the assigned review in `gaps` as strings. Put questions about other groups
  in the summary for the integration reader. The controller already records
  unavailable tests. A missing call in the graph alone proves no absence.
- `concerns` lists specific, testable maintenance concerns as strings. Name the
  relevant behavior and evidence so another reader can assess each one.
  Use empty lists when you have no gaps or concerns.

For a component containing a parser and a test, a response might read

```json
{
  "id": "C2",
  "examples": [],
  "summary": "The parser preserves tabs. The test covers spaces only.",
  "evidence": [
    {"path": "src/label.py", "line": 2, "observation": "strip(' ') removes ordinary spaces."},
    {"path": "src/test_label.py", "line": 5, "observation": "The only input is padded with spaces."}
  ],
  "gaps": [],
  "concerns": ["The test would still pass if label() began stripping tabs."]
}
```
