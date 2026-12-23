---
name: trailmark-summary
description: "Runs a Trailmark summary analysis on a codebase. Returns auto-detected languages, entry point count, and dependency list. Use when vivisect or galvanize needs a quick structural overview. Triggers: trailmark summary, code summary, structural overview."
allowed-tools: Bash Read Grep Glob
---

# Trailmark Summary

Use the [shared compatibility guide](../../references/compatibility.md) for
runtime selection and source-coverage expectations.

Runs `trailmark analyze --language auto --summary` on a target directory.
Accept newer Trailmark releases and preserve their language and source-file
coverage fields instead of reducing the result to an older schema.

## When to Use

- Vivisect Phase 0 needs a quick structural overview before decomposition
- Galvanize Phase 1 needs detected languages and entry point count
- Quick orientation on an unfamiliar codebase before deeper analysis

## When NOT to Use

- Full structural analysis with all passes needed (use `trailmark-structural`)
- Detailed code graph queries (use the main `trailmark` skill directly)
- You need hotspot scores or taint data (use `trailmark-structural`)

## Rationalizations to Reject

| Rationalization | Why It's Wrong | Required Action |
|-----------------|----------------|-----------------|
| "I can read the code manually instead" | Manual reading misses parser-based language detection, dependency data, and entry point enumeration | Use the installed Trailmark CLI |
| "Language detection doesn't matter" | Wrong language selection produces empty or partial analysis | Use Trailmark's parser-based detection or `--language auto` |
| "Partial output is good enough" | Missing any of the three required outputs (detected languages, entry points, dependencies) means incomplete analysis | Verify all three are present |
| "Tool isn't installed, I'll skip it" | This skill exists specifically to run trailmark | Report the installation gap instead of skipping |

## Usage

The target directory is passed via the `args` parameter.

## Execution

Use the installed CLI for both the version check and the summary. If the CLI
lives in a project environment, prefix both commands with `uv run --no-sync`.
Leave installation to the user. If no launcher works, report the failure and
stop. Preserve analysis errors instead of retrying with another runtime.

```bash
trailmark --version
trailmark analyze --language auto --summary "{args}"
```

Return the builder version and the full summary, including the `Languages:`,
`Entrypoints:` and `Dependencies:` lines. Preserve any source counts and parse
diagnostics. Report zero source files, missing fields, or a failed parse as
coverage gaps.

Older releases may omit `Languages:`. In that case, run the following with
the Python interpreter belonging to the same installation. For a standard
uv tool installation on macOS or Linux, use
`TRAILMARK_PYTHON="$(uv tool dir)/trailmark/bin/python"`.

```bash
"$TRAILMARK_PYTHON" - "{args}" <<'PY'
import json
import sys
from importlib.metadata import version

try:
    from trailmark.parse import detect_languages
except ModuleNotFoundError:
    from trailmark.query.api import detect_languages

print(json.dumps({"trailmark_version": version("trailmark"),
                  "languages": detect_languages(sys.argv[1])}))
PY
```

Only combine the results if the versions match. Report an empty language list
or an unavailable interpreter explicitly.
