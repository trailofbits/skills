# /// script
# requires-python = ">=3.12"
# dependencies = ["trailmark>=0.5"]
# ///
"""Compare two source directories in one runtime and save the complete native evidence."""

from __future__ import annotations

import argparse
import json
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from trailmark.query.api import QueryEngine

from trailmark_evidence import collect_evidence, inline_evidence


def _save(path: Path, data: Any) -> None:
    with path.open("w", encoding="utf-8") as output:
        json.dump(data, output, indent=2)
        output.write("\n")


def _count(diff: dict, section: str) -> int | None:
    if section not in diff:
        return None
    return sum(len(diff[section][side]) for side in ("added", "removed"))


def _probe_failure_diff() -> bool:
    """Exercise a known execution-context change without running any source code."""
    with TemporaryDirectory(prefix="trailmark-probe-") as tmp:
        engines = []
        for side, prefix in (("before", "await "), ("after", "")):
            folder = Path(tmp, side)
            folder.mkdir()
            (folder / "probe.py").write_text(f"async def run(): {prefix}work()\n", encoding="utf-8")
            engine = QueryEngine.from_directory(str(folder), language="python")
            summary = engine.summary()
            if summary.get("functions") != 1 or summary.get("parse_diagnostics"):
                raise RuntimeError("Incomplete Python probe")
            engines.append(engine)
        diff = engines[1].diff_against(engines[0])
        return any("error_evidence" in node["changes"] for node in diff["nodes"]["modified"])


def review(
    diff: dict,
    engines: dict[str, QueryEngine],
    origins: list[str],
    trace_pairs: dict[str, str] | None = None,
) -> dict:
    """Index review targets without discarding unknown fields from the original diff."""
    limitations = []
    failures = {}
    for node in diff["nodes"]["modified"]:
        changes = node["changes"]
        fields = sorted(changes.keys() & {"error_evidence", "exception_events"})
        if fields:
            failures[node["id"]] = fields
        if "error_evidence" in changes:
            for side, facts in changes["error_evidence"].items():
                if facts is None:
                    limitations.append(f"{node['id']} has no recorded failure evidence {side}")
                elif facts.get("gaps"):
                    limitations.append(f"{node['id']} has failure evidence gaps {side}")

    # An empty diff cannot distinguish support from an older runtime. Caller
    # traces and native error diffs first appeared in separate revisions.
    available: bool | None = any("error_evidence" in fields for fields in failures.values())
    if not available:
        try:
            available = _probe_failure_diff()
        except Exception as exc:
            available = None
            limitations.append(f"Native error_evidence probe failed ({type(exc).__name__})")
        if available is False:
            limitations.append("Native diff lacks error_evidence")

    trace_pairs = trace_pairs or {}
    traces: dict[str, dict[str, Any]] = {origin: {} for origin in [*origins, *trace_pairs]}
    for side, engine in engines.items():
        trace = getattr(engine, "error_trace", None)
        if not callable(trace):
            limitations.append(f"error_trace unavailable {side}")
        for origin, pair in traces.items():
            requested = trace_pairs.get(origin, origin) if side == "after" else origin
            result = trace(requested, max_depth=8, max_paths=100) if callable(trace) else None
            # The interactive query API also accepts suffixes and bare names.
            # A returned namesake cannot stand in for a deleted origin.
            if result and result.get("node_id") != requested:
                limitations.append(
                    f"{requested} has no exact trace {side} "
                    f"(lookup returned {result.get('node_id')!r})"
                )
                pair[side] = None
                continue
            pair[side] = result or None
            if not result:
                limitations.append(f"{requested} has no trace evidence {side}")
            elif result.get("gaps") or result.get("truncated"):
                limitations.append(f"{requested} has incomplete trace coverage {side}")
    for section in ("call_sites", "relationship_guards"):
        if section not in diff:
            limitations.append(f"Native diff lacks {section}")
    return {
        "trailmark_version": version("trailmark"),
        "failure_diff_available": available,
        "failure_changes": failures,
        "call_site_changes": _count(diff, "call_sites"),
        "relationship_guard_changes": _count(diff, "relationship_guards"),
        "traces": traces,
        "trace_pairs": trace_pairs,
        "limitations": limitations,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--language", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--trace", action="append", default=[], metavar="ID", help="Exact origin ID on both sides"
    )
    parser.add_argument(
        "--trace-pair",
        nargs=2,
        action="append",
        default=[],
        metavar=("BEFORE_ID", "AFTER_ID"),
        help="Exact origin IDs for a verified move or rename",
    )
    args = parser.parse_args()
    trace_pairs = {}
    for before, after in args.trace_pair:
        if before in args.trace or before in trace_pairs:
            parser.error(f"Multiple trace requests for {before}")
        trace_pairs[before] = after
    engines = {}
    coverage = {}
    for side, folder in (("before", args.before), ("after", args.after)):
        engine = QueryEngine.from_directory(folder, language=args.language)
        engine.preanalysis()
        summary = engine.summary()
        inspected = summary.get("source_files")
        if inspected == 0:
            parser.error(f"Trailmark inspected zero source files in {folder}")
        if inspected is None and not summary.get("total_nodes"):
            parser.error(f"Trailmark cannot establish source coverage for {folder}")
        engines[side] = engine
        coverage[side] = {"summary": summary, **collect_evidence(engine)}
    diff = engines["after"].diff_against(engines["before"])
    index = review(diff, engines, args.trace, trace_pairs)
    index["language"] = args.language
    index["coverage"] = coverage
    for side, evidence in coverage.items():
        if evidence["summary"].get("source_files") is None:
            index["limitations"].append(f"Inspected file count unavailable {side}")
    args.out.mkdir(parents=True, exist_ok=True)
    for side, engine in engines.items():
        graph = json.loads(engine.to_json())
        graph["trailmark_version"] = index["trailmark_version"]
        _save(args.out / f"{side}_graph.json", graph)
    _save(args.out / "trailmark_diff.json", diff)
    _save(args.out / "review.json", index)
    print(json.dumps({side: inline_evidence(data) for side, data in coverage.items()}, indent=2))


if __name__ == "__main__":
    main()
