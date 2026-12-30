"""Keep optional graph inventories complete on disk and bounded in console reports."""

from __future__ import annotations

import json
from collections import Counter

SAMPLE_LIMIT = 10
COVERAGE_WARNING = "An empty diagnostics list does not establish complete source coverage."


def collect_evidence(engine, *, include_candidates: bool = False) -> dict:
    """Distinguish missing or failed queries from queries returning no records."""
    names = ["source_policy", "parse_diagnostics", "call_resolution", "entrypoint_evidence"]
    if include_candidates:
        names.append("entrypoint_candidates")
    limitations = [COVERAGE_WARNING]
    evidence = dict.fromkeys(names)
    for name in names:
        query = getattr(engine, name, None)
        if not callable(query):
            continue
        try:
            value = query()
            json.dumps(value, allow_nan=False)
        except Exception as exc:
            limitations.append(f"{name} unavailable ({type(exc).__name__}): {str(exc)[:200]}")
        else:
            evidence[name] = value
    return {**evidence, "limitations": limitations}


def inline_evidence(report: dict) -> dict:
    """Keep full findings intact and report the original size of each sampled list."""
    result = report.copy()
    totals = {}

    def sample(fields: dict, name: str, prefix: str = "") -> None:
        records = fields.get(name)
        if isinstance(records, list):
            totals[prefix + name] = len(records)
            fields[name] = records[:SAMPLE_LIMIT]

    for name in (
        "diagnostics",
        "parser_errors",
        "entrypoints",
        "parse_diagnostics",
        "entrypoint_evidence",
        "entrypoint_candidates",
    ):
        sample(result, name)
    for name in ("summary", "source_policy", "call_resolution"):
        fields = report.get(name)
        if not isinstance(fields, dict):
            continue
        fields = fields.copy()
        result[name] = fields
        if name == "source_policy" and isinstance(fields.get("files"), list):
            counts = Counter(
                item.get("status", "unknown") for item in fields["files"] if isinstance(item, dict)
            )
            result["source_status_counts"] = dict(counts)
        for key in fields:
            sample(fields, key, f"{name}.")
    result["evidence_totals"] = totals
    return result
