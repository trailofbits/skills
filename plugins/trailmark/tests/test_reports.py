"""Exercise the installed reporting paths and the shared evidence contract."""

import json
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from types import SimpleNamespace

from trailmark.query.api import QueryEngine

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from trailmark_evidence import SAMPLE_LIMIT, collect_evidence, inline_evidence

PLUGIN = Path(__file__).resolve().parents[1]


def test_optional_failures_are_explicit_and_local():
    engine = SimpleNamespace(
        parse_diagnostics=lambda: [],
        source_policy=lambda: {"files": [object()]},
        call_resolution=lambda required_argument: {},
    )
    evidence = collect_evidence(engine)
    assert evidence["source_policy"] is None
    assert evidence["call_resolution"] is None
    assert evidence["entrypoint_evidence"] is None
    assert evidence["parse_diagnostics"] == []
    for name in ("source_policy", "call_resolution"):
        assert any(name in message for message in evidence["limitations"])
    assert json.dumps(evidence)


def test_console_samples_do_not_mutate_complete_inventories():
    records = [{"status": "inspected"}] * SAMPLE_LIMIT + [{"status": "skipped"}]
    report = {
        "source_policy": {"files": records},
        "summary": {"parse_diagnostics": records},
        "entrypoint_evidence": records,
        "entrypoint_candidates": records,
        "call_resolution": {"unresolved_by_callee": records},
        "parse_diagnostics": records,
        "parser_errors": records,
    }
    inline = inline_evidence(report)
    assert inline["source_status_counts"] == {"inspected": SAMPLE_LIMIT, "skipped": 1}
    assert len(inline["evidence_totals"]) == 7
    for name, count in inline["evidence_totals"].items():
        assert count == SAMPLE_LIMIT + 1
        sample, complete = inline, report
        for key in name.split("."):
            sample, complete = sample[key], complete[key]
        assert complete == records
        assert sample == records[:SAMPLE_LIMIT]


def test_structural_report_records_runtime_and_full_evidence(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    script = PLUGIN / "scripts/structural.py"
    output = tmp_path / "evidence.json"
    command = [sys.executable, str(script), str(source), "--out", str(output)]
    empty = subprocess.run(command, capture_output=True, text=True)
    assert empty.returncode != 0 and not empty.stdout and not output.exists()
    for index in range(SAMPLE_LIMIT + 2):
        (source / f"unit{index}.py").write_text(f"def example():\n    return work{index}()\n")
    proc = subprocess.run(command, capture_output=True, text=True, check=True)
    complete, inline = json.loads(output.read_text()), json.loads(proc.stdout)
    assert complete["trailmark_version"] == inline["trailmark_version"] == version("trailmark")
    assert inline["languages"] == ["python"]
    assert inline["summary"]["total_nodes"] > 0
    assert len(inline["preanalysis"]) == 4
    if callable(getattr(QueryEngine, "source_policy", None)):
        assert len(complete["source_policy"]["files"]) == SAMPLE_LIMIT + 2
        assert len(inline["source_policy"]["files"]) == SAMPLE_LIMIT
        assert inline["evidence_totals"]["source_policy.files"] == SAMPLE_LIMIT + 2
    else:
        assert inline["source_policy"] is None


def test_versioned_graph_comparisons(tmp_path):
    script = PLUGIN / "skills/graph-evolution/scripts/graph_diff.py"
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    command = [sys.executable, str(script), "--before", str(before), "--after", str(after)]
    graph = {"nodes": {"example": {"name": "example"}}, "edges": []}
    before.write_text(json.dumps(dict(graph, trailmark_version="1.0")))
    after.write_text(json.dumps(dict(graph, trailmark_version="0.10.0")))
    mismatch = subprocess.run(command, capture_output=True, text=True)
    assert mismatch.returncode != 0 and "versions differ" in mismatch.stderr and not mismatch.stdout
    after.write_text(json.dumps(graph))
    legacy = subprocess.run(command, capture_output=True, text=True, check=True)
    assert "cannot verify" in legacy.stderr
    after.write_text(before.read_text())
    same = subprocess.run(command, capture_output=True, text=True, check=True)
    assert not same.stderr and json.loads(same.stdout)["nodes"]["modified"] == []
