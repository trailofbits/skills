"""Exercise native evidence with the same interpreter that built both graphs."""

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from trailmark.query.api import QueryEngine

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from compare_evidence import review as index_changes

PLUGIN = Path(__file__).resolve().parents[1]
SCRIPT = PLUGIN / "scripts/compare_evidence.py"


def compare(tmp_path, language, name, before, after, *args):
    inputs = []
    for side, text in (("before", before), ("after", after)):
        folder = tmp_path / side
        folder.mkdir()
        files = text if isinstance(text, dict) else {name: text}
        for relative, content in files.items():
            path = folder / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        inputs.append(str(folder))
    out = tmp_path / "comparison"
    subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            *inputs,
            "--language",
            language,
            "--out",
            str(out),
            *args,
        ],
        check=True,
    )
    report = json.loads((out / "review.json").read_text())
    assert report["language"] == language
    for side in ("before", "after"):
        assert report["coverage"][side]["summary"]["total_nodes"] > 0
        exported = json.loads((out / f"{side}_graph.json").read_text())
        assert exported["trailmark_version"] == report["trailmark_version"]
    return json.loads((out / "trailmark_diff.json").read_text()), report


def test_handler_movement_and_trace_limits(tmp_path):
    template = (
        "def target(): raise ValueError()\ndef caller():\n    try:\n        {}\n"
        "    except ValueError:\n        return 1\n    {}\n"
    )
    native, review = compare(
        tmp_path,
        "python",
        "app.py",
        template.format("target()", "pass"),
        template.format("pass", "target()"),
        "--trace",
        "app:target",
        "--trace",
        "missing",
    )
    assert not any(native["edges"].values())
    if review["failure_diff_available"]:
        assert review["failure_changes"] == {"app:caller": ["error_evidence"]}
    else:
        assert "Native diff lacks error_evidence" in review["limitations"]
    if not hasattr(QueryEngine, "error_trace"):
        assert review["traces"]["app:target"]["before"] is None
        assert review["limitations"]
        return
    assert review["traces"]["missing"] == {"before": None, "after": None}
    pair = review["traces"]["app:target"]
    for side, outcome in [("before", "returned"), ("after", "graph_boundary")]:
        result = pair[side]
        assert [path["outcome"] for path in result["paths"]] == [outcome]
        assert not result["truncated"] and not result["gaps"]


def test_relocation_preserves_failure_evidence(tmp_path):
    source = "def target(): raise ValueError()\n"
    _, review = compare(tmp_path, "python", "app.py", source, "\n\n" + source)
    assert review["failure_changes"] == {}


@pytest.mark.parametrize(
    "language,name,source,replacement",
    [
        (
            "python",
            "app.py",
            "async def failed(): raise ValueError()\nasync def call(): await failed()\n",
            ("await ", ""),
        ),
        (
            "go",
            "app.go",
            """package app
func f(e error) error { return e }
func g(e error) error { return f(e) }
""",
            ("return f(e)", "f(e); return nil"),
        ),
        (
            "python",
            "app.py",
            """def g():
    try:
        raise ValueError()
    except ValueError:
        raise
""",
            ("        raise\n", "        return 1\n"),
        ),
    ],
)
def test_execution_and_result_changes(tmp_path, language, name, source, replacement):
    native, review = compare(tmp_path, language, name, source, source.replace(*replacement))
    if review["failure_diff_available"]:
        assert any("error_evidence" in keys for keys in review["failure_changes"].values())
    else:
        assert "Native diff lacks error_evidence" in review["limitations"]
    assert review["call_site_changes"] == (
        sum(len(items) for items in native["call_sites"].values())
        if "call_sites" in native
        else None
    )


def test_guard_changes_preserve_native_evidence(tmp_path):
    before = "class Base {};\n#if ONE\nclass Child: public Base {};\n#endif\n"
    native, review = compare(tmp_path, "cpp", "app.cpp", before, before.replace("ONE", "TWO"))
    if "relationship_guards" in native:
        assert review["relationship_guard_changes"] == 4
        assert not any(native["edges"].values())
    else:
        assert review["relationship_guard_changes"] is None


def test_unavailable_evidence_is_distinct_from_empty_and_truncated():
    diff = {
        "nodes": {
            "modified": [
                {
                    "id": "app:caller",
                    "changes": {
                        "error_evidence": {"before": None, "after": {"gaps": []}},
                        "exception_events": {"before": [], "after": [{"kind": "try"}]},
                    },
                }
            ]
        },
        "call_sites": {"added": [], "removed": []},
    }

    def trace(origin, *, max_depth, max_paths):
        assert (origin, max_depth, max_paths) == ("app:target", 8, 100)
        return {"node_id": origin, "truncated": True, "gaps": ["unknown_caller"], "paths": []}

    engines = {"before": SimpleNamespace(), "after": SimpleNamespace(error_trace=trace)}
    result = index_changes(diff, engines, ["app:target"])
    assert result["failure_changes"] == {"app:caller": ["error_evidence", "exception_events"]}
    assert result["call_site_changes"] == 0
    assert result["relationship_guard_changes"] is None
    assert result["traces"]["app:target"]["before"] is None
    assert result["traces"]["app:target"]["after"]["truncated"]
    assert "app:target has incomplete trace coverage after" in result["limitations"]
    assert "app:caller has no recorded failure evidence before" in result["limitations"]
    assert "app:caller has no recorded failure evidence after" not in result["limitations"]
    assert result["failure_diff_available"] is True


def test_missing_failure_diff_keeps_trace_and_exception_events(monkeypatch):
    monkeypatch.setattr("compare_evidence._probe_failure_diff", lambda: False)
    diff = {
        "nodes": {
            "modified": [
                {"id": "app:f", "changes": {"exception_events": {"before": [], "after": [{}]}}}
            ]
        }
    }
    engine = SimpleNamespace(error_trace=lambda name, **kwargs: {"node_id": name, "paths": []})
    report = index_changes(diff, {"before": engine, "after": engine}, ["app:f"])
    assert report["failure_diff_available"] is False
    assert report["failure_changes"] == {"app:f": ["exception_events"]}
    assert "Native diff lacks error_evidence" in report["limitations"]
    assert report["traces"]["app:f"]["after"]["node_id"] == "app:f"


def test_probe_failure_leaves_comparison_unknown(monkeypatch):
    def unavailable():
        raise RuntimeError("Python parser unavailable")

    monkeypatch.setattr("compare_evidence._probe_failure_diff", unavailable)
    report = index_changes({"nodes": {"modified": []}}, {}, [])
    assert report["failure_diff_available"] is None
    assert any(
        "error_evidence" in detail and "RuntimeError" in detail for detail in report["limitations"]
    )


@pytest.mark.parametrize(
    "summary", [{"functions": 0}, {"functions": 1, "parse_diagnostics": ["incomplete"]}]
)
def test_incomplete_probe_cannot_rule_out_native_diffs(monkeypatch, summary):
    engine = SimpleNamespace(
        summary=lambda: summary, diff_against=lambda _: {"nodes": {"modified": []}}
    )
    monkeypatch.setattr(QueryEngine, "from_directory", lambda *args, **kwargs: engine)
    report = index_changes({"nodes": {"modified": []}}, {}, [])
    assert report["failure_diff_available"] is None
    assert any("probe failed" in detail for detail in report["limitations"])


@pytest.mark.parametrize("first", [("--trace", "app:f"), ("--trace-pair", "app:f", "other:f")])
def test_conflicting_trace_requests_fail_before_parsing(tmp_path, first):
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "before",
            "after",
            "--language",
            "python",
            "--out",
            str(tmp_path),
            *first,
            "--trace-pair",
            "app:f",
            "moved:f",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "Multiple trace requests for app:f" in result.stderr
    assert not (tmp_path / "review.json").exists()


def test_trace_rejects_suffix_match_even_when_trace_api_is_available():
    def trace(name, **kwargs):
        return {"node_id": "z." + name, "paths": [{"outcome": "returned"}]}

    report = index_changes(
        {"nodes": {"modified": []}}, {"after": SimpleNamespace(error_trace=trace)}, ["app:target"]
    )
    assert report["traces"]["app:target"]["after"] is None
    assert any(
        "app:target" in line and "z.app:target" in line and "after" in line
        for line in report["limitations"]
    )


@pytest.mark.parametrize("rebind", [True, False])
def test_trace_movement_requires_explicit_pair(tmp_path, rebind):
    source = "def target(): raise ValueError()\n"
    decoy = {"z/app.py": "def target(): raise TypeError()\n"}
    args = ("--trace-pair", "app:target", "moved:target") if rebind else ("--trace", "app:target")
    _, report = compare(
        tmp_path,
        "python",
        "app.py",
        {"app.py": source, **decoy},
        {"moved.py": source, **decoy},
        *args,
    )
    pair = report["traces"]["app:target"]
    assert report["trace_pairs"] == ({"app:target": "moved:target"} if rebind else {})
    if not hasattr(QueryEngine, "error_trace"):
        assert pair == {"before": None, "after": None}
        return
    assert pair["before"]["node_id"] == "app:target"
    if rebind:
        assert pair["after"]["node_id"] == "moved:target"
    else:
        assert pair["after"] is None
        assert any("app:target" in detail and "after" in detail for detail in report["limitations"])


def test_call_guard_change_is_separate_from_relationships(tmp_path):
    before = "void work(void) {}\nvoid run(void) {\n#if ONE\n work();\n#endif\n}\n"
    native, result = compare(tmp_path, "c", "app.c", before, before.replace("ONE", "TWO"))
    assert not any(native["edges"].values())
    if "relationship_guards" in native:
        assert result["relationship_guard_changes"] == 0
        assert result["call_site_changes"] == 2
        for side, expression in [("added", "TWO"), ("removed", "ONE")]:
            (site,) = native["call_sites"][side]
            (binding,) = site["bindings"]
            assert binding["confidence"] == "certain"
            assert expression in dict(binding["attributes"])["conditional_guards"]


@pytest.mark.parametrize("empty", ["before", "after"])
def test_missing_sources_cannot_produce_a_clean_comparison(tmp_path, empty):
    for side in ("before", "after"):
        folder = tmp_path / side
        folder.mkdir()
        if side != empty:
            (folder / "app.py").write_text("def run(): pass\n")
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            str(tmp_path / "before"),
            str(tmp_path / "after"),
            "--language",
            "python",
            "--out",
            str(tmp_path / "out"),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert str(tmp_path / empty) in result.stderr
    assert not (tmp_path / "out" / "review.json").exists()
