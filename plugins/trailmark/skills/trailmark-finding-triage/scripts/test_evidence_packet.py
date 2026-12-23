"""Tests for evidence_packet.py: one graph build, exact binding, evidence fields per finding."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
import types
from importlib.metadata import version
from pathlib import Path

import pytest
from packaging.version import Version
from trailmark.query.api import QueryEngine

SCRIPT = Path(__file__).resolve().parent / "evidence_packet.py"


APP = """from flask import Flask, request

from .store import load, parse

app = Flask(__name__)


@app.route("/upload", methods=["POST"])
def upload():
    return parse(request.get_data())


@app.route("/item/<key>")
def item(key):
    return load(key)
"""
STORE = """import pickle


def parse(blob):
    return pickle.loads(blob)


def load(key):
    def inner(k):
        return open("/data/" + k).read()

    return inner(key)


def unused(expr):
    return eval(expr)
"""


@pytest.fixture(scope="module")
def project(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("proj with space")
    pkg = root / "svc"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "app.py").write_text(APP)
    (pkg / "store.py").write_text(STORE)
    (root / "NOTES.txt").write_text("not code\n")
    return root


def run(project: Path, *findings: str, extra: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    args = [a for f in findings for a in ("--finding", f)]
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--target",
            str(project),
            "--language",
            "python",
            *args,
            *extra,
        ],
        capture_output=True,
        text=True,
    )


@pytest.fixture(scope="module")
def packet(project) -> dict:
    proc = run(project, "svc/store.py:5", "svc/store.py:5-9", "svc/store.py:16", "NOTES.txt:1")
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_reachable_sink_has_paths_and_taint(packet):
    f = packet["findings"][0]
    assert f["bound_node"] == "svc.store:parse" and f["binding"] == "exact"
    assert [p["path"] for p in f["entrypoint_paths"]] == [["svc.app:upload", "svc.store:parse"]]
    assert f["entrypoint_paths"][0]["trust_level"] == "untrusted_external"
    assert f["tainted"] is True and f["entrypoint_reachable"] is True
    assert f["callers"] == ["svc.app:upload"]
    assert packet["trailmark_version"] == version("trailmark")
    assert Version(packet["trailmark_version"]) >= Version("0.5")


def test_range_spanning_two_functions_lists_both_and_picks_narrowest(packet):
    f = packet["findings"][1]
    ids = [m["id"] for m in f["matches"]]
    assert {"svc.store:parse", "svc.store:load"} <= set(ids)
    assert set(ids) <= {"svc.store:parse", "svc.store:load", "svc.store:load.inner"}
    assert f["bound_node"] == "svc.store:parse" and f["binding"].startswith("ambiguous")


def test_dead_code_has_no_paths(packet):
    f = packet["findings"][2]
    assert f["bound_node"] == "svc.store:unused"
    assert f["entrypoint_paths"] == [] and f["callers"] == [] and f["entrypoint_reachable"] is False


def test_non_source_anchor_is_unbound(packet):
    f = packet["findings"][3]
    assert f["bound_node"] is None and "not in the graph" in f["binding"]


def test_absolute_paths_and_out_file(project, tmp_path):
    out = tmp_path / "ev.json"
    proc = run(project, f"{project}/svc/store.py:5", extra=("--out", str(out)))
    assert proc.returncode == 0, proc.stderr
    assert json.loads(out.read_text())["findings"][0]["bound_node"] == "svc.store:parse"


def test_bad_arguments(project, tmp_path):
    assert run(project, "svc/store.py").returncode == 2
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--target",
            str(tmp_path / "nope"),
            "--finding",
            "a.py:1",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2 and "not a directory" in proc.stderr


def test_module_declaration_binds_and_diagnostics_are_explicit(project):
    proc = run(project, "svc/store.py:1")
    assert proc.returncode == 0, proc.stderr
    packet = json.loads(proc.stdout)
    assert packet["findings"][0]["binding_kind"] == "module"
    graph = packet["graph"]
    assert any("coverage" in message for message in graph["limitations"])
    if callable(getattr(QueryEngine, "parse_diagnostics", None)):
        assert graph["parser_diagnostics_available"] is True
        assert graph["parse_diagnostics"] == []
        assert graph["source_file_counts"]["python"] == 3
    else:
        assert graph["parse_diagnostics"] is None
        assert graph["parser_diagnostics_available"] is (graph["parser_errors"] is not None)
    if callable(getattr(QueryEngine, "source_policy", None)):
        assert graph["source_policy"]["files"]
        assert graph["source_status_counts"]["inspected"] == 3
    else:
        assert graph["source_policy"] is None


def test_minimum_trailmark_has_explicit_coverage_gaps(project):
    proc = subprocess.run(
        [
            "uv",
            "run",
            "--no-project",
            "--resolution",
            "lowest-direct",
            "--with",
            "trailmark>=0.5",
            "python",
            str(SCRIPT),
            "--target",
            str(project),
            "--finding",
            "svc/store.py:1",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    packet = json.loads(proc.stdout)
    assert Version(packet["trailmark_version"]) == Version("0.5")
    assert packet["findings"][0]["binding_kind"] == "module"
    assert packet["graph"]["parser_diagnostics_available"] is False
    assert packet["graph"]["source_policy"] is None
    assert any("no parser diagnostics" in msg for msg in packet["graph"]["limitations"])


def test_subdirectory_target_and_ambiguous_paths(project, monkeypatch, tmp_path):
    monkeypatch.chdir(project)
    proc = run(project / "svc", "svc/store.py:5")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["findings"][0]["bound_node"] == "store:parse"
    (tmp_path / "store.py").write_text("def other():\n    pass\n")
    monkeypatch.chdir(tmp_path)
    proc = run(project / "svc", "store.py:5")
    assert proc.returncode == 2 and "ambiguous path" in proc.stderr
    proc = run(project / "svc", "store.py:5", extra=("--path-base", "target"))
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["findings"][0]["bound_node"] == "store:parse"


@pytest.mark.parametrize("anchor", ["svc/store.py:0", "svc/store.py:9-4", "svc/store.py:5:2"])
def test_invalid_ranges_and_columns_fail_before_graph(project, anchor, monkeypatch):
    spec = importlib.util.spec_from_file_location("packet_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    api = types.ModuleType("trailmark.query.api")
    api.QueryEngine = types.SimpleNamespace(
        from_directory=lambda *_a, **_kw: pytest.fail("graph built for invalid argument")
    )
    monkeypatch.setitem(sys.modules, "trailmark", types.ModuleType("trailmark"))
    monkeypatch.setitem(sys.modules, "trailmark.query", types.ModuleType("trailmark.query"))
    monkeypatch.setitem(sys.modules, "trailmark.query.api", api)
    with pytest.raises(ValueError):
        module.build(argparse.Namespace(target=str(project), language="python", finding=[anchor]))


def test_container_and_procedure_binding_ignores_null_locations(tmp_path):
    spec = importlib.util.spec_from_file_location("packet_binding", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for kind in module.CALLABLE | module.CONTAINERS:
        nodes = {
            "item": {
                "id": "item",
                "kind": kind,
                "location": {"file_path": "a.sol", "start_line": 1, "end_line": 5},
            },
            "proxy": {"id": "proxy", "kind": "proxy", "location": None},
        }
        assert module.bind(nodes, "a.sol", 1, 1, tmp_path)[0]["kind"] == kind


def test_empty_graph_and_output_failure_are_clear(project, tmp_path):
    proc = run(project, "svc/store.py:5", extra=("--language", "solidity"))
    assert proc.returncode == 2 and not proc.stdout
    assert "no nodes" in proc.stderr or "No source files inspected" in proc.stderr
    proc = run(project, "svc/store.py:5", extra=("--out", str(tmp_path)))
    assert proc.returncode == 2 and "cannot write" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_output_summary_preserves_complete_packet(project, tmp_path):
    inline = json.loads(run(project, "svc/store.py:5").stdout)
    out = tmp_path / "complete.json"
    proc = subprocess.run(
        [
            "uv",
            "run",
            "--no-project",
            str(SCRIPT),
            "--target",
            str(project),
            "--language",
            "python",
            "--finding",
            "svc/store.py:5",
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    full = json.loads(out.read_text())
    assert full["findings"][0]["bound_node"] == inline["findings"][0]["bound_node"]
    assert "evidence_totals" not in full["graph"]
    delivery = json.loads(proc.stdout)
    assert delivery["complete_evidence_on_disk"] is True
    assert delivery["findings"] == delivery["bound"] == 1
    assert "graph" not in delivery


def test_inline_inventory_keeps_totals_and_full_file(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    for index in range(15):
        (target / f"sample{index}.py").write_text(f"def work():\n    return call{index}()\n")
    out = tmp_path / "full.json"
    saved = run(target, "sample0.py:1", extra=("--out", str(out)))
    printed = run(target, "sample0.py:1")
    assert saved.returncode == printed.returncode == 0, saved.stderr + printed.stderr
    full, inline = json.loads(out.read_text()), json.loads(printed.stdout)
    assert full["findings"] == inline["findings"]
    graph = inline["graph"]
    for field, key in (("source_policy", "files"), ("call_resolution", "unresolved_by_callee")):
        if full["graph"][field] is None:
            assert graph[field] is None
            continue
        records = full["graph"][field][key]
        assert len(records) == graph["evidence_totals"][f"{field}.{key}"] == 15
        assert graph[field][key] == records[:10]


def test_real_class_and_solidity_contract_declarations(tmp_path):
    (tmp_path / "a.py").write_text(
        "class Settings:\n    secret = 'example'\n    def read(self):\n        return self.secret\n"
    )
    proc = run(tmp_path, "a.py:1")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["findings"][0]["binding_kind"] == "class"
    (tmp_path / "Vault.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract Vault {\n uint public balance;\n"
        " function get() public view returns(uint) { return balance; }\n}\n"
    )
    proc = run(tmp_path, "Vault.sol:2", extra=("--language", "solidity"))
    assert proc.returncode == 0, proc.stderr
    finding = json.loads(proc.stdout)["findings"][0]
    assert finding["bound_node"] is not None and finding["binding_kind"] in ("contract", "class")


def test_nested_matches_are_labelled_nested_not_ambiguous(tmp_path):
    spec = importlib.util.spec_from_file_location("packet_nested", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def node(name, start, end):
        loc = {"file_path": "a.sol", "start_line": start, "end_line": end}
        return {"id": name, "kind": "function", "location": loc}

    nested = {"outer": node("outer", 1, 20), "inner": node("inner", 5, 8)}
    matches = module.bind(nested, "a.sol", 6, 6, tmp_path)
    assert [m["id"] for m in matches] == ["inner", "outer"]
    assert module.binding_label(matches) == "nested: 1 enclosing node(s)"
    siblings = {"a": node("a", 1, 3), "b": node("b", 5, 6)}
    matches = module.bind(siblings, "a.sol", 2, 6, tmp_path)
    assert matches[0]["id"] == "a"  # contains the first line, though "b" is narrower
    assert module.binding_label(matches).startswith("ambiguous")


RECIPES = SCRIPT.parent.parent / "references" / "query-recipes.md"


def test_query_recipes_run_on_selected_trailmark(project):
    """The manual route must work too: run every recipe block from query-recipes.md."""
    blocks = re.findall(r"```python\n(.*?)```", RECIPES.read_text(), flags=re.S)
    code = "\n".join(blocks).replace("{targetDir}", str(project))
    code = code.replace('language="auto"', 'language="python"')
    code = code.replace("{bound_node}", "svc.store:parse")
    code += "\nimport json\nprint(json.dumps([tainted, entry_reachable, boundary, high_blast]))\n"
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    tainted, entry_reachable, boundary, high_blast = json.loads(proc.stdout.splitlines()[-1])
    assert tainted is True and entry_reachable is True
    assert boundary is False and high_blast is False
