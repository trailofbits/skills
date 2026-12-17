"""Drive the shipped CLI in a fresh checkout with offline tool stand-ins."""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from string import Template
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "skills/payne/scripts/payne.py"
CITE = ["label.py:2"]
EXAMPLE = {
    "id": "B1",
    "priority": "",
    "input": "A label with spaces and tabs on both sides",
    "expected": "Only spaces at the ends disappear.",
    "sources": ["label.py:1"],
    "files": ["label.py"],
    "gap": "",
}
COMPARISON = {
    "id": "B1",
    "claim_id": "D1",
    "result": "supported",
    "observed": "The explicit trim set retains tabs.",
    "sources": CITE,
    "alternative": "Removing all whitespace would also remove tabs.",
    "distinguishes": "Compare a tab-padded label with a space-padded one.",
    "test_current": "unknown",
    "test_alternative": "unknown",
    "test_source": "",
    "test_reason": "There is no assertion in scope.",
}
DESIGN = {
    "id": "D1",
    "kind": "strength",
    "claim": "Labels trim all whitespace.",
    "evidence": "The writer inferred this from the strip call.",
    "sources": CITE,
    "issue": 0,
    "concerns": [],
}
ISSUE = dict(
    DESIGN,
    id="I7",
    kind="issue",
    issue=7,
    claim="Labels retain tabs.",
    evidence="The trim argument only contains spaces.",
)
WRITER = {
    "claims": [DESIGN, ISSUE],
    "gaps": [],
    "comparisons": [
        dict(COMPARISON, observed="The call appears to strip tabs.", result="unresolved")
    ],
}
CHALLENGER = {
    "challenges": [
        {"id": "D1", "position": "narrow", "reason": "Only spaces are trimmed.", "sources": CITE},
        {"id": "I7", "position": "agree", "reason": "Tabs are preserved.", "sources": CITE},
    ]
}
DECISION = {
    "id": "D1",
    "verdict": "corrected",
    "conclusion": "Labels trim ordinary spaces only.",
    "sources": CITE,
    "issue_status": "none",
    "fix": "",
    "test": "",
}
ACTION = dict(
    DECISION,
    id="I7",
    verdict="accepted",
    conclusion="Tabs persist at label boundaries.",
    issue_status="current",
    fix="Call strip without arguments.",
    test="Assert a tab-padded label loses both tabs.",
)
ADJUDICATOR = {
    "summary": "Clarify the trimming contract.",
    "decisions": [DECISION, ACTION],
    "comparisons": [COMPARISON],
}
CHECK = {"result": "clear", "observation": "Space trimming is explicit.", "sources": CITE}
SAMPLE = {"checks": [dict(CHECK, id="Q1"), dict(CHECK, id="Q2")]}
RECHECK = {"checks": [dict(CHECK, id="Q3"), dict(CHECK, id="Q4")]}
RESPONSES = {
    "writer": WRITER,
    "sample": SAMPLE,
    "challenger": CHALLENGER,
    "recheck": RECHECK,
    "adjudicator": ADJUDICATOR,
}

GRAPH = """#!/usr/bin/env python3
import json
from pathlib import Path
files = sorted(Path.cwd().glob("*.py"))
calls = Path(__file__).with_name("calls.json")
print(json.dumps({
    "trailmark_version": "0.8.0",
    "nodes": {p.name: {"kind": "module", "location": {"file_path": str(p)}} for p in files},
    "edges": json.loads(calls.read_text()) if calls.exists() else [],
    "summary": {"languages": ["python"], "dependencies": [], "parse_diagnostics": []},
    "source_policy": {"files": [
        {"status": "inspected", "reason": "selected", "path": str(p)} for p in files
    ]},
}))
"""


checkpoint_routes = pytest.mark.parametrize(
    "route,schema", [("--resume", 3), ("--reuse-collection", 3), ("--reuse-collection", 2)]
)


def cli(*args, answer=None, fail=False):
    result = subprocess.run(
        [sys.executable, "-B", SCRIPT, *args],
        input=json.dumps(answer),
        capture_output=True,
        text=True,
        timeout=15,
    )
    if fail:
        assert result.returncode != 0, result.stdout
        return result.stderr
    assert result.returncode == 0, result.stderr
    if args[0] == "key":
        return result.stdout.strip()
    return json.loads(result.stdout)


def prepare(root, run, issues, *options, command=None):
    if command is not None:
        options += ("--image", "offline", "--command", json.dumps(command))
    return cli("prepare", root, run, "--issues", issues, *options)


def read_assessment(run):
    return json.loads((run / "assessment.json").read_bytes())


def read_manifest(run):
    return json.loads((run / "manifest.json").read_bytes())


def survey_answer(job):
    def observation(path):
        if path == "__init__.py":
            return {"path": path, "line": None, "observation": "An empty package marker."}
        if path == "label.py":
            return {"path": path, "line": 2, "observation": "The trim set contains a single space."}
        if path == "price.py":
            return {"path": path, "line": 2, "observation": "One item costs 125 cents."}
        if path == "receipt.py":
            return {"path": path, "line": 5, "observation": "Checkout calls the formatter."}
        if path.startswith("test_"):
            return {"path": path, "line": 3, "observation": "The test calls one helper directly."}
        return {"path": path, "line": 1, "observation": "The module defines a label constant."}

    examples = []
    if job["kind"] == "overview":
        example = CHECKOUT if "price.py" in job["files"] else EXAMPLE
        examples = [dict(example, priority=p) for p in job.get("priorities") or [""]]
    return {
        "id": job["id"],
        "summary": f"{job['id']} examined {len(job['links'])} call pairs.",
        "evidence": [observation(path) for path in job["files"]],
        "examples": examples,
        "gaps": [],
        "concerns": [],
    }


def survey(root, run, reply):
    assert reply["next"] == "survey"
    reviews = [survey_answer(job) for job in json.loads(reply["packet"])]
    return cli("survey", root, run, answer={"reviews": reviews})


def single_component(root, run, reply):
    first = survey(root, run, reply)
    (component,) = json.loads(first["packet"])
    assert component["kind"] == "component" and "overview" not in component
    return survey(root, run, first)


def finish(root, run):
    for role, answer in RESPONSES.items():
        reply = cli(role, root, run, answer=answer)
    return reply


def expand_project(root, count):
    for i in range(1, count):
        (root / f"label_{i:02}.py").write_text(f"LABEL = {i!r}\n")
    return root.parent / cli("key", root)


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    (root / "label.py").write_text(
        "def label(text):  # Trim spaces and preserve tabs.\n    return text.strip(' ')\n"
    )
    issues = tmp_path / "issues.json"
    issues.write_text(json.dumps([{"number": 7, "state": "OPEN", "title": "Trim tabs"}]))
    (tmp_path / "python3").symlink_to(sys.executable)
    docker = """#!/usr/bin/env python3
import sys
from pathlib import Path
if sys.argv[1:3] == ["image", "inspect"]:
    sys.exit(0)
marker = sys.argv[sys.argv.index("-p") + 1]
root = Path(sys.argv[sys.argv.index("--mount") + 1].split("src=")[1].split(",")[0])
report = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--junit-xml="))
(root / report).write_text(
    '<testsuites><testsuite><testcase name="test_label">'
    f'<properties><property name="{marker}" value="entered"/></properties>'
    '</testcase></testsuite></testsuites>'
)
print('1 passed in 0.01s')
"""
    for tool, content in [("trailmark", GRAPH), ("docker", docker)]:
        (tmp_path / tool).write_text(content)
        (tmp_path / tool).chmod(0o755)
    for name in ("git", "calcifier"):
        if executable := shutil.which(name):
            (tmp_path / name).symlink_to(executable)
    monkeypatch.setenv("PATH", str(tmp_path))
    return root, tmp_path / cli("key", root, "--scope", "."), issues


@pytest.mark.parametrize("changed", ["contents", "mode"])
def test_transient_change_in_test_copy_never_reaches_docker(project, monkeypatch, changed):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import checks
    import payne

    root, _, issues = project
    source = root / "label.py"
    original = source.read_bytes()
    mode = source.stat().st_mode
    selected = payne.inventory(root)
    args = SimpleNamespace(
        priorities=None,
        context=None,
        draw=None,
        issues=str(issues),
        image="offline",
        command='["pytest"]',
    )
    copy = shutil.copy

    def change_before_tests(*args):
        # Trailmark has already consumed its unchanged copy.
        monkeypatch.setattr(shutil, "copy", copy_then_restore)
        if changed == "contents":
            source.write_text("pass\n")
        else:
            source.chmod(mode ^ 0o100)
        return checks.issues(*args)

    def copy_then_restore(src, dest):
        copy(src, dest)
        source.write_bytes(original)
        source.chmod(mode)

    monkeypatch.setattr(payne, "issues", change_before_tests)
    monkeypatch.setattr(checks, "_run", lambda *_: pytest.fail("Launched a mismatched copy"))
    state = payne.collect(args, root, selected)
    assert payne.inventory(root) == selected
    assert state["tests"]["status"] == "unavailable"
    assert "changed" in state["tests"]["gaps"][0]
    checks.validate_collection(state, root, selected["files"])


@pytest.mark.parametrize("versioned", [True, False])
def test_nested_repository_keeps_finished_review_partial(project, versioned):
    root, _, issues = project
    if versioned:
        subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "init", "-q", str(root / "other  project")], check=True)
    (root / "other  project" / "local.py").write_text("x = 1\n")
    run = root.parent / cli("key", root)
    reply = prepare(root, run, issues, command=["pytest"])
    reply = single_component(root, run, reply)
    reply = finish(root, run)
    assert reply["next"] == "done" and reply["status"] == "partial"
    manifest = read_manifest(run)
    assert manifest["coverage"]["files_reviewed"] == manifest["coverage"]["files_total"] == 1
    assert len(manifest["gaps"]) == 1 and "other  project" in manifest["gaps"][0]
    assert "other  project" in (run / "report.md").read_text()
    # A checkpoint collected before the omission was reported cannot restore
    # complete status just because the included files still match.
    old = read_assessment(run)
    del old["inventory"]["gaps"]
    checkpoint = root.parent / "old.json"
    checkpoint.write_text(json.dumps(old))
    target = root.parent / "resumed" / run.name
    assert "Start a fresh" in cli("prepare", root, target, "--resume", checkpoint, fail=True)


@pytest.mark.parametrize("status", ["current", "unclear"])
def test_history_keeps_pull_request_repositories(project, status):
    root, run, issues = project
    ticket = json.loads(issues.read_text())[0]
    urls = ["https://github.com/one/labels/pull/10", "https://github.com/two/other_repo/pull/10"]
    ticket["closedByPullRequestsReferences"] = [
        *[{"number": 10, "url": url} for url in urls],
        {"number": 11},
        {"number": 12, "url": ""},
        {"number": 13, "url": "https://example.org/pr/13`\n## Extra heading"},
    ]
    issues.write_text(json.dumps([ticket]))
    single_component(root, run, prepare(root, run, issues))
    for role, answer in RESPONSES.items():
        if role == "adjudicator" and status == "unclear":
            decision = dict(ACTION, verdict="unresolved", issue_status=status, fix="", test="")
            answer = dict(answer, decisions=[DECISION, decision])
        cli(role, root, run, answer=answer)
    checkpoint = run / "assessment.json"
    original = checkpoint.read_bytes()
    resumed = root.parent / "resumed" / run.name
    cli("prepare", root, resumed, "--resume", checkpoint)
    assert checkpoint.read_bytes() == original
    for output in (run, resumed):
        report = (output / "report.md").read_text()
        (handoff,) = [s for s in report.splitlines() if s.startswith("Historical comparison")]
        assert all(handoff.count(f"`{url}`") == 1 for url in urls)
        assert "#10" not in handoff and "#11, #12" in handoff
        assert "\n## Extra heading" not in report and "\\u0060\\n" in handoff


def test_complete_review(project):
    root, run, issues = project
    ticket = json.loads(issues.read_text())[0]
    ticket["closedByPullRequestsReferences"] = [{"number": 10, "state": "MERGED"}]
    issues.write_text(json.dumps([ticket]))
    source = (root / "label.py").read_bytes()
    reply = prepare(root, run, issues, "--scope", ".", command=["pytest", "-q"])
    (overview,) = json.loads(reply["packet"])
    assert overview["kind"] == "overview"
    reply = survey(root, run, reply)
    (component,) = json.loads(reply["packet"])
    assert component["kind"] == "component" and "overview" not in component
    jobs = [overview, component]
    reply = survey(root, run, reply)
    assert reply["next"] == "writer"
    assert json.loads(reply["packet"])["coverage"] == [survey_answer(job) for job in jobs]
    assert json.loads(reply["packet"])["behaviors"] == [
        dict(EXAMPLE, components={"label.py": "C1"}, integration="", pairs=[], anchors=CITE)
    ]
    reply = cli("writer", root, run, answer=WRITER)
    assert reply["next"] == "sample"
    assert DESIGN["evidence"] not in reply["packet"]
    assert EXAMPLE["expected"] not in reply["packet"]
    reply = cli("sample", root, run, answer=SAMPLE)
    assert reply["next"] == "challenger"
    assert DESIGN["claim"] in reply["packet"] and DESIGN["evidence"] not in reply["packet"]
    assert CHECK["observation"] not in reply["packet"]
    assert "behaviors" not in json.loads(reply["packet"])
    assert COMPARISON["alternative"] not in reply["packet"]
    assert all(survey_answer(job)["summary"] not in reply["packet"] for job in jobs)
    reply = cli("challenger", root, run, answer=CHALLENGER)
    assert reply["next"] == "recheck"
    assert CHALLENGER["challenges"][0]["reason"] in reply["packet"]
    reply = cli("recheck", root, run, answer=RECHECK)
    assert reply["next"] == "adjudicator"
    assert len(json.loads(reply["packet"])["spot_checks"]) == 4
    assert json.loads(reply["packet"])["behaviors"][0]["input"] == EXAMPLE["input"]
    assert DESIGN["evidence"] in reply["packet"]
    reply = cli("adjudicator", root, run, answer=ADJUDICATOR)
    assert reply["next"] == "done" and reply["status"] == "complete"
    assert reply["hashes"] == {
        name: hashlib.sha256((run / name).read_bytes()).hexdigest()
        for name in ("manifest.json", "assessment.json", "report.md")
    }
    assert read_assessment(run)["adjudicator"] == ADJUDICATOR
    report = (run / "report.md").read_text()
    assert "B1 · supported" in report and COMPARISON["observed"] in report
    assert "Assertion execution unconfirmed" in report and "Project tests **passed**" in report
    coverage = read_manifest(run)["coverage"]
    assert coverage["behaviors_supported"] == coverage["behaviors_total"] == 1
    assert coverage["behaviors_pending"] == coverage["behaviors_unresolved"] == 0
    assert "regression-hunt on linked changes #10" in report and "patching-bugs" in report
    for expected in (DECISION["conclusion"], ACTION["fix"], ACTION["test"], "Issue #7", CITE[0]):
        assert expected in report
    assert list(root.iterdir()) == [root / "label.py"]
    assert (root / "label.py").read_bytes() == source


@pytest.mark.parametrize(
    "command,output,code",
    [
        (["go", "test", "-run", "^Absent$"], "ok  label  0.003s [no tests to run]", 0),
        (
            ["go", "test", "-v"],
            "=== RUN   TestLabel\n--- PASS: TestLabel (0.01s)\nPASS\nok  label  0.012s",
            0,
        ),
        (["pytest", "-q"], "1 passed in 0.01s", 0),
        (
            ["pytest", "-q"],
            "==== FAILURES ====\n____ test_trim ____\n    def test_trim():\n"
            "test_label.py:5: AssertionError\n=== short test summary info ===\n"
            "FAILED test_label.py::test_trim\n1 failed in 0.01s",
            1,
        ),
        (
            ["pytest", "-q"],
            "==== FAILURES ====\n____ TestLabel.test_trim ____\n"
            "test_label.py:5: in setUp\nE   AssertionError\n"
            "FAILED test_label.py::TestLabel::test_trim\n1 failed in 0.01s",
            1,
        ),
    ],
)
def test_no_tests_stays_partial_after_all_readers_and_resume(project, command, output, code):
    root, run, issues = project
    (root.parent / "docker").write_text(
        '#!/bin/sh\n[ "$1" = image ] && exit 0\n' + f"echo '{output}'\nexit {code}\n"
    )
    reply = prepare(root, run, issues, command=command)
    single_component(root, run, reply)
    reply = finish(root, run)
    assert reply["next"] == "done" and reply["status"] == "partial"
    fresh = root.parent / "resumed" / run.name
    resumed = cli("prepare", root, fresh, "--resume", run / "assessment.json")
    assert resumed["status"] == "partial"
    manifest = read_manifest(fresh)
    assert manifest["gaps"] and "tests" not in manifest["completed"]
    assert "inconclusive" in (fresh / "report.md").read_text()
    # Reclassifying the transcript cannot supply missing runner evidence.
    checkpoint = fresh / "assessment.json"
    stale = json.loads(checkpoint.read_text())
    stale["tests"].update(status="failed" if code else "passed", gaps=[])
    checkpoint.write_text(json.dumps(stale))
    for flag in ("--resume", "--reuse-collection"):
        dest = root.parent / flag / run.name
        error = cli("prepare", root, dest, flag, checkpoint, fail=True)
        assert "Inconsistent test records" in error


@pytest.mark.parametrize(
    "group,changes",
    [
        ("tests", {"status": "unavailable", "exit_code": None, "output": "", "gaps": []}),
        ("tests", {"status": "timeout", "exit_code": None, "gaps": [" "]}),
        ("tests", {"status": "unknown"}),
        ("tests", {"exit_code": False}),
        ("tests", {"exit_code": 1}),
        ("tests", {"output": "no tests ran in 0.01s"}),
        ("issues", {"status": "partial", "gaps": []}),
        ("issues", {"status": "unavailable", "items": [], "gaps": []}),
        ("issues", {"gaps": "missing"}),
        ("issues", {"items": [{"number": 7}]}),
        ("structure", {"diagnostics": [{"file": "label.py", "line": 2, "message": "Parse error"}]}),
        ("structure", {"parsed": ["another.py"]}),
        ("structure", {"version": None}),
        ("structure", {"languages": []}),
        ("structure", {"dependencies": None}),
        ("structure", {"other_links": False}),
        ("structure", {"node_counts": {"label.py": True}}),
        ("structure", {"node_counts": {"other.py": 1}}),
        ("structure", {"node_counts": {"label.py": 2}}),
        ("structure", {"node_counts": {}, "proxy_nodes": 1}),
        ("structure", {"proxy_nodes": False}),
        ("structure", {"proxy_nodes": 1}),
    ],
)
def test_reject_inconsistent_saved_collection(project, group, changes):
    root, run, issues = project
    prepare(root, run, issues, command=["pytest", "-q"])
    saved = run / "assessment.json"
    state = json.loads(saved.read_text())
    state[group].update(changes)
    saved.write_text(json.dumps(state))
    original = saved.read_bytes()
    fresh = root.parent / "resumed" / run.name
    error = cli("prepare", root, fresh, "--resume", saved, fail=True)
    assert "fresh" in error and "Traceback" not in error
    assert saved.read_bytes() == original and not (fresh / "manifest.json").exists()
    if group == "structure":
        state["schema"] = 2
        saved.write_text(json.dumps(state))
        error = cli("prepare", root, fresh, "--reuse-collection", saved, fail=True)
        assert "Invalid Trailmark evidence" in error and "Traceback" not in error


@pytest.mark.parametrize("route", ["--resume", "--reuse-collection"])
def test_node_total_alone_cannot_confirm_a_legacy_graph(project, route):
    root, run, issues = project
    reply = prepare(root, run, issues, command=["pytest"])
    writer = single_component(root, run, reply)
    assert "node_counts" not in json.loads(writer["packet"])["structure"]
    reply = finish(root, run)
    assert reply["status"] == "complete"
    state = read_assessment(run)
    graph = state["structure"]
    assert graph["nodes"] == 1
    assert graph.pop("node_counts") == {"label.py": 1}
    assert graph.pop("proxy_nodes") == 0
    legacy = root.parent / "legacy.json"
    legacy.write_text(json.dumps(state))
    before = legacy.read_bytes()
    saved = legacy
    for step in ("restored", "again"):
        target = root.parent / step / run.name
        reply = cli("prepare", root, target, route, saved)
        assert reply["status"] == "partial"
        assert "node counts by file" in (target / "report.md").read_text()
        saved = target / "assessment.json"
        assert json.loads(saved.read_bytes())["structure"] == graph
    assert legacy.read_bytes() == before


@checkpoint_routes
@pytest.mark.parametrize("digest", [None, "0" * 64], ids=["missing", "older"])
def test_old_python_probe_preserves_the_record_without_credit(project, route, schema, digest):
    root, run, issues = project
    prepare(root, run, issues, command=["pytest"])
    state = read_assessment(run)
    state["schema"] = schema
    tests = state["tests"]
    assert tests["status"] == "passed"
    probe = SCRIPT.with_name("runner_probe.py").read_bytes()
    assert tests.pop("probe_sha256") == hashlib.sha256(probe).hexdigest()
    if digest:
        tests["probe_sha256"] = digest
    saved = root.parent / "old.json"
    saved.write_text(json.dumps(state))
    for name in ("restored", "again"):
        before = saved.read_bytes()
        target = root.parent / name / run.name
        reply = cli("prepare", root, target, route, saved)
        assert reply["status"] == "partial"
        jobs = json.loads(reply["packet"])
        assert jobs and all(job["tests"] == "inconclusive" for job in jobs)
        manifest = read_manifest(target)
        assert "tests" not in manifest["completed"]
        assert "older Python probe" in (target / "report.md").read_text()
        assert saved.read_bytes() == before
        saved = target / "assessment.json"
        assert json.loads(saved.read_bytes())["tests"] == tests


@checkpoint_routes
@pytest.mark.parametrize("source", ["command", "config", "selector", "image"])
def test_pytest_restore_checks_whether_the_probe_could_run(project, route, schema, source):
    root, run, issues = project
    if source == "config":
        (root / "pytest.ini").write_text("[pytest]\naddopts = -p no:junitxml\n")
        run = root.parent / cli("key", root)
        (root.parent / "docker").write_text("#!/bin/sh\necho '1 passed in 0.01s'\n")
    prepare(root, run, issues, command=["pytest"])
    state = read_assessment(run)
    tests = state["tests"]
    assert tests["status"] == ("inconclusive" if source == "config" else "passed")
    assert tests["output"] == "1 passed in 0.01s\n"
    if source in {"command", "config"}:
        # Older checkpoints lack an invocation checksum. Check the actual
        # compatibility of the records even when no checksum is available.
        tests.pop("invocation_sha256", None)
    state["schema"] = schema
    saved = root.parent / "checkpoint.json"
    saved.write_text(json.dumps(state))
    good = root.parent / "good" / run.name
    cli("prepare", root, good, route, saved)
    assert read_assessment(good)["tests"] == tests

    # Change only the command, or transplant the pass into a project
    # whose own configuration prevents Payne from requesting a report.
    if source == "command":
        tests["command"].append("-pno:junitxml")
    elif source == "config":
        tests.update(
            status="passed", gaps=[], pytest_passes=1, pytest_observed_passes=1, pytest_failures=[]
        )
    elif source == "selector":
        tests["command"].extend(["-k", "other_case"])
    else:
        tests["image"] = "another-image"
    saved.write_text(json.dumps(state))
    before = saved.read_bytes()
    dest = root.parent / "bad" / run.name
    assert "Inconsistent test records" in cli("prepare", root, dest, route, saved, fail=True)
    assert saved.read_bytes() == before and not (dest / "manifest.json").exists()


@checkpoint_routes
@pytest.mark.parametrize("endpoint", ["source", "target"])
@pytest.mark.parametrize("unsupported", [False, True])
def test_restore_requires_inspected_call_endpoints(project, route, schema, endpoint, unsupported):
    root, _, issues = project
    (root / "other.py").write_text("from label import label\nlabel('x')\n")
    (root.parent / "calls.json").write_text(
        json.dumps([{"kind": "calls", "source": "other.py", "target": "label.py"}])
    )
    run = root.parent / cli("key", root)
    prepare(root, run, issues)
    state = read_assessment(run)
    state["schema"] = schema
    graph = state["structure"]
    assert graph["parsed"] == ["label.py", "other.py"] and not graph["missing"]
    checkpoint = root.parent / "checkpoint.json"
    checkpoint.write_text(json.dumps(state))
    cli("prepare", root, root.parent / "valid" / run.name, route, checkpoint)

    # Leave the call and plan intact. Only the coverage of one endpoint
    # changes, with the corresponding omission and gap recorded correctly.
    name = graph["module_links"][0][endpoint]
    graph["parsed"].remove(name)
    graph["missing"] = [name]
    if unsupported:
        graph["unsupported"] = [name]
    else:
        graph["gaps"] = ["Additional files omitted by Trailmark: 1"]
    checkpoint.write_text(json.dumps(state))
    before = checkpoint.read_bytes()
    dest = root.parent / "invalid" / run.name
    error = cli("prepare", root, dest, route, checkpoint, fail=True)
    assert "Invalid Trailmark evidence" in error and "Traceback" not in error
    assert checkpoint.read_bytes() == before and not (dest / "manifest.json").exists()


@checkpoint_routes
@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("methods,skips", [(1, 1), (2, 2), (2, 6)])
def test_unittest_skipped_checkpoint(project, route, schema, legacy, methods, skips):
    root, run, issues = project
    prepare(root, run, issues)
    state = read_assessment(run)
    state["schema"] = schema
    name = "test" if methods == 1 else "tests"
    state["tests"] = tests = {
        "image": "offline",
        "command": ["python3", "-m", "unittest", "-q"],
        "output": f"Ran {methods} {name} in 0.001s\n\nOK (skipped={skips})\n",
        "exit_code": 0,
        "omitted_bytes": 0,
        "unittest_methods": methods,
        "unittest_completed": 0,
        "unittest_body_failures": 0,
        "unittest_unobserved": 0,
        "status": "inconclusive",
        "gaps": ["Test command exited 0. The retained output does not confirm a test ran."],
    }
    if not legacy:
        tests.update(unittest_skipped_methods=methods, unittest_fixture_skips=0)
    saved = root.parent / "input.json"
    saved.write_text(json.dumps(state))
    good = root.parent / "good" / run.name
    cli("prepare", root, good, route, saved)
    assert read_assessment(good)["tests"] == tests

    # Keep the real summary and number of methods. Change the observation
    # together with its verdict, so a verdict-only check cannot pass this test.
    tests.update(unittest_completed=1, status="passed", gaps=[])
    saved.write_text(json.dumps(state))
    before = saved.read_bytes()
    bad = root.parent / "bad" / run.name
    assert "Inconsistent test records" in cli("prepare", root, bad, route, saved, fail=True)
    assert saved.read_bytes() == before and not any(bad.iterdir())


def test_resume_rejects_repeated_cards_before_assigning_checks(project):
    root, run, issues = project
    prepare(root, run, issues)
    saved = run / "assessment.json"
    data = json.loads(saved.read_text())
    data["draw"][1] = data["draw"][0]
    saved.write_text(json.dumps(data))
    fresh = root.parent / "resumed" / run.name
    assert "repeated card" in cli("prepare", root, fresh, "--resume", saved, fail=True)


def test_reuse_collection_revalidates_evidence_and_discards_reader_work(project):
    root, run, issues = project
    single_component(root, run, prepare(root, run, issues))
    cli("writer", root, run, answer=WRITER)
    saved = run / "assessment.json"
    old = json.loads(saved.read_text())
    old["schema"] = 2
    old.pop("survey_restarts")
    old.pop("priorities")
    saved.write_text(json.dumps(old))
    original = saved.read_bytes()
    (root.parent / "trailmark").unlink()
    issues.unlink()
    fresh = root.parent / "reused" / run.name
    stale = root.parent / "stale" / run.name
    assert "--reuse-collection" in cli("prepare", root, stale, "--resume", saved, fail=True)
    reply = cli("prepare", root, fresh, "--reuse-collection", saved)
    assert [job["kind"] for job in json.loads(reply["packet"])] == ["overview"]
    state = read_assessment(fresh)
    assert state["schema"] == 3 and state["collection_schema"] == 2
    for key in ("inventory", "structure", "issues", "tests", "draw"):
        assert state[key] == old[key]
    assert not state["survey"] and "writer" not in state
    assert saved.read_bytes() == original
    bad = root.parent / "bad" / run.name
    old["structure"]["module_links"] = [{"source": "label.py", "target": "other.py", "calls": 1}]
    saved.write_text(json.dumps(old))
    assert "Trailmark" in cli("prepare", root, bad, "--reuse-collection", saved, fail=True)


def test_resume_keeps_priorities_and_rechecks_comparisons(project):
    root, run, issues = project
    path = root.parent / "priorities.json"
    priority = "Whitespace at label boundaries"
    path.write_text(json.dumps([priority]))
    start = prepare(root, run, issues, "--priorities", path)
    assert json.loads(start["packet"])[0]["priorities"] == [priority]
    writer = single_component(root, run, start)
    assert json.loads(writer["packet"])["behaviors"][0]["priority"] == priority
    first = cli("writer", root, run, answer=WRITER)
    assert priority not in first["packet"]
    saved = run / "assessment.json"
    fresh = root.parent / "fresh" / run.name
    path.write_text('["Internal whitespace"]')
    assert "original priorities" in cli(
        "prepare", root, fresh, "--resume", saved, "--priorities", path, fail=True
    )
    path.unlink()
    assert cli("prepare", root, fresh, "--resume", saved)["packet"] == first["packet"]
    assert read_assessment(fresh)["priorities"] == [priority]
    data = json.loads(saved.read_text())
    data["writer"]["comparisons"][0]["sources"] = ["label.py:100"]
    saved.write_text(json.dumps(data))
    bad = root.parent / "bad" / run.name
    assert "out of range" in cli("prepare", root, bad, "--resume", saved, fail=True)


def test_spot_check_gaps_reach_adjudication(project, tmp_path):
    root, run, issues = project
    context = tmp_path / "DOSSIER.md"
    context.write_text("The team assumes label() removes all whitespace.")
    reply = prepare(root, run, issues, "--context", context, command=["pytest", "-q"])
    assert context.read_text() not in reply["packet"]
    reply = single_component(root, run, reply)
    assert context.read_text() in reply["packet"]
    jobs = json.loads(cli("writer", root, run, answer=WRITER)["packet"])
    target = next(j["id"] for j in jobs if j["claim_id"] == "D1")
    gap = dict(CHECK, id=target, result="gap", observation="Tabs are outside the trim set.")
    other = next(row for row in SAMPLE["checks"] if row["id"] != target)
    for invalid in ([gap], [gap, gap], [dict(gap, sources=[]), other]):
        cli("sample", root, run, answer={"checks": invalid}, fail=True)
    reply = cli("sample", root, run, answer={"checks": [gap, other]})
    assert context.read_text() not in reply["packet"] and gap["observation"] not in reply["packet"]
    cli("challenger", root, run, answer=CHALLENGER)
    unknown = dict(CHECK, id="Q3", result="unknown", sources=[], observation="No caller in scope.")
    reply = cli("recheck", root, run, answer={"checks": [unknown, RECHECK["checks"][1]]})
    assert gap["observation"] in reply["packet"]
    cli("adjudicator", root, run, answer=ADJUDICATOR, fail=True)
    fixed = dict(DECISION, conclusion=f"[{target}] Only spaces are trimmed, confirming the gap.")
    response = dict(ADJUDICATOR, decisions=[fixed, ACTION])
    result = cli("adjudicator", root, run, answer=response)
    assert result["status"] == "partial"
    report = (run / "report.md").read_text()
    assert gap["observation"] in report and unknown["observation"] in report
    assert len(read_manifest(run)["spot_checks"]) == 4


def test_invalid_records_preserve_checkpoint(project):
    root, run, issues = project
    single_component(root, run, prepare(root, run, issues))
    for claims in ([DESIGN], [dict(DESIGN, sources=["label.py:9"]), ISSUE], []):
        cli("writer", root, run, answer=dict(WRITER, claims=claims), fail=True)
    invalid = dict(WRITER, claims=[dict(DESIGN, sources=["label:2"]), ISSUE])
    assert "full inventory path" in cli("writer", root, run, answer=invalid, fail=True)
    ranged = dict(WRITER, claims=[dict(DESIGN, sources=["label.py:1-2"]), ISSUE])
    assert "one positive line" in cli("writer", root, run, answer=ranged, fail=True)
    cli("writer", root, run, answer=WRITER)
    cli("sample", root, run, answer=SAMPLE)
    wrong = [dict(row, id="unknown") for row in CHALLENGER["challenges"]]
    cli("challenger", root, run, answer={"challenges": wrong}, fail=True)
    cli("challenger", root, run, answer=CHALLENGER)
    cli("recheck", root, run, answer=RECHECK)
    bad = dict(ADJUDICATOR, decisions=[DECISION, dict(ACTION, fix="")])
    assert "regression check for I7" in cli("adjudicator", root, run, answer=bad, fail=True)
    assert "adjudicator" not in read_assessment(run)
    assert cli("adjudicator", root, run, answer=ADJUDICATOR)["status"] == "partial"
    assert "unavailable" in (run / "report.md").read_text()


def test_twenty_files_require_component_and_integration_evidence(project):
    root, _, issues = project
    run = expand_project(root, 20)
    reply = prepare(root, run, issues, command=["pytest", "-q"])
    (overview,) = json.loads(reply["packet"])
    assert overview["kind"] == "overview" and len(overview["files"]) == 20
    reply = survey(root, run, reply)
    jobs = json.loads(reply["packet"])
    assert reply["next"] == "survey" and len(jobs) == 3
    checkpoint = run / "assessment.json"
    original = checkpoint.read_bytes()
    cli("writer", root, run, answer=WRITER, fail=True)
    reviews = [survey_answer(job) for job in jobs]
    cli("survey", root, run, answer={"reviews": reviews[:-1]}, fail=True)
    # The overview cites every file. That cannot substitute for a component's own evidence.
    leaf = reviews[1]["evidence"]
    missing = leaf.pop()
    cli("survey", root, run, answer={"reviews": reviews}, fail=True)
    assert checkpoint.read_bytes() == original
    # A reader may account for a file it couldn't review by recording that limitation.
    reason = "The reader stopped before reaching this file."
    leaf.append(dict(missing, line=0, observation=reason))
    pending = cli("survey", root, run, answer={"reviews": reviews})
    assert pending["next"] == "survey"
    assert reason in (run / "report.md").read_text()
    original = checkpoint.read_bytes()
    fresh = root.parent / "resumed" / run.name
    reply = cli("prepare", root, fresh, "--resume", checkpoint)
    assert reply["packet"] == pending["packet"]
    seen = {job["id"]: job for job in [overview, *jobs]}
    while reply["next"] == "survey":
        batch = json.loads(reply["packet"])
        assert 1 <= len(batch) <= 3
        for job in batch:
            assert job["id"] not in seen
            if job["kind"] == "integration":
                assert 2 <= len(job["children"]) <= 3
                assert job["overview"] == survey_answer(overview)
                assert [row["id"] for row in job["child_reviews"]] == job["children"]
                for child in job["child_reviews"]:
                    assert child["summary"] == survey_answer(seen[child["id"]])["summary"]
            seen[job["id"]] = job
        reply = survey(root, fresh, reply)
    assert reply["next"] == "writer"
    components = [j for j in seen.values() if j["kind"] == "component"]
    assert sorted(p for j in components for p in j["files"]) == overview["files"]
    assert any(
        j["kind"] == "integration" and j["files"] == overview["files"] for j in seen.values()
    )
    reply = finish(root, fresh)
    assert reply["next"] == "done" and reply["status"] == "partial"
    coverage = read_manifest(fresh)["coverage"]
    assert coverage["files_reviewed"] == 19 and coverage["files_total"] == 20
    assert coverage["files_without_evidence"] == [missing["path"]]
    assert coverage["reviews_completed"] == coverage["reviews_total"] == len(seen)
    assert reason in (fresh / "report.md").read_text()
    assert checkpoint.read_bytes() == original


def test_interactive_survey_stops_after_nine_readers_and_requires_resume(project):
    root, _, issues = project
    run = expand_project(root, 60)
    reply = prepare(root, run, issues)
    seen = []
    for window in range(2):
        start = len(seen)
        while reply["next"] == "survey":
            jobs = json.loads(reply["packet"])
            assert 1 <= len(jobs) <= 3
            seen.extend(job["id"] for job in jobs)
            assert len(seen) - start <= 9
            reply = survey(root, run, reply)
        if window:
            break
        assert len(seen) == 9 and reply["next"] == "resume"
        assert reply["status"] == "partial" and not reply["packet"]
        checkpoint = run / "assessment.json"
        saved = checkpoint.read_bytes()
        manifest = read_manifest(run)
        assert manifest["coverage"]["reviews_completed"] == 9
        assert manifest["coverage"]["pending"] and "survey" not in manifest["completed"]
        assert "resume" in cli("survey", root, run, answer={"reviews": []}, fail=True)
        run = root.parent / "second" / run.name
        reply = cli("prepare", root, run, "--resume", checkpoint)
        assert reply["next"] == "survey" and checkpoint.read_bytes() == saved
    assert reply["next"] == "writer"
    assert len(set(seen)) == len(seen) == manifest["coverage"]["reviews_total"]


def test_resume_preserves_evidence_and_refuses_changed_source(project):
    root, run, issues = project
    single_component(root, run, prepare(root, run, issues))
    assigned = cli("writer", root, run, "--answer", json.dumps(WRITER))
    checkpoint = run / "assessment.json"
    original = checkpoint.read_bytes()
    (root.parent / "trailmark").unlink()
    issues.unlink()
    fresh = root.parent / "resumed" / run.name
    reply = cli("prepare", root, fresh, "--resume", checkpoint)
    assert reply["next"] == "sample" and assigned["packet"] == reply["packet"]
    assert read_assessment(fresh)["writer"] == WRITER
    (root / "label.py").write_text("def label(text):\n    return text.strip()\n")
    cli("sample", root, fresh, answer=SAMPLE, fail=True)
    changed = root.parent / "changed" / cli("key", root)
    cli("prepare", root, changed, "--resume", checkpoint, fail=True)
    assert checkpoint.read_bytes() == original


def test_never_write_to_source_or_replace_an_existing_report(project):
    root, run, issues = project
    inside = root / run.name
    cli("prepare", root, inside, "--issues", issues, fail=True)
    assert not inside.exists()
    run.mkdir()
    report = run / "report.md"
    report.write_text("Earlier review")
    cli("prepare", root, run, "--issues", issues, fail=True)
    assert report.read_text() == "Earlier review"


@pytest.fixture(params=["direct", "symlink"])
def module_checkout(project, tmp_path, request):
    checkout, _, issues = project
    module = checkout / "src" / "labels"
    module.mkdir(parents=True)
    (checkout / "label.py").rename(module / "label.py")
    subprocess.run(["git", "init", "-q", checkout], check=True)
    parent = checkout
    if request.param == "symlink":
        parent = tmp_path / "alias"
        parent.symlink_to(checkout, target_is_directory=True)
    return module, issues, parent / "reports"


def test_module_output_must_leave_the_worktree(module_checkout, tmp_path):
    module, issues, output = module_checkout
    key = cli("key", module)
    bad = output / key
    error = cli("prepare", module, bad, "--issues", issues, fail=True)
    assert "outside" in error and not bad.parent.exists()
    good = tmp_path / "reports" / key
    assert cli("prepare", module, good, "--issues", issues)["next"] == "survey"
    assert "outside" in cli("survey", module, bad, fail=True)
    assert not output.exists()


def test_module_with_a_gitfile_excludes_its_whole_worktree(project, tmp_path):
    checkout, _, issues = project
    module = checkout / "part"
    module.mkdir()
    (checkout / "label.py").rename(module / "label.py")
    subprocess.run(
        ["git", "init", "-q", "--separate-git-dir", tmp_path / "metadata", checkout],
        check=True,
    )
    assert (checkout / ".git").is_file()
    key = cli("key", module)
    destination = json.loads(cli("key", module, "--json"))
    assert destination == {"name": key, "exclude_root": str(checkout.resolve())}
    bad = checkout / "results" / key
    assert "outside" in cli("prepare", module, bad, "--issues", issues, fail=True)
    assert not bad.parent.exists()


@pytest.fixture
def calcifier(project, tmp_path):
    executable = shutil.which("calcifier")
    if not executable:
        pytest.skip("Install Calcifier 0.2.0 to exercise the optional recipe")
    config = tmp_path / "agents.json"
    recipe = SCRIPT.parents[1] / ".calcifier/recipe.py"

    def run(root, output, *worker_args, **inputs):
        worker = {
            "target": {"command": [sys.executable, *worker_args]},
            "runtime": {"kind": "host"},
            "capabilities": ["read"],
            "timeout_seconds": 30,
        }
        config.write_text(json.dumps({"version": 1, "agents": {"worker": worker}}))
        args = [executable, "exec", recipe, "--agent-config", config, "--trust"]
        for key, value in dict(root=root, **inputs).items():
            args.extend(["--input", f"{key}={value}"])
        return subprocess.run(
            [*args, "--output-dir", output],
            cwd=tmp_path,
            text=True,
            capture_output=True,
            timeout=60,
            env={**os.environ, "CALCIFIER_TRUST_STORE": str(tmp_path / "test-trust.json")},
        )

    return run


def test_recipe_excludes_module_worktree(module_checkout, calcifier):
    module, issues, output = module_checkout
    result = calcifier(module, output, "-c", "raise SystemExit(2)", issues=issues)
    assert result.returncode != 0
    assert "inside an excluded root" in result.stderr + result.stdout, result.stderr + result.stdout
    assert not output.exists()


def prepare_scope(project, scope):
    root, _, issues = project
    if scope != ".":
        (root / scope).mkdir()
        shutil.copy(root / "label.py", root / scope / "label.py")
        (root.parent / "trailmark").write_text(GRAPH.replace(".glob(", ".rglob("))
    run = root.parent / cli("key", root, f"--scope={scope}")
    prepare(root, run, issues, f"--scope={scope}")
    return run


@pytest.mark.parametrize("route", ["--resume", "--reuse-collection"])
@pytest.mark.parametrize("scope", [".", "-legacy"])
def test_prepare_example_accepts_saved_local_issues(project, route, scope):
    root, _, issues = project
    run = prepare_scope(project, scope)
    saved = run / "assessment.json"
    before = saved.read_bytes()
    issues.unlink()  # Both routes must rely only on the saved export.
    fresh = root.parent / "new" / run.name
    skill = (SCRIPT.parents[1] / "SKILL.md").read_text()

    def example(action):
        command = next(s for s in skill.split("`") if f'"$SCRIPT" {action} ' in s)
        tokens = shlex.split(command)
        values = dict(ROOT=root, RUN=fresh, SCOPE=scope, ISSUES=issues)
        return [Template(arg).substitute(values) for arg in tokens[tokens.index(action) :]]

    assert cli(*example("key")) == run.name
    reply = cli(*example("prepare"), route, saved)
    assert reply["next"] == "survey"
    restored = read_assessment(fresh)
    assert restored["inventory"]["files"] == [(Path(scope) / "label.py").as_posix()]
    assert restored["issues"] == json.loads(before)["issues"]
    assert restored["issues"]["items"][0]["number"] == 7
    assert saved.read_bytes() == before


@pytest.mark.parametrize("line,message", [("1", "Error"), (True, "Error"), (1, 42)])
def test_bad_diagnostic_blocks_preparation(project, line, message):
    root, run, issues = project
    location = f"dict(file_path=str(files[0]), start_line={line!r})"
    diagnostic = f"[dict(location={location}, message={message!r})]"
    tool = root.parent / "trailmark"
    tool.write_text(GRAPH.replace('"parse_diagnostics": []', f'"parse_diagnostics": {diagnostic}'))
    reply = prepare(root, run, issues)
    state = read_assessment(run)
    assert reply["status"] == "blocked" and reply["next"] == "done" and not reply["packet"]
    assert "Invalid Trailmark graph" in state["blocked"] and "survey" not in state


def test_missing_trailmark_blocks_review(project):
    root, run, issues = project
    (root.parent / "trailmark").unlink()
    reply = prepare(root, run, issues)
    assert reply["next"] == "done" and reply["status"] == "blocked"
    assert read_manifest(run)["status"] == "blocked"
    assert "Trailmark" in (run / "report.md").read_text()


@pytest.mark.parametrize(
    "args",
    [
        ["-k", "price or tax"],
        ["-k", "price  and  tax", "tests/a file's name.py"],
        ["", "literal `code` | [link](example)", "a\\b", "--color=yes"],
        ["test\tfile.py", "line\n# heading", "\u2028"],
    ],
)
def test_report_preserves_command_arguments(project, args):
    root, run, issues = project
    command = ["pytest", *args]
    prepare(root, run, issues, command=command)
    checkpoint = run / "assessment.json"
    assert json.loads(checkpoint.read_text())["tests"]["command"] == command
    report = (run / "report.md").read_text()
    shell = all(arg.isprintable() for arg in command)
    label = "Test command" if shell else "Test arguments (JSON)"
    prefix = f"{label}\n\n    "
    assert prefix in report
    line = report.partition(prefix)[2].splitlines()[0]
    assert (shlex.split(line) if shell else json.loads(line)) == command
    assert "\n# heading" not in report
    resumed = root.parent / "resume" / run.name
    cli("prepare", root, resumed, "--resume", checkpoint)
    assert (resumed / "report.md").read_text() == report


def test_markdown_preserves_literal_and_citation_whitespace(project):
    root, _, issues = project
    filename = "label  spec.py"
    (root / filename).write_text("pass\n")
    run = root.parent / cli("key", root)
    reply = prepare(root, run, issues)
    (job,) = json.loads(reply["packet"])
    row = survey_answer(job)
    literal = "  a\t  b\n# `unexpected` | [next](note)\u2028  "
    row["examples"][0].update(input=literal, expected="x  y", sources=[filename + ":1"])
    cli("survey", root, run, answer={"reviews": [row]})
    report = (run / "report.md").read_text()
    for field, value in [("Input", literal), ("Expected", "x  y"), ("Contract", filename + ":1")]:
        rendered = report.split(f"- {field} — ", 1)[1].splitlines()[0]
        assert rendered.count("`") == 2 and rendered[0] == rendered[-1] == "`"
        assert "|" not in rendered
        assert json.loads(rendered[1:-1]) == value
    assert "\n# `unexpected`" not in report


def test_save_preserves_surrogate_escaped_paths(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    from payne import save

    # Some filesystems cannot create this Unix filename. Use the exact string
    # Python would get from decoding a path ending in the byte 0xff.
    scope = "café-\udcff"
    state = {
        "started": "2026-01-01T00:00:00+00:00",
        "blocked": f"Could not inspect {scope}",
        "inventory": {
            "revision": "unborn",
            "scope": scope,
            "files": [f"{scope}/label.py"],
            "fingerprint": "a" * 64,
        },
    }
    reply = save(tmp_path, state, tmp_path)
    assert reply["status"] == "blocked"
    assert json.loads((tmp_path / "assessment.json").read_text(encoding="utf-8")) == state
    assert json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))["scope"] == scope
    assert r"café-\udcff" in (tmp_path / "report.md").read_text(encoding="utf-8")
    for name, digest in reply["hashes"].items():
        assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == digest


@pytest.fixture
def issue_checkout(project):
    root, _, issues = project
    subprocess.run(["git", "init", "-q", root], check=True)
    subprocess.run(["git", "add", "label.py"], cwd=root, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Label example",
        ],
        cwd=root,
        check=True,
    )
    return root, root.parent / cli("key", root), issues


def set_origin(root, url):
    subprocess.run(["git", "config", "remote.origin.url", url], cwd=root, check=True)


@pytest.mark.parametrize("route", ["--issues", "--resume", "--reuse-collection"])
@pytest.mark.parametrize(
    "host",
    ["github.com", "api.github.com/repos", "API.GitHub.com:443/repos"],
    ids=["web", "rest", "rest443"],
)
@pytest.mark.parametrize(
    "origin,conflict",
    [
        ("git@github.com:first/issues.git", "repository"),
        ("https://GitHub.com/first/issues.git", "repository"),
        ("ssh://git@github.com:22/first/issues.git", "repository"),
        ("git@github.com:first/issues.git", "number"),
        ("", "number"),
    ],
    ids=["ssh", "case", "port", "number", "no-origin"],
)
def test_issue_repository_must_match_even_with_project_digest(
    issue_checkout, route, host, origin, conflict
):
    root, run, issues = issue_checkout
    if origin:
        set_origin(root, origin)
    rows = json.loads(issues.read_bytes())
    rows[0].update(
        url=f"https://{host}/FIRST/Issues/issues/7",
        closedByPullRequestsReferences=[
            {"number": 8, "url": "https://github.com/second/labels/pull/8"}
        ],
    )
    issues.write_text(json.dumps(rows))
    prepare(root, run, issues)
    original = run / "assessment.json"
    before = original.read_bytes()
    state = json.loads(before)
    assert state["project_sha256"] and state["issues"]["status"] == "complete"
    assert state["issues"]["items"][0]["closedByPullRequestsReferences"]

    # Change one part of the issue link. A PR in a different repo is valid.
    changed = root.parent / "changed.json"
    items = state["issues"]["items"]
    data = items if route == "--issues" else state
    if route != "--issues":
        good = root.parent / "match" / run.name
        cli("prepare", root, good, route, original)
        assert read_assessment(good)["issues"] == state["issues"]
    owner, number = ("second", 7) if conflict == "repository" else ("first", 42)
    items[0]["url"] = f"https://{host}/{owner}/issues/issues/{number}/?next=/issues/7#issue"
    changed.write_text(json.dumps(data))
    target = root.parent / "conflict" / run.name
    error = cli("prepare", root, target, route, changed, fail=True)
    assert f"issue {conflict}" in error and "github.com" not in error
    assert not any(target.iterdir()) and original.read_bytes() == before


@pytest.mark.parametrize("rewrite", [False, True], ids=["two-urls", "alias"])
def test_project_identity_uses_fetch_url(issue_checkout, rewrite):
    root, run, _ = issue_checkout
    upstream = "https://github.com/first/labels.git"
    fork = "https://github.com/second/other.git"

    def config(*args):
        subprocess.run(["git", "config", *args], cwd=root, check=True)

    if rewrite:
        set_origin(root, "work:labels.git")
        config("url.https://github.com/first/.insteadOf", "work:")
    else:
        set_origin(root, upstream)
        config("--add", "remote.origin.url", fork)
    config("remote.origin.pushurl", fork)
    # Git resolves the destination locally, without contacting a remote.
    fetch = subprocess.check_output(
        ["git", "ls-remote", "--get-url", "origin"], cwd=root, text=True
    )
    assert fetch == upstream + "\n"
    gh = root.parent / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "args = dict(arg.split('=', 1) for arg in sys.argv if '=' in arg)\n"
        "url = 'https://github.com/{owner}/{name}/issues/7'.format(**args)\n"
        "issue = dict(number=7, title='Trim tabs', state='OPEN', url=url)\n"
        "page = {'nodes': [issue], 'pageInfo': {'hasNextPage': False}}\n"
        "print(json.dumps({'data': {'repository': {'issues': page}}}))\n"
    )
    gh.chmod(0o755)
    cli("prepare", root, run)
    saved = run / "assessment.json"
    state = json.loads(saved.read_bytes())
    assert state["issues"]["status"] == "complete"
    assert state["issues"]["items"][0]["url"] == "https://github.com/first/labels/issues/7"

    # A single equivalent fetch URL must identify the same project.
    config("--replace-all", "remote.origin.url", upstream)
    config("--unset", "remote.origin.pushurl")
    gh.unlink()
    restored = root.parent / "restored" / run.name
    cli("prepare", root, restored, "--resume", saved)
    assert read_assessment(restored)["issues"] == state["issues"]


def test_project_identity_during_collection(issue_checkout):
    root, run, _ = issue_checkout
    set_origin(root, "https://github.com/first/labels.git")
    gh = root.parent / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, subprocess, sys\n"
        "assert 'owner=first' in sys.argv and 'name=labels' in sys.argv\n"
        f"subprocess.run(['git', '-C', {str(root)!r}, 'config', 'remote.origin.url', "
        "'git@github.com:second/labels.git'], check=True)\n"
        "page = {'nodes': [], 'pageInfo': {'hasNextPage': False}}\n"
        "print(json.dumps({'data': {'repository': {'issues': page}}}))\n"
    )
    gh.chmod(0o755)
    assert "root or Git origin" in cli("prepare", root, run, fail=True)
    assert not any(run.iterdir())


@pytest.mark.parametrize("route", ["--resume", "--reuse-collection"])
@pytest.mark.parametrize("change", ["copy", "origin", "fork", "remove", "fetch"])
def test_checkpoint_project_identity(issue_checkout, route, change):
    root, run, issues = issue_checkout
    origin = "https://github.com/first/labels.git"
    set_origin(root, origin)
    single_component(root, run, prepare(root, run, issues))
    cli("writer", root, run, answer=WRITER)
    saved = run / "assessment.json"
    before = saved.read_bytes()
    issues.unlink()
    (root.parent / "trailmark").unlink()

    # A symlink to this checkout and an equivalent GitHub URL are the same project.
    alias = root.parent / "alias"
    alias.symlink_to(root, target_is_directory=True)
    set_origin(root, "git@github.com:first/labels.git")
    continued = root.parent / "continued" / run.name
    cli("prepare", alias, continued, route, saved)
    checkpoint = continued / "assessment.json"
    good = checkpoint.read_bytes()
    assert ("writer" in json.loads(good)) == (route == "--resume")
    assert json.loads(good)["issues"] == json.loads(before)["issues"]
    assert os.fsencode(root.resolve()) not in good and b"github.com" not in good

    # Hold HEAD, scope, source bytes, test results and issue export constant.
    target = root
    if change in ("copy", "fork"):
        target = shutil.copytree(root, root.parent / "other")
    if change in ("origin", "fork", "fetch"):
        set_origin(target, "https://github.com/second/labels.git")
    if change == "fetch":
        # Keep the old repository as the last URL while changing the fetch URL.
        subprocess.run(
            ["git", "config", "--add", "remote.origin.url", origin], cwd=root, check=True
        )
    if change == "remove":
        subprocess.run(["git", "config", "--unset", "remote.origin.url"], cwd=root, check=True)
    assert cli("key", target) == run.name
    for index, source in enumerate((saved, checkpoint)):
        fresh = root.parent / f"rejected-{index}" / run.name
        error = cli("prepare", target, fresh, route, source, fail=True)
        assert "root or Git origin" in error and "github.com" not in error
        assert not any(fresh.iterdir())
    assert saved.read_bytes() == before and checkpoint.read_bytes() == good


def test_reader_cannot_switch_projects(project):
    root, run, issues = project
    first = prepare(root, run, issues)
    copy = shutil.copytree(root, root.parent / "copy")
    assert cli("key", copy) == run.name
    before = (run / "assessment.json").read_bytes()
    reviews = [survey_answer(job) for job in json.loads(first["packet"])]
    error = cli("survey", copy, run, answer={"reviews": reviews}, fail=True)
    assert "root or Git origin" in error
    assert (run / "assessment.json").read_bytes() == before
    assert survey(root, run, first)["next"] == "survey"


@pytest.mark.parametrize("route,schema", [("--resume", 3), ("--reuse-collection", 2)])
def test_legacy_project_identity(issue_checkout, route, schema):
    root, run, issues = issue_checkout
    set_origin(root, "https://github.com/first/labels.git")
    rows = json.loads(issues.read_bytes())
    rows[0]["url"] = "https://github.com/first/labels/issues/7"
    issues.write_text(json.dumps(rows))
    prepare(root, run, issues)
    saved = run / "assessment.json"
    state = json.loads(saved.read_bytes())
    state.pop("project_sha256", None)
    state["schema"] = schema
    saved.write_text(json.dumps(state))
    before = saved.read_bytes()
    issues.unlink()
    set_origin(root, "git@github.com:second/labels.git")
    bad = root.parent / "bad" / run.name
    assert "issue repository" in cli("prepare", root, bad, route, saved, fail=True)
    set_origin(root, "git@github.com:first/labels.git")
    fresh = root.parent / "fresh" / run.name
    cli("prepare", root, fresh, route, saved)
    assert "original project" in (fresh / "report.md").read_text()
    checkpoint = fresh / "assessment.json"
    reused = root.parent / "again" / run.name
    cli("prepare", root, reused, "--reuse-collection", checkpoint)
    assert "original project" in (reused / "report.md").read_text()
    copy = shutil.copytree(root, root.parent / "copy")
    assert "root or Git origin" in cli("prepare", copy, bad, "--resume", checkpoint, fail=True)
    assert saved.read_bytes() == before


def test_revision_pin_and_scope(issue_checkout):
    root, run, issues = issue_checkout
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    assert rev[:12] in run.name
    cli("prepare", root, run, "--revision", "bad-revision", fail=True)
    prepare(root, run, issues, "--revision", rev)
    assert read_manifest(run)["revision"] == rev


def recipe_runner(calcifier, root, run, surveys, responses=RESPONSES):
    """Use the shipped recipe with a local worker that answers each assignment by ID."""
    tmp_path = root.parent
    by_id = {row["id"]: row for row in surveys}
    state = read_assessment(run)
    plan = state["plan"]
    scope = state["inventory"]["scope"]
    links = {job["id"]: job["links"] for level in plan for job in level}
    answers = {key: responses[key] for key in ("writer", "challenger", "adjudicator")}
    assert by_id.keys() == links.keys()
    worker = tmp_path / "reviewer.py"
    worker.write_text(
        "import json, os, sys\n"
        "view = json.loads(os.environ['CALCIFIER_AGENT_CONTRACT'])['filesystem']\n"
        "assert view['mode'] == 'read-only'\n"
        "prompt = sys.stdin.read()\n"
        "if 'Perform one coverage review.' in prompt:\n"
        "    job, _ = json.JSONDecoder().raw_decode(prompt.split('Assignment:\\n')[1])\n"
        f"    assert job['links'] == {links!r}[job['id']]\n"
        f"    response = {by_id!r}[job['id']]\n"
        "elif 'Perform one spot check.' in prompt:\n"
        "    job, _ = json.JSONDecoder().raw_decode(prompt.split('Assignment:\\n')[1])\n"
        f"    response = dict({responses['sample']['checks'][0]!r}, id=job['id'])\n"
        "else:\n"
        f"    answers = {answers!r}\n"
        "    role, response = next((k,v) for k,v in answers.items() if "
        "f'Perform only the {k} role' in prompt)\n"
        "    if role == 'challenger':\n"
        "        assert answers['writer']['claims'][0]['evidence'] not in prompt\n"
        "print(json.dumps({'version': 1, 'output': json.dumps(response)}))\n"
    )

    def execute(checkpoint, output, *, priorities=None):
        inputs = dict(resume=checkpoint)
        if priorities:
            inputs = dict(reuse_collection=checkpoint, priorities=priorities)
        if scope != ".":
            inputs["scope"] = scope
        result = calcifier(root, output, str(worker), **inputs)
        assert result.returncode == 0, result.stderr + result.stdout
        directory = output / run.name
        if read_manifest(directory)["next"] == "resume":
            assert f'--input "root={root}"' in result.stdout
            assert f'--input "scope={scope}"' in result.stdout
            assert f"resume={directory / 'assessment.json'}" in result.stdout
        return directory

    return execute


def test_recipe_dash_scope(project, calcifier):
    root, _, _ = project
    scope = "-legacy"
    run = prepare_scope(project, scope)
    saved = run / "assessment.json"
    plan = json.loads(saved.read_bytes())["plan"]
    answers = [survey_answer(job) for level in plan for job in level]

    def scoped(data):
        # Keep the fixture's citations relative to the project root.
        return json.loads(json.dumps(data).replace('"label.py', f'"{scope}/label.py'))

    execute = recipe_runner(calcifier, root, run, scoped(answers), scoped(RESPONSES))
    result = execute(saved, root.parent / "recipe")
    manifest = read_manifest(result)
    assert manifest["scope"] == scope and manifest["next"] == "done"
    assert manifest["coverage"]["files_reviewed"] == 1
    state = read_assessment(result)
    assert state["inventory"]["files"] == [f"{scope}/label.py"]


def test_offline_recipe_parity(project, tmp_path, calcifier):
    """Resume across the survey budget and compare the final report with the CLI's."""
    root, _, issues = project
    (root / "__init__.py").touch()
    run = expand_project(root, 39)
    reply = prepare(root, run, issues)
    prepared = tmp_path / "prepared.json"
    shutil.copyfile(run / "assessment.json", prepared)
    total = read_manifest(run)["coverage"]["reviews_total"]
    while reply["next"] == "survey":
        reply = survey(root, run, reply)
    assert reply["next"] == "resume" and not reply["packet"]
    first_cli = run
    run = tmp_path / "second" / run.name
    reply = cli("prepare", root, run, "--resume", first_cli / "assessment.json")
    while reply["next"] == "survey":
        reply = survey(root, run, reply)
    assert reply["next"] == "writer"
    finish(root, run)
    surveys = read_assessment(run)["survey"]
    assert len({row["id"] for row in surveys}) == total > 9
    execute = recipe_runner(calcifier, root, run, surveys)

    first = execute(prepared, tmp_path / "first")
    manifest = read_manifest(first)
    assert manifest["next"] == "resume" and manifest["status"] == "partial"
    assert (first / "report.md").read_bytes() == (first_cli / "report.md").read_bytes()
    initial = read_assessment(first)["survey"]
    assert len(initial) == 9 and initial == surveys[:9]
    coverage = manifest["coverage"]
    assert coverage["files_reviewed"] == coverage["files_total"] == 40
    assert coverage["reviews_completed"] == len(initial) < coverage["reviews_total"]
    assert coverage["integrations_completed"] == 1
    assert "Integration readers finished 1 of 4" in (first / "report.md").read_text()
    assert coverage["pending"] == [row["id"] for row in surveys[len(initial) :]]
    assert "survey" not in manifest["completed"]
    actual = execute(first / "assessment.json", tmp_path / "recipe")
    assert (actual / "report.md").read_bytes() == (run / "report.md").read_bytes()
    final = read_manifest(actual)
    assert final["status"] == "partial"
    assert final["coverage"]["files_reviewed"] == 40
    assert final["coverage"]["reviews_completed"] == total
    assert final["coverage"]["pending"] == [] and "survey" in final["completed"]
    for directory in (run, actual):
        data = read_assessment(directory)
        assert data["adjudicator"] == ADJUDICATOR
        assert data["survey"] == surveys


CHECKOUT = dict(
    EXAMPLE,
    input="One item at checkout",
    expected="$1.25",
    sources=["receipt.py:4"],
    files=["receipt.py", "price.py"],
)


def checkout_project(root, size, *, fixed=False):
    """Two groups of six files share one call. Only unrelated label files vary."""
    (root / "price.py").write_text("def cents(n):\n    return 125 * n\n")
    amount = "cents(n) / 100" if fixed else "cents(n)"
    (root / "receipt.py").write_text(
        "from price import cents\n"
        "def display(dollars):\n    return f'${dollars:.2f}'\n"
        "def checkout(n):  # One item costs $1.25.\n"
        f"    return display({amount})\n"
    )
    calls = [{"kind": "calls", "source": "receipt.py", "target": "price.py"}]
    for i in range(1, 6):
        for module, function, value, expected, zero in (
            ("price", "cents", i, 125 * i, 0),
            ("receipt", "display", 1.25 * i, f"${1.25 * i:.2f}", "$0.00"),
        ):
            test = f"test_{module}_{i}.py"
            (root / test).write_text(
                f"from {module} import {function}\n"
                f"def test_item():\n    assert {function}({value}) == {expected!r}\n"
                f"    assert {function}(0) == {zero!r}\n"
            )
            calls.extend([{"kind": "calls", "source": test, "target": f"{module}.py"}] * 2)
    (root.parent / "calls.json").write_text(json.dumps(calls))
    return expand_project(root, size - 12)


@pytest.mark.parametrize(
    ("fixed", "wrong_price", "failures", "shown"),
    [
        pytest.param(False, False, 1, "$125.00", id="mismatch"),
        pytest.param(True, False, 0, "$1.25", id="corrected"),
        pytest.param(True, True, 6, "$1.00", id="price-change"),
    ],
)
def test_checkout_assertions(project, monkeypatch, fixed, wrong_price, failures, shown):
    """Change one operation at a time, keeping every assertion and input fixed."""
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    from checks import _PROBE, _pytest_cases, assertion_failures

    root, _, _ = project
    checkout_project(root, 37, fixed=fixed)
    if wrong_price:
        (root / "price.py").write_text("def cents(n):\n    return 100 * n\n")
    (root / "test_checkout.py").write_text(
        "from receipt import checkout\ndef test_checkout():\n    assert checkout(1) == '$1.25'\n"
    )
    report = root.parent / "purchase.xml"
    shutil.copyfile(_PROBE, root.parent / "payne_probe.py")
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--tb=short",
            "-p",
            "payne_probe",
            f"--junit-xml={report}",
        ],
        cwd=root,
        env={
            **os.environ,
            "PYTHONPATH": str(root.parent),
            "PYTEST_ADDOPTS": "",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        },
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == int(bool(failures)), result.stderr + result.stdout
    cases = _pytest_cases(report, "payne_probe")
    assert cases["pytest_passes"] == cases["pytest_observed_passes"] == 11 - failures
    assert len(cases["pytest_failures"]) == failures
    tests = {
        "status": "failed" if failures else "passed",
        "command": ["pytest", "-q", "--tb=short"],
        "output": result.stdout,
        **cases,
    }
    assert bool(assertion_failures(tests, "test_checkout.py:3")) is bool(failures)
    assert bool(assertion_failures(tests, "test_price_1.py:3")) is wrong_price
    assert not assertion_failures(tests, "test_receipt_1.py:3")
    assert f"{11 - failures} passed" in result.stdout
    if failures:
        assert f"{failures} failed" in result.stdout
        assert "test_checkout.py::test_checkout" in result.stdout
        assert shown in result.stdout


def checkout_responses(fixed):
    """Script only the reporting contract. A separate test runs the hidden assertion."""
    sources = ["receipt.py:5", "price.py:2"]
    observed = "One item displays $1.25." if fixed else "One item displays $125.00."
    comparison = dict(
        COMPARISON,
        result="supported" if fixed else "contradicted",
        observed=observed,
        sources=sources,
        alternative="The formatter could receive cents."
        if fixed
        else "Checkout could convert to dollars.",
        distinguishes="Compare checkout(1) with the documented $1.25.",
        test_current="pass",
        test_alternative="pass",
        test_source="test_receipt_1.py:3",
        test_reason="The test passes dollars directly to display and skips checkout.",
    )
    claim = dict(
        DESIGN,
        claim=observed,
        kind="strength" if fixed else "maintenance",
        evidence="The pricing helper returns 125 cents per item.",
        sources=sources,
    )
    decision = dict(
        DECISION,
        verdict="accepted",
        conclusion=observed,
        sources=sources,
        fix="" if fixed else "Convert the total to dollars before calling display.",
        test="Assert checkout(1) displays $1.25.",
    )
    check = dict(CHECK, sources=sources[:1], observation="The caller supplies the amount.")
    return {
        "writer": {"claims": [claim], "gaps": [], "comparisons": [comparison]},
        "sample": {"checks": [dict(check, id="Q1")]},
        "challenger": {
            "challenges": [dict(id="D1", position="agree", reason=observed, sources=sources)]
        },
        "recheck": {"checks": [dict(check, id="Q2")]},
        "adjudicator": {"summary": observed, "decisions": [decision], "comparisons": [comparison]},
    }


def test_checkout_adjudicator_corrects_an_apparent_strength(project):
    """A valid writer record can still give the expected price for the wrong implementation."""
    root, _, issues = project
    run = checkout_project(root, 13)
    issues.write_text("[]")
    reply = prepare(root, run, issues)
    while reply["next"] == "survey":
        reply = survey(root, run, reply)
    mistaken = checkout_responses(True)
    correct = checkout_responses(False)
    cli("writer", root, run, answer=mistaken["writer"])
    cli("sample", root, run, answer=mistaken["sample"])
    objection = correct["challenger"]["challenges"][0]
    objection.update(position="disagree", reason="The 125 cents reach display without conversion.")
    cli("challenger", root, run, answer=correct["challenger"])
    cli("recheck", root, run, answer=correct["recheck"])
    final = correct["adjudicator"]
    decision = final["decisions"][0]
    decision["verdict"] = "corrected"
    bad = dict(final, decisions=[dict(decision, fix="", test="")])
    assert "regression check" in cli("adjudicator", root, run, answer=bad, fail=True)
    cli("adjudicator", root, run, answer=final)
    report = (run / "report.md").read_text()
    assert "## Recommended changes" in report and "## Strengths" not in report
    assert "B1 · contradicted" in report and decision["test"] in report
    coverage = read_manifest(run)["coverage"]
    assert coverage["behaviors_contradicted"] == 1 and coverage["behaviors_supported"] == 0


@pytest.mark.parametrize(
    ("size", "resume"),
    [
        pytest.param(36, False, id="36-first"),
        pytest.param(37, False, id="37-first"),
        pytest.param(43, False, id="43-first"),
        pytest.param(37, True, id="37-resumed"),
        pytest.param(43, True, id="43-resumed"),
    ],
)
def test_recipe_reviews_checkout(project, tmp_path, calcifier, size, resume):
    root, _, issues = project
    run = checkout_project(root, size)
    issues.write_text("[]")
    prepare(root, run, issues, command=["pytest"])
    prepared = run / "assessment.json"
    plan = json.loads(prepared.read_text())["plan"]
    jobs = [job for level in plan for job in level]
    link = {"source": "receipt.py", "target": "price.py", "calls": 1}
    (owner,) = [job for job in jobs if job["kind"] != "overview" and link in job["links"]]
    execute = recipe_runner(
        calcifier, root, run, [survey_answer(job) for job in jobs], checkout_responses(False)
    )
    result = execute(prepared, tmp_path / "first")
    if resume:
        result = execute(result / "assessment.json", tmp_path / "resumed")
    manifest = read_manifest(result)
    coverage = manifest["coverage"]
    assert coverage["files_total"] == size
    assert coverage["pairs_with_both_ends_cited"] == coverage["pairs_total"] == 11
    survey = read_assessment(result)["survey"]
    completed = {row["id"] for row in survey}
    assert len(completed) == len(survey) == coverage["reviews_completed"]
    assert owner["id"] in completed
    if resume:
        assert manifest["next"] == "done" and manifest["status"] == "complete"
        assert coverage["behaviors_contradicted"] == 1
        assert "B1 · contradicted" in (result / "report.md").read_text()
        assert not coverage["pending"] and len(completed) == len(jobs)
        assert coverage["files_reviewed"] == size
        assert coverage["integrations_completed"] == coverage["integrations_total"]
    else:
        assert manifest["status"] == "partial" and manifest["next"] == "resume"
        assert coverage["behaviors_pending"] == 1 and coverage["behaviors_contradicted"] == 0
        assert coverage["reviews_completed"] == 9
        assert coverage["integrations_completed"] == (2 if size == 36 else 1)
        assert coverage["files_reviewed"] == min(size, 41)
        assert all(name.startswith("label_") for name in coverage["files_without_evidence"])


@pytest.mark.parametrize("fixed", [False, True], ids=["mismatch", "corrected"])
def test_checkout_behavior_cli_and_recipe(project, tmp_path, calcifier, fixed):
    root, _, issues = project
    run = checkout_project(root, 13, fixed=fixed)
    issues.write_text("[]")
    priorities = tmp_path / "priorities.json"
    priority = "Receipt total for a one-item order"
    priorities.write_text(json.dumps([priority]))
    reply = prepare(root, run, issues, "--priorities", priorities, command=["pytest"])
    responses = checkout_responses(fixed)
    while reply["next"] == "survey":
        reply = survey(root, run, reply)
    (bundle,) = json.loads(reply["packet"])["behaviors"]
    assert bundle["priority"] == priority
    assert set(bundle["components"]) == {"receipt.py", "price.py"}
    assert len(set(bundle["components"].values())) == 2
    assert bundle["anchors"][:2] == ["receipt.py:5", "price.py:2"]
    assert len(bundle["anchors"]) == 8
    assert "test_receipt_1.py:3" in bundle["anchors"]
    assert bundle["integration"] and bundle["pairs"] == [
        {"source": "receipt.py", "target": "price.py", "calls": 1}
    ]
    for role, response in responses.items():
        reply = cli(role, root, run, answer=response)
        if reply["next"] in ("sample", "challenger", "recheck"):
            assert priority not in reply["packet"]
            assert "comparisons" not in reply["packet"]
    checkpoint = read_assessment(run)
    execute = recipe_runner(calcifier, root, run, checkpoint["survey"], responses)
    # Reuse an old collection with no usable reader responses.
    checkpoint.update(schema=2, writer={"obsolete": True}, survey=[])
    checkpoint.pop("priorities")
    checkpoint.pop("survey_restarts")
    old = tmp_path / "old.json"
    old.write_text(json.dumps(checkpoint))
    result = execute(old, tmp_path / "recipe", priorities=priorities)
    data = read_assessment(result)
    assert data["priorities"] == [priority] and data["collection_schema"] == 2
    assert data["writer"] == responses["writer"]
    assert data["adjudicator"] == responses["adjudicator"]
    manifest = read_manifest(result)
    assert manifest["status"] == "complete" and manifest["tools"]["payne"] == "0.1.0"
    assert manifest["coverage"]["behaviors_supported"] == int(fixed)
    assert manifest["coverage"]["behaviors_contradicted"] == int(not fixed)
    report = (result / "report.md").read_text()
    assert report == (run / "report.md").read_text()
    assert ("B1 · supported" if fixed else "B1 · contradicted") in report
    assert "Test effect (misses)" in report and "execution unconfirmed" in report
