"""Drive the shipped CLI in a fresh checkout with offline tool stand-ins."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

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
    docker = "#!/bin/sh\necho '1 passed in 0.01s'\n"
    for tool, content in [("trailmark", GRAPH), ("docker", docker)]:
        (tmp_path / tool).write_text(content)
        (tmp_path / tool).chmod(0o755)
    for name in ("git", "calcifier"):
        if executable := shutil.which(name):
            (tmp_path / name).symlink_to(executable)
    monkeypatch.setenv("PATH", str(tmp_path))
    return root, tmp_path / cli("key", root, "--scope", "."), issues


def test_complete_review(project):
    root, run, issues = project
    ticket = json.loads(issues.read_text())[0]
    ticket["closedByPullRequestsReferences"] = [{"number": 10, "state": "MERGED"}]
    issues.write_text(json.dumps([ticket]))
    source = (root / "label.py").read_bytes()
    reply = cli(
        "prepare",
        root,
        run,
        "--scope",
        ".",
        "--issues",
        issues,
        "--image",
        "offline",
        "--command",
        '["pytest","-q"]',
    )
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
    assert json.loads((run / "assessment.json").read_text())["adjudicator"] == ADJUDICATOR
    report = (run / "report.md").read_text()
    assert "B1 · supported" in report and COMPARISON["observed"] in report
    assert "Assertion execution unconfirmed" in report and "Project tests **passed**" in report
    coverage = json.loads((run / "manifest.json").read_text())["coverage"]
    assert coverage["behaviors_supported"] == coverage["behaviors_total"] == 1
    assert coverage["behaviors_pending"] == coverage["behaviors_unresolved"] == 0
    assert "regression-hunt on linked changes #10" in report and "patching-bugs" in report
    for expected in (DECISION["conclusion"], ACTION["fix"], ACTION["test"], "Issue #7", CITE[0]):
        assert expected in report
    assert list(root.iterdir()) == [root / "label.py"]
    assert (root / "label.py").read_bytes() == source


def test_no_tests_stays_partial_after_all_readers_and_resume(project):
    root, run, issues = project
    (root.parent / "docker").write_text("#!/bin/sh\necho 'ok  label  0.003s [no tests to run]'\n")
    reply = cli(
        "prepare",
        root,
        run,
        "--issues",
        issues,
        "--image",
        "offline",
        "--command",
        '["go","test","-run","^Absent$"]',
    )
    single_component(root, run, reply)
    for role, answer in RESPONSES.items():
        reply = cli(role, root, run, answer=answer)
    assert reply["next"] == "done" and reply["status"] == "partial"
    fresh = root.parent / "resumed" / run.name
    resumed = cli("prepare", root, fresh, "--resume", run / "assessment.json")
    assert resumed["status"] == "partial"
    manifest = json.loads((fresh / "manifest.json").read_text())
    assert manifest["gaps"] and "tests" not in manifest["completed"]
    assert "inconclusive" in (fresh / "report.md").read_text()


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
    ],
)
def test_reject_inconsistent_saved_collection(project, group, changes):
    root, run, issues = project
    cli(
        "prepare",
        root,
        run,
        "--issues",
        issues,
        "--image",
        "offline",
        "--command",
        '["pytest","-q"]',
    )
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


def test_resume_rejects_repeated_cards_before_assigning_checks(project):
    root, run, issues = project
    cli("prepare", root, run, "--issues", issues)
    saved = run / "assessment.json"
    data = json.loads(saved.read_text())
    data["draw"][1] = data["draw"][0]
    saved.write_text(json.dumps(data))
    fresh = root.parent / "resumed" / run.name
    assert "repeated card" in cli("prepare", root, fresh, "--resume", saved, fail=True)


def test_reuse_collection_revalidates_evidence_and_discards_reader_work(project):
    root, run, issues = project
    single_component(root, run, cli("prepare", root, run, "--issues", issues))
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
    state = json.loads((fresh / "assessment.json").read_text())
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
    start = cli("prepare", root, run, "--issues", issues, "--priorities", path)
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
    assert json.loads((fresh / "assessment.json").read_text())["priorities"] == [priority]
    data = json.loads(saved.read_text())
    data["writer"]["comparisons"][0]["sources"] = ["label.py:100"]
    saved.write_text(json.dumps(data))
    bad = root.parent / "bad" / run.name
    assert "out of range" in cli("prepare", root, bad, "--resume", saved, fail=True)


def test_spot_check_gaps_reach_adjudication(project, tmp_path):
    root, run, issues = project
    context = tmp_path / "DOSSIER.md"
    context.write_text("The team assumes label() removes all whitespace.")
    reply = cli(
        "prepare",
        root,
        run,
        "--issues",
        issues,
        "--context",
        context,
        "--image",
        "offline",
        "--command",
        '["pytest","-q"]',
    )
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
    assert len(json.loads((run / "manifest.json").read_text())["spot_checks"]) == 4


def test_invalid_records_preserve_checkpoint(project):
    root, run, issues = project
    single_component(root, run, cli("prepare", root, run, "--issues", issues))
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
    assert "adjudicator" not in json.loads((run / "assessment.json").read_text())
    assert cli("adjudicator", root, run, answer=ADJUDICATOR)["status"] == "partial"
    assert "unavailable" in (run / "report.md").read_text()


def test_twenty_files_require_component_and_integration_evidence(project):
    root, _, issues = project
    run = expand_project(root, 20)
    reply = cli(
        "prepare",
        root,
        run,
        "--issues",
        issues,
        "--image",
        "offline",
        "--command",
        '["pytest","-q"]',
    )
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
    for role, answer in RESPONSES.items():
        reply = cli(role, root, fresh, answer=answer)
    assert reply["next"] == "done" and reply["status"] == "partial"
    coverage = json.loads((fresh / "manifest.json").read_text())["coverage"]
    assert coverage["files_reviewed"] == 19 and coverage["files_total"] == 20
    assert coverage["files_without_evidence"] == [missing["path"]]
    assert coverage["reviews_completed"] == coverage["reviews_total"] == len(seen)
    assert reason in (fresh / "report.md").read_text()
    assert checkpoint.read_bytes() == original


def test_resume_preserves_evidence_and_refuses_changed_source(project):
    root, run, issues = project
    single_component(root, run, cli("prepare", root, run, "--issues", issues))
    assigned = cli("writer", root, run, "--answer", json.dumps(WRITER))
    checkpoint = run / "assessment.json"
    original = checkpoint.read_bytes()
    (root.parent / "trailmark").unlink()
    issues.unlink()
    fresh = root.parent / "resumed" / run.name
    reply = cli("prepare", root, fresh, "--resume", checkpoint)
    assert reply["next"] == "sample" and assigned["packet"] == reply["packet"]
    assert json.loads((fresh / "assessment.json").read_text())["writer"] == WRITER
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


def test_missing_trailmark_blocks_review(project):
    root, run, issues = project
    (root.parent / "trailmark").unlink()
    reply = cli("prepare", root, run, "--issues", issues)
    assert reply["next"] == "done" and reply["status"] == "blocked"
    assert json.loads((run / "manifest.json").read_text())["status"] == "blocked"
    assert "Trailmark" in (run / "report.md").read_text()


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
    reply = save(tmp_path, state)
    assert reply["status"] == "blocked"
    assert json.loads((tmp_path / "assessment.json").read_text(encoding="utf-8")) == state
    assert json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))["scope"] == scope
    assert r"café-\udcff" in (tmp_path / "report.md").read_text(encoding="utf-8")
    for name, digest in reply["hashes"].items():
        assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == digest


def test_revision_pin_and_scope(project):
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
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    run = root.parent / cli("key", root)
    assert rev[:12] in run.name
    cli("prepare", root, run, "--revision", "bad-revision", fail=True)
    cli("prepare", root, run, "--revision", rev, "--issues", issues)
    assert json.loads((run / "manifest.json").read_text())["revision"] == rev


@pytest.fixture
def calcifier(project):
    executable = shutil.which("calcifier")
    if not executable:
        pytest.skip("Install Calcifier 0.2.0 to exercise the optional recipe")
    return executable


def recipe_runner(calcifier, root, run, surveys, responses=RESPONSES):
    """Use the shipped recipe with a local worker that answers each assignment by ID."""
    tmp_path = root.parent
    by_id = {row["id"]: row for row in surveys}
    plan = json.loads((run / "assessment.json").read_text())["plan"]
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
    config = tmp_path / "agents.json"
    config.write_text(
        json.dumps(
            {
                "version": 1,
                "agents": {
                    "worker": {
                        "target": {"command": [sys.executable, str(worker)]},
                        "runtime": {"kind": "host"},
                        "capabilities": ["read"],
                        "timeout_seconds": 30,
                    }
                },
            }
        )
    )
    recipe = SCRIPT.parents[1] / ".calcifier/recipe.py"

    def execute(checkpoint, output, *, priorities=None):
        inputs = ["--input", f"resume={checkpoint}"]
        if priorities:
            inputs = [
                "--input",
                f"reuse_collection={checkpoint}",
                "--input",
                f"priorities={priorities}",
            ]
        result = subprocess.run(
            [
                calcifier,
                "exec",
                recipe,
                "--agent-config",
                config,
                "--trust",
                "--input",
                f"root={root}",
                *inputs,
                "--output-dir",
                output,
            ],
            cwd=tmp_path,
            text=True,
            capture_output=True,
            timeout=60,
            env={**os.environ, "CALCIFIER_TRUST_STORE": str(tmp_path / "test-trust.json")},
        )
        assert result.returncode == 0, result.stderr + result.stdout
        directory = output / run.name
        if json.loads((directory / "manifest.json").read_text())["next"] == "survey":
            assert f'--input "root={root}"' in result.stdout
            assert '--input "scope=."' in result.stdout
            assert f"resume={directory / 'assessment.json'}" in result.stdout
        return directory

    return execute


def test_offline_recipe_parity(project, tmp_path, calcifier):
    """Resume across the survey budget and compare the final report with the CLI's."""
    root, _, issues = project
    (root / "__init__.py").touch()
    run = expand_project(root, 39)
    reply = cli("prepare", root, run, "--issues", issues)
    prepared = tmp_path / "prepared.json"
    shutil.copyfile(run / "assessment.json", prepared)
    total = json.loads((run / "manifest.json").read_text())["coverage"]["reviews_total"]
    for _ in range(total):
        if reply["next"] != "survey":
            break
        reply = survey(root, run, reply)
    assert reply["next"] == "writer"
    for role, response in RESPONSES.items():
        cli(role, root, run, answer=response)
    surveys = json.loads((run / "assessment.json").read_text())["survey"]
    assert len({row["id"] for row in surveys}) == total > 9
    execute = recipe_runner(calcifier, root, run, surveys)

    first = execute(prepared, tmp_path / "first")
    manifest = json.loads((first / "manifest.json").read_text())
    assert manifest["next"] == "survey" and manifest["status"] == "partial"
    initial = json.loads((first / "assessment.json").read_text())["survey"]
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
    final = json.loads((actual / "manifest.json").read_text())
    assert final["status"] == "partial"
    assert final["coverage"]["files_reviewed"] == 40
    assert final["coverage"]["reviews_completed"] == total
    assert final["coverage"]["pending"] == [] and "survey" in final["completed"]
    for directory in (run, actual):
        data = json.loads((directory / "assessment.json").read_text())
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
    from checks import assertion_seen

    root, _, _ = project
    checkout_project(root, 37, fixed=fixed)
    if wrong_price:
        (root / "price.py").write_text("def cents(n):\n    return 100 * n\n")
    (root / "test_checkout.py").write_text(
        "from receipt import checkout\ndef test_checkout():\n    assert checkout(1) == '$1.25'\n"
    )
    result = subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=short"],
        cwd=root,
        env={**os.environ, "PYTEST_ADDOPTS": "", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == int(bool(failures)), result.stderr + result.stdout
    tests = {
        "status": "failed" if failures else "passed",
        "command": ["pytest", "-q", "--tb=short"],
        "output": result.stdout,
    }
    assert assertion_seen(tests, "test_checkout.py:3") is bool(failures)
    assert assertion_seen(tests, "test_price_1.py:3") is wrong_price
    assert not assertion_seen(tests, "test_receipt_1.py:3")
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
    reply = cli("prepare", root, run, "--issues", issues)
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
    coverage = json.loads((run / "manifest.json").read_text())["coverage"]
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
    cli("prepare", root, run, "--issues", issues, "--image", "offline", "--command", '["pytest"]')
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
    manifest = json.loads((result / "manifest.json").read_text())
    coverage = manifest["coverage"]
    assert coverage["files_total"] == size
    assert coverage["pairs_with_both_ends_cited"] == coverage["pairs_total"] == 11
    survey = json.loads((result / "assessment.json").read_text())["survey"]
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
        assert manifest["status"] == "partial" and manifest["next"] == "survey"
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
    reply = cli(
        "prepare",
        root,
        run,
        "--issues",
        issues,
        "--priorities",
        priorities,
        "--image",
        "offline",
        "--command",
        '["pytest"]',
    )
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
    checkpoint = json.loads((run / "assessment.json").read_text())
    execute = recipe_runner(calcifier, root, run, checkpoint["survey"], responses)
    # Reuse an old collection with no usable reader responses.
    checkpoint.update(schema=2, writer={"obsolete": True}, survey=[])
    checkpoint.pop("priorities")
    checkpoint.pop("survey_restarts")
    old = tmp_path / "old.json"
    old.write_text(json.dumps(checkpoint))
    result = execute(old, tmp_path / "recipe", priorities=priorities)
    data = json.loads((result / "assessment.json").read_text())
    assert data["priorities"] == [priority] and data["collection_schema"] == 2
    assert data["writer"] == responses["writer"]
    assert data["adjudicator"] == responses["adjudicator"]
    manifest = json.loads((result / "manifest.json").read_text())
    assert manifest["status"] == "complete" and manifest["tools"]["payne"] == "0.1.0"
    assert manifest["coverage"]["behaviors_supported"] == int(fixed)
    assert manifest["coverage"]["behaviors_contradicted"] == int(not fixed)
    report = (result / "report.md").read_text()
    assert report == (run / "report.md").read_text()
    assert ("B1 · supported" if fixed else "B1 · contradicted") in report
    assert "Test effect (misses)" in report and "execution unconfirmed" in report
