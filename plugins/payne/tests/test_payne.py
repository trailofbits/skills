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
DESIGN = {
    "id": "D1",
    "kind": "strength",
    "claim": "Labels trim all whitespace.",
    "evidence": "The writer inferred this from the strip call.",
    "sources": CITE,
    "issue": 0,
}
ISSUE = dict(
    DESIGN,
    id="I7",
    kind="issue",
    issue=7,
    claim="Labels retain tabs.",
    evidence="The trim argument only contains spaces.",
)
WRITER = {"claims": [DESIGN, ISSUE], "gaps": []}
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
ADJUDICATOR = {"summary": "Clarify the trimming contract.", "decisions": [DECISION, ACTION]}
CHECK = {"result": "clear", "observation": "Space trimming is explicit.", "sources": CITE}
SAMPLE = {"checks": [dict(CHECK, id="Q1"), dict(CHECK, id="Q2")]}
RECHECK = {"checks": [dict(CHECK, id="Q3"), dict(CHECK, id="Q4")]}

GRAPH = """#!/usr/bin/env python3
import json
from pathlib import Path
print(json.dumps({
    "trailmark_version": "0.8.0",
    "nodes": {"label": {"kind": "module"}},
    "edges": [],
    "summary": {"languages": ["python"], "dependencies": [], "parse_diagnostics": []},
    "source_policy": {"files": [
        {"status": "inspected", "reason": "selected", "path": str(Path.cwd() / "label.py")}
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
        return
    assert result.returncode == 0, result.stderr
    if args[0] == "key":
        return result.stdout.strip()
    return json.loads(result.stdout)


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    (root / "label.py").write_text("def label(text):\n    return text.strip(' ')\n")
    issues = tmp_path / "issues.json"
    issues.write_text(json.dumps([{"number": 7, "state": "OPEN", "title": "Trim tabs"}]))
    (tmp_path / "python3").symlink_to(sys.executable)
    for tool, content in [("trailmark", GRAPH), ("docker", "#!/bin/sh\necho tests passed\n")]:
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
        '["make","test"]',
    )
    assert reply["next"] == "writer"
    reply = cli("writer", root, run, answer=WRITER)
    assert reply["next"] == "sample"
    assert DESIGN["evidence"] not in reply["packet"]
    reply = cli("sample", root, run, answer=SAMPLE)
    assert reply["next"] == "challenger"
    assert DESIGN["claim"] in reply["packet"] and DESIGN["evidence"] not in reply["packet"]
    assert CHECK["observation"] not in reply["packet"]
    reply = cli("challenger", root, run, answer=CHALLENGER)
    assert reply["next"] == "recheck"
    assert CHALLENGER["challenges"][0]["reason"] in reply["packet"]
    reply = cli("recheck", root, run, answer=RECHECK)
    assert reply["next"] == "adjudicator"
    assert len(json.loads(reply["packet"])["spot_checks"]) == 4
    assert DESIGN["evidence"] in reply["packet"]
    reply = cli("adjudicator", root, run, answer=ADJUDICATOR)
    assert reply["next"] == "done" and reply["status"] == "complete"
    assert reply["hashes"] == {
        name: hashlib.sha256((run / name).read_bytes()).hexdigest()
        for name in ("manifest.json", "assessment.json", "report.md")
    }
    assert json.loads((run / "assessment.json").read_text())["adjudicator"] == ADJUDICATOR
    report = (run / "report.md").read_text()
    assert "regression-hunt on linked changes #10" in report and "patching-bugs" in report
    for expected in (DECISION["conclusion"], ACTION["fix"], ACTION["test"], "Issue #7", CITE[0]):
        assert expected in report
    assert list(root.iterdir()) == [root / "label.py"]
    assert (root / "label.py").read_bytes() == source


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
        '["make","test"]',
    )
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
    cli("prepare", root, run, "--issues", issues)
    for claims in ([DESIGN], [dict(DESIGN, sources=["label.py:9"]), ISSUE], []):
        cli("writer", root, run, answer={"claims": claims, "gaps": []}, fail=True)
    cli("writer", root, run, answer=WRITER)
    cli("sample", root, run, answer=SAMPLE)
    wrong = [dict(row, id="unknown") for row in CHALLENGER["challenges"]]
    cli("challenger", root, run, answer={"challenges": wrong}, fail=True)
    cli("challenger", root, run, answer=CHALLENGER)
    cli("recheck", root, run, answer=RECHECK)
    bad = dict(ADJUDICATOR, decisions=[DECISION, dict(ACTION, fix="")])
    cli("adjudicator", root, run, answer=bad, fail=True)
    assert "adjudicator" not in json.loads((run / "assessment.json").read_text())
    assert cli("adjudicator", root, run, answer=ADJUDICATOR)["status"] == "partial"
    assert "unavailable" in (run / "report.md").read_text()


def test_resume_preserves_evidence_and_refuses_changed_source(project):
    root, run, issues = project
    cli("prepare", root, run, "--issues", issues)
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


def test_offline_recipe_parity(project, tmp_path):
    """Exercise the packaged recipe with disposable trust and a local scripted worker."""
    calcifier = shutil.which("calcifier")
    if not calcifier:
        pytest.skip("Install Calcifier 0.2.0 to exercise the optional recipe")
    root, run, issues = project
    cli("prepare", root, run, "--issues", issues)
    prepared = tmp_path / "prepared.json"
    shutil.copyfile(run / "assessment.json", prepared)
    for role, response in [
        ("writer", WRITER),
        ("sample", SAMPLE),
        ("challenger", CHALLENGER),
        ("recheck", RECHECK),
        ("adjudicator", ADJUDICATOR),
    ]:
        cli(role, root, run, answer=response)
    worker = tmp_path / "reviewer.py"
    worker.write_text(
        "import json, os, sys\n"
        "view = json.loads(os.environ['CALCIFIER_AGENT_CONTRACT'])['filesystem']\n"
        "assert view['mode'] == 'read-only'\n"
        "prompt = sys.stdin.read()\n"
        "if 'Perform one spot check.' in prompt:\n"
        "    job, _ = json.JSONDecoder().raw_decode(prompt.split('Assignment:\\n')[1])\n"
        f"    response = dict({CHECK!r}, id=job['id'])\n"
        "    print(json.dumps({'version': 1, 'output': json.dumps(response)}))\n"
        "    sys.exit(0)\n"
        f"answers = {dict(writer=WRITER, challenger=CHALLENGER, adjudicator=ADJUDICATOR)!r}\n"
        "role, response = next((k,v) for k,v in answers.items() if "
        "f'Perform only the {k} role' in prompt)\n"
        "if role == 'challenger':\n"
        "    assert answers['writer']['claims'][0]['evidence'] not in prompt\n"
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
    output = tmp_path / "recipe"
    recipe = SCRIPT.parents[1] / ".calcifier/recipe.py"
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
            "--input",
            f"resume={prepared}",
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
    actual = output / run.name
    assert (actual / "report.md").read_bytes() == (run / "report.md").read_bytes()
    assert json.loads((actual / "manifest.json").read_text())["status"] == "partial"
    for directory in (run, actual):
        data = json.loads((directory / "assessment.json").read_text())
        assert data["adjudicator"] == ADJUDICATOR
