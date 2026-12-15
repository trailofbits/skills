"""Check the evidence needed to move from components to a project assessment."""

import json
import sys
from collections import Counter
from copy import deepcopy
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/payne/scripts"))
import review  # noqa: E402
import survey  # noqa: E402
from spot_checks import draw  # noqa: E402


@pytest.fixture
def state(tmp_path):
    files = [f"part{i}.py" for i in range(8)]
    for i, path in enumerate(files):
        (tmp_path / path).write_text(f"def count():\n    return {i}\n")
    links = [
        {"source": files[i], "target": files[i + 1], "calls": 1} for i in range(len(files) - 1)
    ]
    data = {
        "inventory": {"scope": ".", "files": files},
        "structure": {"module_links": links, "parsed": files},
        "tests": {"status": "passed"},
        "issues": {"items": []},
        "draw": draw(None),
    }
    survey.initialize(data)
    return data


def response(job):
    examples = []
    if job["kind"] == "overview":
        examples.append(
            {
                "id": "B1",
                "priority": "",
                "input": "Call part0.count()",
                "expected": "Zero",
                "files": ["part0.py"],
                "sources": ["part0.py:2"],
                "gap": "",
            }
        )
    return {
        "id": job["id"],
        "examples": examples,
        "summary": f"Responsibility of {job['id']}",
        "evidence": [
            {"path": path, "line": 2, "observation": f"{path} returns a constant."}
            for path in job["files"]
        ],
        "gaps": [],
        "concerns": [],
    }


def batch(state):
    return {"reviews": [response(job) for job in survey.assignments(state)]}


def preflight(root, state):
    (overview,) = survey.assignments(state)
    assert overview["kind"] == "overview"
    survey.submit(root, state, batch(state))
    return overview


@pytest.mark.parametrize(
    "problem", ["duplicate", "outside", "swapped", "empty", "boolean", "range"]
)
def test_batch_rejects_invalid_evidence_atomically(tmp_path, state, problem):
    preflight(tmp_path, state)
    answer = batch(state)
    rows = answer["reviews"]
    evidence = rows[-1]["evidence"]
    if problem == "duplicate":
        evidence.append(evidence[0])
    if problem == "outside":
        evidence[0]["path"] = rows[0]["evidence"][0]["path"]
    if problem == "swapped":
        rows.reverse()
    if problem == "empty":
        evidence[0]["observation"] = " "
    if problem == "boolean":
        evidence[0]["line"] = True
    if problem == "range":
        evidence[0]["line"] = 3
    with pytest.raises(ValueError):
        survey.submit(tmp_path, state, answer)
    assert [row["id"] for row in state["survey"]] == ["O1"]


def test_integration_must_cover_children_and_crossing_calls(tmp_path, state):
    overview = preflight(tmp_path, state)
    components = survey.assignments(state)
    assert overview["components"] == {job["id"]: job["files"] for job in components}
    assert not any("overview" in job or "child_reviews" in job for job in components)
    survey.submit(tmp_path, state, batch(state))
    assert survey.progress(state)["pairs_with_both_ends_cited"] == 6
    (job,) = survey.assignments(state)
    assert job["kind"] == "integration"
    first, second = job["child_reviews"]
    (link,) = job["links"]
    assert link["source"] in first["files"] and link["target"] in second["files"]
    row = response(job)
    evidence = row["evidence"]
    row["evidence"] = [entry for entry in evidence if entry["path"] in first["files"]]
    with pytest.raises(ValueError, match="Missing evidence from"):
        survey.submit(tmp_path, state, {"reviews": [row]})
    row["evidence"] = [entry for entry in evidence if entry["path"] != link["target"]]
    with pytest.raises(ValueError, match="Missing boundary files"):
        survey.submit(tmp_path, state, {"reviews": [row]})
    row["evidence"] = [
        entry for entry in evidence if entry["path"] in {link["source"], link["target"]}
    ]
    row["gaps"].append("No tests for the contract between these two groups.")
    survey.submit(tmp_path, state, {"reviews": [row]})
    progress = survey.progress(state)
    assert progress["pairs_with_both_ends_cited"] == progress["pairs_total"] == 7
    assert review.next_role(state) == "writer"
    assert any("No tests" in gap for gap in review.gaps(state))


def test_missing_endpoint_is_a_gap_even_with_complete_component_evidence(tmp_path, state):
    preflight(tmp_path, state)
    survey.submit(tmp_path, state, batch(state))
    answer = batch(state)
    boundary = survey.pending(state)[0]["links"][0]["source"]
    item = next(e for e in answer["reviews"][0]["evidence"] if e["path"] == boundary)
    item.update(line=0, observation="Could not trace the caller.")
    survey.submit(tmp_path, state, answer)
    progress = survey.progress(state)
    assert progress["files_reviewed"] == progress["files_total"] == 8
    assert progress["pairs_with_both_ends_cited"] == 6
    assert any(boundary in gap for gap in review.gaps(state))


def test_empty_file_observation_is_verified_and_distinct_from_an_omission(tmp_path, state):
    marker = "__init__.py"
    state["inventory"]["files"].append(marker)
    survey.initialize(state)
    overview = batch(state)
    overview["reviews"][0]["evidence"] = [
        e for e in overview["reviews"][0]["evidence"] if e["path"] != marker
    ]
    survey.submit(tmp_path, state, overview)
    answer = batch(state)
    for row in answer["reviews"]:
        for entry in row["evidence"]:
            if entry["path"] == marker:
                entry.update(line=None, observation="An empty package marker.")
    path = tmp_path / marker
    path.write_text("\n")
    with pytest.raises(ValueError, match="empty file"):
        survey.submit(tmp_path, state, answer)
    path.write_bytes(b"")
    survey.submit(tmp_path, state, answer)
    survey.restore(tmp_path, state)
    assert survey.progress(state)["files_without_evidence"] == []
    assert not list(survey.gaps(state))

    survey.initialize(state)
    survey.submit(tmp_path, state, overview)
    for row in answer["reviews"]:
        for entry in row["evidence"]:
            if entry["path"] == marker:
                entry.update(line=0, observation="Could not open the file.")
    survey.submit(tmp_path, state, answer)
    assert survey.progress(state)["files_without_evidence"] == [marker]
    assert any(marker in gap for gap in survey.gaps(state))


def test_concerns_reach_adjudication_without_priming_challenger(tmp_path, state):
    overview = batch(state)
    overview["reviews"][0].update(examples=[], gaps=["No documented user examples."])
    survey.submit(tmp_path, state, overview)
    answer = batch(state)
    concern = "The examples use different units."
    answer["reviews"][0]["concerns"] = [concern]
    survey.submit(tmp_path, state, answer)
    answer = batch(state)
    answer["reviews"][0]["concerns"] = ["The caller assumes milliseconds."]
    survey.submit(tmp_path, state, answer)
    ids = ["C1.1", "I1.1"]
    packet = json.loads(review.packet(state))
    assert sorted(packet["concerns"]) == ids
    claim = {
        "id": "M",
        "kind": "maintenance",
        "claim": "The timer documentation omits units.",
        "issue": 0,
        "evidence": "The timer returns a bare integer.",
        "sources": ["part0.py:2"],
        "concerns": ids,
    }
    writer = {"claims": [claim], "gaps": [], "comparisons": []}
    for bad in ([], [ids[0]], [*ids, ids[0]], [*ids, "I1.2"]):
        with pytest.raises(ValueError, match="concern"):
            review.validate(
                tmp_path, state, "writer", dict(writer, claims=[dict(claim, concerns=bad)])
            )
    review.validate(tmp_path, state, "writer", writer)
    state.update(writer=writer, sample={"checks": []})
    challenge = json.loads(review.packet(state))
    assert "coverage" not in challenge and "concerns" not in challenge["claims"][0]
    assert concern not in json.dumps(challenge)
    state.update(challenger={"challenges": []}, recheck={"checks": []})
    assert json.loads(review.packet(state))["concerns"][ids[0]] == concern


def test_restore_rejects_incomplete_or_changed_assignments(tmp_path, state):
    preflight(tmp_path, state)
    survey.submit(tmp_path, state, batch(state))
    survey.restore(tmp_path, deepcopy(state))
    bad = deepcopy(state)
    bad["survey"].pop()
    with pytest.raises(ValueError, match="Incomplete"):
        survey.restore(tmp_path, bad)
    bad = deepcopy(state)
    bad["plan"][-1][0]["links"].clear()
    with pytest.raises(ValueError, match="plan changed"):
        survey.restore(tmp_path, bad)
    bad = deepcopy(state)
    bad["survey"][0]["evidence"][0]["line"] = 99
    with pytest.raises(ValueError, match="range"):
        survey.restore(tmp_path, bad)


@pytest.mark.parametrize("size", [6, 7, 36, 37, 42, 43, 60, 101, 163])
def test_each_batch_fits_and_every_parent_waits_for_its_children(size):
    files = [f"m{n:03}.py" for n in range(size)]
    expected_files = Counter(files)
    links = [{"source": files[n - 1], "target": files[n], "calls": 1} for n in range(1, size)]
    state = {"inventory": {"files": files}, "structure": {"module_links": links}}
    survey.initialize(state)
    assert state["plan"]
    expected = survey.progress(state)["pending"]
    seen = []
    assigned = Counter()
    while jobs := survey.pending(state):
        assert 1 <= len(jobs) <= min(3, 9 - len(seen) % 9)
        assert all(set(job["children"]) <= set(seen) for job in jobs)
        # The overview and integrations can mention files that no component received.
        for job in jobs:
            if job["kind"] == "component":
                assert job["files"]
                assigned.update(job["files"])
        seen.extend(job["id"] for job in jobs)
        state["survey"].extend({"id": job["id"]} for job in jobs)
    assert assigned == expected_files
    assert seen == expected
    assert len(seen) == len(set(seen)) == len(survey.jobs(state))


def test_mid_window_resume_refills_allowance_and_preserves_completed_batches(tmp_path):
    files = [f"part{i}.py" for i in range(61)]
    for name in files:
        (tmp_path / name).write_text("def count():\n    return 1\n")
    state = {
        "inventory": {"files": files, "scope": "."},
        "structure": {"module_links": []},
        "tests": {"status": "passed"},
    }
    survey.initialize(state)
    preflight(tmp_path, state)
    survey.submit(tmp_path, state, batch(state))
    assert len(state["survey"]) == 4
    survey.resume(state)
    assert state["survey_restarts"] == [4]
    for _ in range(3):
        assert len(survey.pending(state)) == 3
        survey.submit(tmp_path, state, batch(state))
    survey.restore(tmp_path, state)
    assert len(state["survey"]) == 13
    with pytest.raises(ValueError, match="inside a coverage batch"):
        survey.restore(tmp_path, dict(state, survey_restarts=[2, 4]))
