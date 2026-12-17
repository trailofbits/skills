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
    assert survey.progress(state, tmp_path)["pairs_with_both_ends_cited"] == 6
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
    progress = survey.progress(state, tmp_path)
    assert progress["pairs_with_both_ends_cited"] == progress["pairs_total"] == 7
    assert review.next_role(state) == "writer"
    assert any("No tests" in gap for gap in review.gaps(state, progress))


def test_missing_endpoint_is_a_gap_even_with_complete_component_evidence(tmp_path, state):
    preflight(tmp_path, state)
    survey.submit(tmp_path, state, batch(state))
    answer = batch(state)
    boundary = survey.pending(state)[0]["links"][0]["source"]
    item = next(e for e in answer["reviews"][0]["evidence"] if e["path"] == boundary)
    item.update(line=0, observation="Could not trace the caller.")
    survey.submit(tmp_path, state, answer)
    progress = survey.progress(state, tmp_path)
    assert progress["files_reviewed"] == progress["files_total"] == 8
    assert progress["pairs_with_both_ends_cited"] == 6
    assert any(boundary in gap for gap in review.gaps(state, progress))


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
    assert survey.progress(state, tmp_path)["files_without_evidence"] == []
    assert not list(survey.gaps(state))

    survey.initialize(state)
    survey.submit(tmp_path, state, overview)
    for row in answer["reviews"]:
        for entry in row["evidence"]:
            if entry["path"] == marker:
                entry.update(line=0, observation="Could not open the file.")
    survey.submit(tmp_path, state, answer)
    assert survey.progress(state, tmp_path)["files_without_evidence"] == [marker]
    assert any(marker in gap for gap in survey.gaps(state))


@pytest.mark.parametrize("line", [0, 2, None])
def test_whitespace_only_filename_matches_the_exact_assignment(tmp_path, state, line):
    name = " \t "
    (tmp_path / name).write_text("" if line is None else "a\nb\n")
    state["inventory"]["files"].append(name)
    survey.initialize(state)
    overview = batch(state)
    row = overview["reviews"][0]
    row["evidence"] = [entry for entry in row["evidence"] if entry["path"] != name]
    if line:
        row["examples"][0].update(files=[name], sources=[f"{name}:2"])
    survey.submit(tmp_path, state, overview)
    answer = batch(state)
    entry = next(e for r in answer["reviews"] for e in r["evidence"] if e["path"] == name)
    entry.update(path=name.strip(), line=line)
    with pytest.raises(ValueError, match="Unexpected path"):
        survey.submit(tmp_path, state, answer)
    entry["path"] = name
    survey.submit(tmp_path, state, answer)
    survey.restore(tmp_path, state)
    assert survey.progress(state, tmp_path)["files_without_evidence"] == (
        [name] if line == 0 else []
    )
    assert bool(list(survey.gaps(state))) == (line == 0)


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
    for version in [True, 0, survey.SURVEY_SCHEDULE + 1, "2"]:
        with pytest.raises(ValueError, match="Unknown survey schedule"):
            survey.restore(tmp_path, dict(state, survey_schedule=version))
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
def test_each_batch_fits_and_every_parent_waits_for_its_children(tmp_path, size):
    files = [f"m{n:03}.py" for n in range(size)]
    expected_files = Counter(files)
    links = [{"source": files[n - 1], "target": files[n], "calls": 1} for n in range(1, size)]
    state = {"inventory": {"files": files}, "structure": {"module_links": links}}
    survey.initialize(state)
    assert state["plan"]
    expected = survey.progress(state, tmp_path)["pending"]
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


def disconnected_example(tmp_path, size, left, right):
    files = [f"p{i:03}.py" for i in range(size)]
    for path in files:
        (tmp_path / path).write_text("def count():\n    return 1\n")
    state = {
        "inventory": {"files": files, "scope": "."},
        "structure": {"module_links": []},
        "tests": {"status": "passed"},
    }
    survey.initialize(state)
    overview = batch(state)
    ends = [files[left], files[right]]
    overview["reviews"][0]["examples"][0].update(
        input="Count one item", expected="One", files=ends, sources=[ends[0] + ":2"]
    )
    survey.submit(tmp_path, state, overview)
    return state, ends


@pytest.mark.parametrize(
    "size,left,right,join,position",
    [
        (48, 0, 7, "I1", 5),  # Siblings.
        (48, 0, 47, "I4", 13),  # The whole tree is a prerequisite.
        (60, 36, 59, "I6", 8),  # Two pairs of components with different parents.
        (108, 0, 107, "I9", 28),  # Three integration levels.
    ],
)
def test_example_reaches_its_smallest_shared_review(tmp_path, size, left, right, join, position):
    state, ends = disconnected_example(tmp_path, size, left, right)
    seen = ["O1"]
    while jobs := survey.assignments(state):
        assert 1 <= len(jobs) <= min(3, 9 - len(seen) % 9)
        assert all(set(job["children"]) <= set(seen) for job in jobs)
        seen.extend(job["id"] for job in jobs)
        survey.submit(tmp_path, state, batch(state))
        if len(seen) == 9:
            progress = survey.progress(state, tmp_path)
            assert progress["integrations_completed"] > 0
            assert (join in progress["pending"]) == (position > 9)
            assert set(ends).isdisjoint(progress["files_without_evidence"])
            integrated = {
                path
                for key in seen
                if key.startswith("I")
                for path in survey.jobs(state)[key]["files"]
            }
            assert set(ends) <= integrated
        if len(seen) % 9 == 0:
            survey.resume(state)
            survey.restore(tmp_path, state)
    assert seen.index(join) + 1 == position
    assert set(ends) <= set(survey.jobs(state)[join]["files"])
    assert all(
        not set(ends) <= set(survey.jobs(state)[key]["files"]) for key in seen[1 : position - 1]
    )
    assert len(seen) == len(set(seen)) == len(survey.jobs(state))
    assert survey.progress(state, tmp_path)["files_reviewed"] == size
    survey.restore(tmp_path, state)


def test_resume_keeps_original_schema_three_batch_boundaries(tmp_path):
    state, _ = disconnected_example(tmp_path, 60, 36, 59)
    # A checkpoint written before survey_schedule used the first nine calls
    # for the overview and eight components, even with a cross-group example.
    del state["survey_schedule"]
    jobs = survey.jobs(state)
    completed = ["C7", "C10", "C1", "C2", "C3", "C4", "C5", "C6"]
    state["survey"].extend(response(jobs[key]) for key in completed)
    survey.restore(tmp_path, state)
    survey.resume(state)
    expected = ["C8", "C9", "I1", "I2", "I3", "I4", "I5", "I6", "I7"]
    assert survey.progress(state, tmp_path)["pending"] == expected
    while survey.pending(state):
        survey.submit(tmp_path, state, batch(state))
    survey.restore(tmp_path, state)


@pytest.mark.parametrize("legacy", [False, True])
def test_two_comparisons_fit_and_old_batches_still_resume(tmp_path, legacy):
    state, _ = disconnected_example(tmp_path, 48, 36, 47)
    examples = state["survey"][0]["examples"]
    examples.append(dict(examples[0], id="B2", files=["p000.py", "p017.py"], sources=["p000.py:2"]))
    if legacy:
        state["survey_schedule"] = 2
    while len(state["survey"]) < 9:
        survey.submit(tmp_path, state, batch(state))
    seen = [row["id"] for row in state["survey"]]
    assert seen[:4] == ["O1", "C7", "C8", "I3"]
    if legacy:
        assert seen[4:] == ["C1", "C3", "C2", "C4", "C5"]
    else:
        assert seen[4:] == ["C1", "C2", "C3", "I1", "C4"]
    survey.restore(tmp_path, state)
    survey.resume(state)
    while survey.pending(state):
        survey.submit(tmp_path, state, batch(state))
    survey.restore(tmp_path, state)
    assert Counter(row["id"] for row in state["survey"]) == Counter(survey.jobs(state).keys())


@pytest.mark.parametrize("schedule,expected", [(3, ["I1"]), (4, ["I2"]), (None, ["I2", "I1"])])
def test_incidental_link_and_saved_fallback_order(tmp_path, schedule, expected):
    files = [f"part{i:02}.py" for i in range(48)]
    for path in files:
        (tmp_path / path).write_text("def count():\n    return 0\n")

    def link(a, b, calls):
        return {"source": files[a], "target": files[b], "calls": calls}

    # Eight components. I1 has one frequent pair touching the example.
    # I2 has two distinct pairs. The 12-to-18 link belongs to their parent.
    links = [link(i, i + n, 100) for i in range(0, len(files), 6) for n in range(1, 6)]
    links.extend([link(0, 6, 10), link(12, 18, 5), link(19, 25, 1), link(20, 26, 1)])
    state = {
        "inventory": {"files": files, "scope": "."},
        "structure": {"module_links": links},
        "tests": {"status": "passed"},
    }
    survey.initialize(state)
    if schedule:
        state["survey_schedule"] = schedule
    overview = batch(state)
    overview["reviews"][0]["examples"][0].update(files=files[:1], sources=[f"{files[0]}:2"])
    survey.submit(tmp_path, state, overview)
    while not survey.at_limit(state):
        survey.submit(tmp_path, state, batch(state))
    seen = [row["id"] for row in state["survey"]]
    assert [key for key in seen if key.startswith("I")] == expected
    assert "C1" in seen
    survey.restore(tmp_path, state)
    survey.resume(state)
    while survey.pending(state):
        survey.submit(tmp_path, state, batch(state))
    survey.restore(tmp_path, state)
    assert Counter(row["id"] for row in state["survey"]) == Counter(survey.jobs(state).keys())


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
    assert survey.pending(state) and not survey.assignments(state)
    assert review.next_role(state) == "resume" and not review.packet(state)
    survey.resume(state)
    assert state["survey_restarts"] == [4, 13]
    assert survey.assignments(state) and review.next_role(state) == "survey"
    survey.restore(tmp_path, state)
