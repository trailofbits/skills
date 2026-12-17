"""Check the links between a contract, a comparison, a claim and a final decision."""

import json
import sys
from copy import deepcopy
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/payne/scripts"))
import behaviors  # noqa: E402
import checks  # noqa: E402
import review  # noqa: E402
import survey  # noqa: E402
from evidence import check_sources  # noqa: E402
from spot_checks import draw  # noqa: E402


@pytest.mark.parametrize(
    "value",
    [[], {}, "a", [" "], [False], ["a", " A "], ["a", "b", "c", "d"], ["z" * 501]],
)
def test_invalid_priorities(tmp_path, value):
    path = tmp_path / "priorities.json"
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        behaviors.read_priorities(path)


@pytest.fixture
def state(tmp_path):
    texts = {
        "docs.md": "Two miles make 3,520 yards.\n",
        "convert.py": "from units import yards\ndef distance(n): return yards(n)\n",
        "units.py": "def yards(miles): return miles * 1760\n",
        "test_convert.py": "from convert import distance\nassert distance(2) == 3520\n",
    }
    for name, content in texts.items():
        (tmp_path / name).write_text(content)
    data = {
        "inventory": {"files": sorted(texts), "scope": "."},
        "structure": {
            "parsed": sorted(texts),
            "module_links": [{"source": "convert.py", "target": "units.py", "calls": 1}],
        },
        "issues": {"items": []},
        "tests": {"status": "passed"},
        "draw": draw(None),
    }
    survey.initialize(data, ["Distances in yards"])
    return data


EXAMPLE = {
    "id": "B1",
    "priority": "Distances in yards",
    "input": "Two miles",
    "expected": "3,520 yards",
    "sources": ["docs.md:1"],
    "files": ["convert.py", "units.py"],
    "gap": "",
}
COMPARISON = {
    "id": "B1",
    "result": "supported",
    "observed": "The conversion returns 3,520.",
    "sources": ["units.py:1", "convert.py:2"],
    "claim_id": "D",
    "alternative": "A feet conversion would return 10,560.",
    "distinguishes": "Use a nonzero distance and compare the numeric result.",
    "test_current": "pass",
    "test_alternative": "fail",
    "test_source": "test_convert.py:2",
    "test_reason": "The assertion checks the public function's return value for two miles.",
}


def answer(job, examples):
    return {
        "reviews": [
            {
                "id": job["id"],
                "summary": "The module converts distances.",
                "evidence": [
                    {"path": p, "line": 1, "observation": "Distance in yards."}
                    for p in job["files"]
                ],
                "examples": examples,
                "gaps": [],
                "concerns": [],
            }
        ]
    }


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "B2"},
        {"priority": ""},
        {"expected": " "},
        {"input": ""},
        {"sources": []},
        {"sources": ["docs.md:2"]},
        {"sources": ["outside:1"]},
        {"sources": ["docs.md:1"] * 4},
        {"files": []},
        {"files": ["outside"]},
        {"files": ["units.py"] * 2},
        {"gap": "  "},
        {"extra": True},
    ],
)
def test_preflight_validates_examples_before_scheduling(tmp_path, state, changes):
    (overview,) = survey.assignments(state)
    assert overview["priorities"] == [EXAMPLE["priority"]]
    with pytest.raises(ValueError):
        survey.submit(tmp_path, state, answer(overview, [dict(EXAMPLE, **changes)]))
    assert not state["survey"] and survey.assignments(state) == [overview]


def test_preflight_keeps_user_order_and_can_fill_unused_slots(tmp_path, state):
    (job,) = survey.assignments(state)
    extra = dict(EXAMPLE, id="B2", priority="", input="Zero miles", expected="Zero yards")
    third = dict(extra, id="B3", input="One mile", expected="1,760 yards")
    for items in (
        [],
        [EXAMPLE, dict(EXAMPLE, id="B2", priority="")],
        [EXAMPLE, extra, third, third],
    ):
        with pytest.raises(ValueError):
            survey.submit(tmp_path, state, answer(job, items))
    survey.submit(tmp_path, state, answer(job, [EXAMPLE, extra, third]))
    (component,) = survey.assignments(state)
    assert "priorities" not in component and "overview" not in component
    with pytest.raises(ValueError, match="Only the overview"):
        survey.submit(tmp_path, state, answer(component, [EXAMPLE]))
    survey.submit(tmp_path, state, answer(component, []))
    packet = json.loads(review.packet(state))
    assert [item["id"] for item in packet["behaviors"]] == ["B1", "B2", "B3"]
    assert packet["behaviors"][0]["pairs"] == state["structure"]["module_links"]
    assert survey.progress(state, tmp_path)["behaviors_pending"] == 3
    survey.restore(tmp_path, deepcopy(state))
    with pytest.raises(ValueError, match="original priority"):
        survey.restore(tmp_path, dict(state, priorities=["Changed"]))


def test_anchors_only_include_positive_component_citations(tmp_path, state):
    survey.submit(tmp_path, state, answer(survey.pending(state)[0], [EXAMPLE]))
    component = answer(survey.pending(state)[0], [])
    for row in component["reviews"][0]["evidence"]:
        if row["path"] == "convert.py":
            row.update(line=0, observation="Could not inspect the conversion.")
    survey.submit(tmp_path, state, component)
    (bundle,) = behaviors.bundles(state)
    assert bundle["anchors"] == ["units.py:1"]
    assert set(bundle["components"]) == {"convert.py", "units.py"}
    assert any(
        "omitted convert.py" in gap for gap in review.gaps(state, survey.progress(state, tmp_path))
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "B2"},
        {"claim_id": "I"},
        {"claim_id": ""},
        {"observed": ""},
        {"sources": ["units.py:1"]},
        {"sources": ["../units.py:1"]},
        {"alternative": " "},
        {"distinguishes": ""},
        {"result": "done"},
        {"test_current": "passed"},
        {"test_alternative": "failed"},
        {"test_effect": "distinguishes"},
        {"test_source": ""},
        {"test_source": "docs.md:1"},
        {"test_source": "test_convert.py:1"},
        {"test_source": "units.py:1"},
        {"test_source": "test_convert.py:3"},
        {"test_reason": ""},
        {"ran": True},
    ],
)
def test_reject_unsubstantiated_comparisons(tmp_path, state, changes):
    survey.submit(tmp_path, state, answer(survey.pending(state)[0], [EXAMPLE]))
    writer = {
        "claims": [
            {"id": "D", "issue": 0, "sources": COMPARISON["sources"]},
            {"id": "I", "issue": 1},
        ],
        "comparisons": [dict(COMPARISON, **changes)],
    }
    with pytest.raises(ValueError):
        behaviors.validate_comparisons(tmp_path, state, "writer", writer, {})


def test_open_priority_stays_unresolved(tmp_path, state):
    item = dict(EXAMPLE, gap="No promised result for distances in yards.", sources=[], expected="")
    survey.submit(tmp_path, state, answer(survey.pending(state)[0], [item]))
    survey.submit(tmp_path, state, answer(survey.pending(state)[0], []))
    claim = {
        "id": "D",
        "issue": 0,
        "claim": "Converts distances.",
        "sources": COMPARISON["sources"],
    }
    writer = {"claims": [claim], "comparisons": [COMPARISON]}
    with pytest.raises(ValueError, match="Cannot settle"):
        behaviors.validate_comparisons(tmp_path, state, "writer", writer, {})
    row = dict(
        COMPARISON, claim_id="", result="unresolved", observed="Contract missing.", sources=[]
    )
    writer["comparisons"] = [row]
    behaviors.validate_comparisons(tmp_path, state, "writer", writer, {})
    state.update(
        writer=writer, sample={"checks": []}, challenger={"challenges": []}, recheck={"checks": []}
    )
    final = {"decisions": [], "comparisons": [row]}
    behaviors.validate_comparisons(tmp_path, state, "adjudicator", final, {})
    state["adjudicator"] = final
    assert review.next_role(state) == "done"
    assert any(
        "Unresolved behavior B1" in gap
        for gap in review.gaps(state, survey.progress(state, tmp_path))
    )
    assert survey.progress(state, tmp_path)["behaviors_unresolved"] == 1


def test_decision_cannot_lose_or_reassign_example(tmp_path, state):
    survey.submit(tmp_path, state, answer(survey.pending(state)[0], [EXAMPLE]))
    state["writer"] = {
        "claims": [{"id": key, "issue": 0, "sources": COMPARISON["sources"]} for key in ("D", "M")],
        "comparisons": [COMPARISON],
    }
    decisions = [{"id": key, "verdict": "accepted"} for key in ("D", "M")]
    final = {"decisions": decisions, "comparisons": [COMPARISON]}
    behaviors.validate_comparisons(tmp_path, state, "adjudicator", final, {})
    for changed in ([], [COMPARISON, COMPARISON], [dict(COMPARISON, claim_id="M")]):
        with pytest.raises(ValueError):
            behaviors.validate_comparisons(
                tmp_path, state, "adjudicator", dict(final, comparisons=changed), {}
            )
    for verdict in ("rejected", "unresolved"):
        decisions[0]["verdict"] = verdict
        with pytest.raises(ValueError, match="Cannot settle"):
            behaviors.validate_comparisons(tmp_path, state, "adjudicator", final, {})


@pytest.mark.parametrize(
    ("current", "alternative", "effect"),
    [
        ("pass", "pass", "misses"),
        ("fail", "fail", "misses"),
        ("pass", "fail", "distinguishes"),
        ("fail", "pass", "distinguishes"),
        ("pass", "unknown", "unknown"),
        ("unknown", "fail", "unknown"),
        ("unknown", "unknown", "unknown"),
    ],
)
def test_effect_comes_from_predictions_not_suite_result(
    tmp_path, state, current, alternative, effect
):
    row = dict(COMPARISON, test_current=current, test_alternative=alternative)
    evidence = behaviors.test_evidence(state["tests"], row, tmp_path)
    assert evidence == {
        "id": "B1",
        "source": "test_convert.py:2",
        "effect": effect,
        "execution": "unconfirmed",
        "failed_cases": [],
    }


@pytest.mark.parametrize(
    "source,code,effect",
    [
        ("case.py:1", "self.assertEqual(actual, 42)", "distinguishes"),
        ("case.py:1", "with pytest.raises(ValueError): run()", "distinguishes"),
        ("case.py:1", "message = self.assertion_message()", "unknown"),
        ("case.py:1", "label = 'assert True'", "unknown"),
        ("case.go:1", "label := 42", "unknown"),
    ],
)
def test_prediction_needs_an_assertion(tmp_path, source, code, effect):
    (tmp_path / source.rpartition(":")[0]).write_text(code)
    row = dict(COMPARISON, test_source=source)
    result = behaviors.test_evidence({"status": "passed"}, row, tmp_path)
    assert result["effect"] == effect and result["execution"] == "unconfirmed"


@pytest.mark.parametrize("line", ["2", "002", "٠٠٢"])
@pytest.mark.parametrize(
    ("name", "trace"),
    [
        ("test_distance", "    def test_distance():\ntest_convert.py:2: AssertionError"),
        (
            "testDistance",
            "test_convert.py:2: in testDistance\n"
            "    assert distance(2) == 3520\nE   assert 42 == 3520",
        ),
    ],
    ids=["long", "short"],
)
def test_disagreement_with_actual_failure_stays_open(tmp_path, state, name, trace, line):
    (tmp_path / "test_convert.py").write_text(f"def {name}():\n    assert distance(2) == 3520\n")
    state["tests"] = {
        "status": "failed",
        "command": ["pytest"],
        "pytest_failures": [checks._failure_id(name, trace)],
        "output": (
            f"=== FAILURES ===\n___ {name} ___\n{trace}\n=== short test summary info ===\n"
            f"FAILED test_convert.py::{name}\n1 failed in 0.01s"
        ),
    }
    source = f"test_convert.py:{line}"
    check_sources(tmp_path, [source], set(state["inventory"]["files"]), {})
    comparison = dict(COMPARISON, test_source=source)
    state["adjudicator"] = {"comparisons": [comparison]}
    coverage = behaviors.progress(state, tmp_path)
    assert any(f"predicted a pass at {source}," in gap for gap in review.gaps(state, coverage))
    (evidence,) = coverage["behavior_tests"]
    assert evidence["failed_cases"] == [f"test_convert.py::{name}"]
    assert evidence["source"] == source
    assert evidence["execution"] == "failed"
    assert evidence["effect"] == "distinguishes"


def test_shared_assertion_does_not_contradict_a_different_input(tmp_path, state):
    (tmp_path / "test_convert.py").write_text(
        "import pytest\nfrom convert import distance\n"
        '@pytest.mark.parametrize("miles,yards", [(2, 3520), (3, 123)], ids=["two", "three"])\n'
        "def test_distance(miles, yards):\n"
        "    assert distance(miles) == yards\n"
    )
    survey.submit(tmp_path, state, answer(survey.pending(state)[0], [EXAMPLE]))
    name = "test_distance[three]"
    trace = (
        "test_convert.py:5: in test_distance\n"
        "    assert distance(miles) == yards\nE   assert 5280 == 123"
    )
    state["tests"] = {
        "status": "failed",
        "command": ["pytest", "--tb=short"],
        "pytest_failures": [checks._failure_id(name, trace)],
        "output": (
            f"=== FAILURES ===\n___ {name} ___\n{trace}\n=== short test summary info ===\n"
            f"FAILED test_convert.py::{name}\n1 failed, 1 passed in 0.01s"
        ),
    }
    # The overview and comparison both concern two miles.
    comparison = dict(COMPARISON, test_source="test_convert.py:005")
    check_sources(tmp_path, [comparison["test_source"]], set(state["inventory"]["files"]), {})
    state["adjudicator"] = {"comparisons": [comparison]}
    coverage = behaviors.progress(state, tmp_path)
    (evidence,) = coverage["behavior_tests"]
    assert evidence["execution"] == "unconfirmed"
    assert evidence["effect"] == "distinguishes"
    assert not any("predicted a pass" in gap for gap in review.gaps(state, coverage))
    report = "\n".join(review._behavior_report(state, coverage))
    assert r"Cited line test\_convert.py:005 — execution unconfirmed." in report
    assert evidence["failed_cases"] == ["test_convert.py::test_distance[three]"]
    assert "This line failed in `test_convert.py::test_distance[three]`" in report


@pytest.mark.parametrize(
    ("case", "statement", "direct"),
    [
        ("TestUnits::test_distance", "assert miles == 2", True),
        ("Other::test_distance", "assert miles == 2", False),
        ("TestUnits::test_distance", "assert True; assert miles == 2", False),
        ("TestUnits::test_distance", "assert (", False),
        ("TestUnits::test_distance", "assert True\n#" + "x" * (256 * 1024), False),
    ],
    ids=["method", "different-class", "two-asserts", "unsupported-syntax", "large-source"],
)
def test_direct_assertion_needs_one_statement_in_the_collected_method(
    tmp_path, case, statement, direct
):
    path = "test_units[us].py"
    (tmp_path / path).write_text(
        f"class TestUnits:\n    def test_distance(self):\n        {statement}\n"
    )
    assert behaviors._direct_assertion(tmp_path, f"{path}:003", f"{path}::{case}") is direct
