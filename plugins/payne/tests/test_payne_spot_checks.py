"""Exercise Payne's bundled draw and replay both rounds of spot checks."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

PLUGIN = Path(__file__).resolve().parents[1]
SCRIPTS = PLUGIN / "skills/payne/scripts"
sys.path.insert(0, str(SCRIPTS))
from draw_cards import draw_zodiac_spread  # noqa: E402
from spot_checks import assignments, draw  # noqa: E402


def test_bundled_draw_matches_let_fate_decide():
    # Compare the full default spread against the public script at 98b01ec8
    # given the same shuffle choices and independent card orientations.
    with (
        patch("secrets.randbelow", side_effect=lambda n: n // 2),
        patch("secrets.randbits", side_effect=[0, 1, 0, 1, 1, 0] * 6),
    ):
        result = json.dumps(draw_zodiac_spread(), sort_keys=True).encode()
    expected = "e429b4c318c35631d705e948835274da25709887f555adcec10d51d80a1a209a"
    assert hashlib.sha256(result).hexdigest() == expected


def test_bundled_draw_rejects_unavailable_content():
    result = subprocess.run(
        [sys.executable, "-B", SCRIPTS / "draw_cards.py", "--content"],
        text=True,
        capture_output=True,
    )
    assert result.returncode != 0 and "--content" in result.stderr
    assert not result.stdout


def test_replay_keeps_only_card_ids_and_orientations(tmp_path):
    spread = draw_zodiac_spread()
    path = tmp_path / "draw.json"
    path.write_text(json.dumps(spread))
    cards = draw(path)
    assert len(cards) == 12 and all(len(row) == 3 for row in cards)
    assert cards == [
        [[card["card_id"], card["reversed"]] for card in house["cards"]]
        for house in spread["houses"]
    ]
    assert draw(path) == cards


@pytest.mark.parametrize("error", ["repeated card", "12 Houses"])
def test_replay_rejects_invalid_spreads(tmp_path, error):
    spread = draw_zodiac_spread()
    houses = spread["houses"]
    if error == "repeated card":
        houses[-1]["cards"][2] = houses[0]["cards"][1]
    else:
        houses.pop()
    path = tmp_path / "draw.json"
    path.write_text(json.dumps(spread))
    with pytest.raises(ValueError, match=error):
        draw(path)


@pytest.mark.parametrize("count", [1, 4, 7])
def test_rounds_rotate_claims_and_questions(count):
    claims = [
        {"id": f"D{i}", "claim": f"Rule {i} applies.", "sources": [f"rules.py:{i}"]}
        for i in range(1, count + 1)
    ]
    challenges = [
        {"id": c["id"], "reason": f"Narrow {c['id']}", "sources": ["test_rules.py:1"]}
        for c in claims
    ]
    state = {
        "draw": draw(None),
        "writer": {"claims": claims},
        "challenger": {"challenges": challenges},
        "inventory": {"scope": "."},
        "structure": {"module_links": [], "parsed": ["rules.py", "test_rules.py"]},
        "tests": {"status": "passed"},
    }
    saved = json.loads(json.dumps(state))
    sample = assignments(state, "sample")
    recheck = assignments(state, "recheck")
    for batch, jobs in (("sample", sample), ("recheck", recheck)):
        assert assignments(saved, batch) == jobs
        assert len(jobs) == len({job["claim_id"] for job in jobs}) == min(3, count)
    assert all(not job["challenge"] for job in sample)
    assert all(job["challenge"] == f"Narrow {job['claim_id']}" for job in recheck)
    jobs = sample + recheck
    assert len({job["question"] for job in jobs}) == len(jobs)
    assert len({job["claim_id"] for job in jobs[:count]}) == min(count, len(jobs))


def test_recheck_keeps_new_challenger_evidence_within_three_files():
    claim = {
        "id": "D1",
        "claim": "Rules apply to all inputs.",
        "sources": ["rules.py:1", "main.py:2", "input.py:3"],
    }
    challenge = {
        "id": "D1",
        "reason": "The test shows an exception for blank inputs.",
        "sources": ["rules.py:4", "test_rules.py:5"],
    }
    state = {
        "draw": draw(None),
        "writer": {"claims": [claim]},
        "challenger": {"challenges": [challenge]},
        "inventory": {"scope": "."},
        "structure": {
            "module_links": [],
            "parsed": ["rules.py", "main.py", "input.py", "test_rules.py"],
        },
        "tests": {"status": "passed"},
    }
    (sample,) = assignments(state, "sample")
    (recheck,) = assignments(state, "recheck")
    assert sample["anchors"] == claim["sources"]
    assert recheck["files"] == ["rules.py", "main.py", "test_rules.py"]
    assert recheck["anchors"] == ["rules.py:1", "main.py:2", "rules.py:4", "test_rules.py:5"]
