"""Exercise the component and integration plan independently of model responses."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/payne/scripts"))
from coverage_plan import plan, review_order  # noqa: E402
from structure import _summarize  # noqa: E402


def assert_partition(rounds, files, links):
    overview, *leaves = rounds[0]
    assert overview["kind"] == "overview" and overview["files"] == sorted(files)
    assert not overview["children"]
    assert all(job["kind"] == "component" and not job["children"] for job in leaves)
    assert all(1 <= len(job["files"]) <= 6 for job in leaves)
    assert sorted(path for job in leaves for path in job["files"]) == sorted(files)

    jobs = [*leaves, *(job for level in rounds[1:] for job in level)]
    ids = [job["id"] for job in [overview, *jobs]]
    assert len(set(ids)) == len(ids)
    assert all(key.isascii() and key for key in ids)
    assert jobs[-1]["files"] == sorted(files)
    for job in jobs:
        for link in job["links"]:
            assert {link["source"], link["target"]} <= set(job["files"])

    def pairs(rows):
        return sorted((r["source"], r["target"], r["calls"]) for r in rows)

    assert pairs(row for job in jobs for row in job["links"]) == pairs(links)
    previous = {job["id"]: job["files"] for job in leaves}
    for level in rounds[1:]:
        assert sorted(key for job in level for key in job["children"]) == sorted(previous)
        for job in level:
            assert job["kind"] == "integration" and 2 <= len(job["children"]) <= 3
            owner = {path: key for key in job["children"] for path in previous[key]}
            assert sorted(owner) == job["files"]
            assert all(owner[row["source"]] != owner[row["target"]] for row in job["links"])
        previous = {job["id"]: job["files"] for job in level}
    assert len(previous) == 1


@pytest.mark.parametrize("size", [1, 6, 7, 19, 60, 163])
def test_disconnected_files_remain_in_scope(size):
    files = ["guide.md", *(f"lib{i // 6}/part{i:03}.py" for i in range(1, size))]
    graph = {"parsed": files[1:], "module_links": []}
    rounds = plan({"files": files}, graph)
    assert_partition(rounds, files, [])
    assert rounds == plan({"files": files[::-1]}, graph)


def test_neighbors_share_a_component_across_directories():
    files = [f"src/{i}.py" for i in range(10)] + ["tests/example.py", "README.md"]
    links = [{"source": "src/0.py", "target": path, "calls": 1} for path in files[1:10]]
    links.append({"source": "tests/example.py", "target": "src/0.py", "calls": 3})
    rounds = plan({"files": files}, {"module_links": links})
    assert_partition(rounds, files, links)
    first = rounds[0][1]
    assert {"src/0.py", "tests/example.py"} <= set(first["files"])
    assert rounds == plan({"files": files[::-1]}, {"module_links": links[::-1]})


def test_parent_affinity_combines_calls_between_children_in_both_directions():
    files = [f"{group}/{i}.py" for group in "abcd" for i in range(6)]
    links = [
        {"source": f"{group}/0.py", "target": f"{group}/{i}.py", "calls": 10}
        for group in "abcd"
        for i in range(1, 6)
    ]
    links.extend(
        [
            {"source": "a/0.py", "target": "b/0.py", "calls": 5},
            {"source": "a/1.py", "target": "d/2.py", "calls": 3},
            {"source": "d/3.py", "target": "a/4.py", "calls": 3},
        ]
    )
    rounds = plan({"files": files}, {"module_links": links})
    assert_partition(rounds, files, links)
    assert {path[0] for path in rounds[1][0]["files"]} == {"a", "d"}
    assert rounds[-1][0]["links"] == [links[-3]]


def test_even_low_frequency_links_survive_collection_and_have_one_owner(tmp_path):
    files = [f"part{i:03}.py" for i in range(61)]
    graph = {
        "trailmark_version": "0.8.0",
        "summary": {"languages": ["python"], "dependencies": [], "parse_diagnostics": []},
        "source_policy": {
            "files": [
                {"path": str(tmp_path / name), "status": "inspected", "reason": "selected"}
                for name in files
            ]
        },
        "nodes": {
            name: {"kind": "function", "location": {"file_path": str(tmp_path / name)}}
            for name in files
        },
        "edges": [
            {"kind": "calls", "source": name, "target": files[(i + step) % len(files)]}
            for i, name in enumerate(files)
            for step in (-1, 1, 1)
        ],
    }
    summary = _summarize(graph, tmp_path, set(files))
    links = summary["module_links"]
    assert len(links) == 122 and sum(link["calls"] for link in links) == 183
    assert summary["other_links"] == 0
    rounds = plan({"files": files}, summary)
    assert len(rounds) >= 3
    assert_partition(rounds, files, links)
    assert all(any(job["links"] for job in level) for level in rounds[1:])


def test_reject_incomplete_graph_or_inventory():
    for files in ([], ["a", "a"]):
        with pytest.raises(ValueError, match="inventory"):
            plan({"files": files}, {"module_links": []})
    with pytest.raises(ValueError, match="Incomplete"):
        plan({"files": ["a"]}, {"module_links": [], "other_links": 1})
    with pytest.raises(ValueError, match="outside"):
        plan({"files": ["a"]}, {"module_links": [{"source": "a", "target": "b", "calls": 1}]})


def test_early_integration_prefers_distinct_pairs_to_call_frequency():
    files = [f"{group}/{n}.py" for group in "abcd" for n in range(6)]
    links = [
        {"source": f"{group}/0.py", "target": f"{group}/{n}.py", "calls": 100}
        for group in "abcd"
        for n in range(1, 6)
    ]
    links.extend(
        [
            {"source": "a/0.py", "target": "b/0.py", "calls": 40},
            {"source": "c/1.py", "target": "d/1.py", "calls": 1},
            {"source": "c/2.py", "target": "d/2.py", "calls": 1},
        ]
    )
    levels = plan({"files": files}, {"module_links": links})
    assert levels[1][0]["links"] == [links[-3]]
    first = review_order(levels)[:4]
    (early,) = [job for job in first if job["kind"] == "integration"]
    assert early["links"] == links[-2:]
    assert first[0]["kind"] == "overview"
    assert [job["id"] for job in first[1:3]] == early["children"]
    # A named example takes precedence over the number of pairs.
    example = {"files": ["a/0.py", "b/0.py"]}
    priority = review_order(levels, [example])
    assert priority[3] == levels[1][0]
    assert sorted(j["id"] for j in priority) == sorted(j["id"] for j in review_order(levels))


@pytest.mark.parametrize("extra_pair", [True, False])
def test_fallback_pair_order_after_the_last_component(extra_pair):
    files = [f"{group}/{n}.py" for group in "abcdefg" for n in range(6)]
    links = [
        {"source": f"{group}/0.py", "target": f"{group}/{n}.py", "calls": 100}
        for group in "abcdefg"
        for n in range(1, 6)
    ]
    for a, b, calls in [("a", "b", 40), ("b", "c", 30), ("d", "e", 10), ("f", "g", 1)]:
        links.append({"source": f"{a}/0.py", "target": f"{b}/0.py", "calls": calls})
    if extra_pair:
        links.append({"source": "g/0.py", "target": "f/0.py", "calls": 1})
    levels = plan({"files": files}, {"module_links": links})
    early, frequent, last = levels[1]
    examples = [{"files": ["a/0.py", "b/0.py"]}, {"files": ["f/0.py"]}]
    order = review_order(levels, examples)
    assert order[4] == early
    first, second = (last, frequent) if extra_pair else (frequent, last)
    assert order[7] == first and order[10] == second
    old = review_order(levels, examples, version=4)
    assert not any(job["kind"] == "component" for job in old[9:])
    assert old[9:11] == [first, second]
    assert review_order(levels, examples, version=3)[9:11] == [frequent, last]


def test_example_spanning_components_can_advance_without_graph_evidence():
    files = [f"p{i:02}.py" for i in range(48)]
    levels = plan({"files": files}, {"module_links": []})
    first, _, last = levels[1]
    assert not any(j["children"] for j in review_order(levels)[:9])
    anchors = [{"files": [j["files"][0], j["files"][-1]]} for j in (last, first)]
    ordered = review_order(levels, anchors)
    assert [j for j in ordered[:9] if j["children"]] == [last, first]
    assert ordered.index(first) + 1 == 8
    assert ordered[1:3] == levels[0][-2:]
    assert not last["links"]
    assert next(j for j in review_order(levels, anchors[::-1]) if j["children"]) == first


def test_fill_window_skips_a_larger_join_and_counts_shared_work_once():
    files = [f"p{i:03}.py" for i in range(60)]
    levels = plan({"files": files}, {"module_links": []})
    first, second, _, _ = levels[1]
    # The second choice needs the whole tree. The third fits in four calls.
    anchors = [{"files": [files[a], files[b]]} for a, b in [(0, 17), (0, 59), (18, 35)]]
    ordered = review_order(levels, anchors)
    assert [job for job in ordered[:9] if job["children"]] == [first, second]
    assert ordered[8] == second
    assert len(ordered) == len({job["id"] for job in ordered}) == sum(map(len, levels))
    assert all(
        set(job["children"]) <= {j["id"] for j in ordered[:i]} for i, job in enumerate(ordered)
    )

    # The first choice covers two components. Its parent can now finish
    # within the same allowance, including the sibling's two components.
    anchors = [{"files": [files[a], files[b]]} for a, b in [(36, 47), (36, 59)]]
    ordered = review_order(levels, anchors)
    assert ordered.index(levels[2][-1]) + 1 == 8


def test_incidental_link_does_not_displace_a_selected_comparison():
    files = [f"{group}/{n}.py" for group in "abcdefgh" for n in range(6)]
    links = [
        {"source": f"{group}/0.py", "target": f"{group}/{n}.py", "calls": 10}
        for group in "abcdefgh"
        for n in range(1, 6)
    ]
    links.append({"source": "a/0.py", "target": "b/0.py", "calls": 1})
    levels = plan({"files": files}, {"module_links": links})
    examples = [
        {"files": ["a/0.py"]},  # This example does not require the a-to-b link.
        {"files": ["g/0.py", "h/0.py"]},
        {"files": ["d/0.py", "f/0.py"]},
    ]
    first = review_order(levels, examples)[:9]
    assert [j["id"] for j in first if j["children"]] == ["I3", "I2"]
    assert any("a/0.py" in j["files"] for j in first if j["kind"] == "component")
