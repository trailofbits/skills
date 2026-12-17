"""Follow up to three user-visible examples from the overview through adjudication."""

import ast
import json
import unittest
from pathlib import Path

from checks import assertion_failures
from coverage_plan import comparison_steps
from evidence import check_sources, require, text

LIMIT = 3
_MAX_TEST_BYTES = 256 * 1024
_CHECKS = {
    "self": {name for name in dir(unittest.TestCase) if name.startswith("assert")} | {"fail"},
    "pytest": {"raises", "fail", "warns"},
}


def read_priorities(path: Path | None) -> list[str]:
    if not path:
        return []
    items = json.loads(path.read_text(encoding="utf-8"))
    validate_priorities(items)
    require(items, "Supply at least one priority or omit --priorities")
    return [item.strip() for item in items]


def validate_priorities(items: list) -> None:
    require(
        isinstance(items, list)
        and len(items) <= LIMIT
        and all(text(item) and len(item) <= 500 for item in items)
        and len({item.strip().casefold() for item in items}) == len(items),
        "Expected up to three distinct priorities of 1 to 500 characters each",
    )


def examples(state: dict) -> list[dict]:
    return state["survey"][0].get("examples", []) if state["survey"] else []


def validate_examples(root: Path, row: dict, priorities: list, files: set, lengths: dict) -> None:
    items = row["examples"]
    require(
        isinstance(items, list) and len(priorities) <= len(items) <= LIMIT,
        "Cover every priority in order and select at most three examples",
    )
    require(items or row["gaps"], "Give a documented example or explain the gap")
    seen = set()
    for i, item in enumerate(items):
        key = f"B{i + 1}"
        priority = priorities[i] if i < len(priorities) else ""
        require(
            isinstance(item, dict)
            and set(item) == {"id", "priority", "input", "expected", "sources", "files", "gap"}
            and item["id"] == key
            and item["priority"] == priority,
            f"Expected example {key} with its original priority",
        )
        anchors = item["files"]
        require(
            isinstance(anchors, list)
            and len(anchors) <= 2
            and all(isinstance(p, str) and p in files for p in anchors)
            and len(set(anchors)) == len(anchors),
            f"Select up to two distinct implementation files in scope for {key}",
        )
        check_sources(root, item["sources"], files, lengths)
        require(len(item["sources"]) <= 3, f"Use up to three contract citations for {key}")
        for field in ("input", "expected", "gap"):
            require(isinstance(item[field], str), f"Invalid {field} for {key}")
        if item["gap"]:
            require(priority and text(item["gap"]), f"Explain the missing evidence for {key}")
        else:
            require(
                text(item["input"]) and text(item["expected"]) and item["sources"] and anchors,
                f"Missing input, expectation, citation or implementation file for {key}",
            )
            signature = (item["input"].strip(), item["expected"].strip(), tuple(sorted(anchors)))
            require(signature not in seen, f"Duplicate example {key}")
            seen.add(signature)


def bundles(state: dict) -> list[dict]:
    """Index the existing observations, including the smallest review spanning both files."""
    owners = {path: job["id"] for job in state["plan"][0][1:] for path in job["files"]}
    components = set(owners.values())
    citations = {
        entry["path"]: f"{entry['path']}:{entry['line']}"
        for row in state["survey"]
        if row["id"] in components
        for entry in row["evidence"]
        if entry["line"]
    }
    result = []
    for item in examples(state):
        paths = set(item["files"])
        groups = {path: owners[path] for path in item["files"]}
        integration = ""
        if len(set(groups.values())) > 1:
            integration = comparison_steps(state["plan"], paths)[-1]["id"]
        # Offer exact, checked citations for the implementation and a few
        # direct callers. A call alone says nothing about a test's assertion.
        pairs = []
        callers = {path: [] for path in paths}
        for link in state["structure"]["module_links"]:
            source, target = link["source"], link["target"]
            if target not in paths:
                continue
            if source in paths:
                pairs.append(link)
            elif source in citations and len(callers[target]) < 3:
                callers[target].append(source)
        nearby = [*groups, *(p for path in groups for p in callers[path])]
        anchors = list(dict.fromkeys(citations[p] for p in nearby if p in citations))
        result.append(
            dict(item, components=groups, integration=integration, pairs=pairs, anchors=anchors)
        )
    return result


def validate_comparisons(root: Path, state: dict, role: str, answer: dict, lengths: dict) -> None:
    """Keep every example visible, even when the evidence cannot settle it."""
    items = examples(state)
    rows = answer["comparisons"]
    require(
        isinstance(rows, list) and len(rows) == len(items),
        "Supply one comparison per example in order",
    )
    final = role == "adjudicator"
    writer = state["writer"] if final else answer
    claims = {row["id"]: row for row in writer["claims"] if not row["issue"]}
    decisions = {row["id"]: row for row in answer.get("decisions", [])}
    files = set(state["inventory"]["files"])
    for i, (item, row) in enumerate(zip(items, rows, strict=True)):
        key = item["id"]
        require(
            isinstance(row, dict)
            and set(row)
            == {
                "id",
                "claim_id",
                "result",
                "observed",
                "sources",
                "alternative",
                "distinguishes",
                "test_current",
                "test_alternative",
                "test_source",
                "test_reason",
            }
            and row["id"] == key,
            f"Expected comparison {key}",
        )
        claim = row["claim_id"]
        result = row["result"]
        require(result in ("supported", "contradicted", "unresolved"), f"Invalid result for {key}")
        require(
            all(text(row[k]) for k in ("observed", "alternative", "distinguishes", "test_reason")),
            f"Explain the observation, alternative, distinguishing check and test for {key}",
        )
        require(
            (text(claim) and claim in claims) or (claim == "" and result == "unresolved"),
            f"Link {key} to a design or maintenance claim",
        )
        if final:
            require(claim == writer["comparisons"][i]["claim_id"], f"Changed claim for {key}")
        cited = check_sources(root, row["sources"], files, lengths)
        if result != "unresolved":
            require(
                not item["gap"] and set(item["files"]) <= cited,
                f"Cannot settle {key} without contract and implementation evidence",
            )
            anchors = {s.rpartition(":")[0] for s in claims[claim]["sources"]}
            require(
                anchors.intersection(item["files"]), f"Claim {claim} must cite the code for {key}"
            )
            if final:
                require(
                    decisions[claim]["verdict"] in ("accepted", "corrected"),
                    f"Cannot settle {key} from a rejected or unresolved claim",
                )
                if result == "contradicted":
                    require(
                        text(decisions[claim]["fix"]) and text(decisions[claim]["test"]),
                        f"Propose a change and a regression check for {key}",
                    )
        source = row["test_source"]
        predictions = (row["test_current"], row["test_alternative"])
        require(
            all(p in ("pass", "fail", "unknown") for p in predictions), f"Invalid test for {key}"
        )
        require(
            text(source) or (source == "" and predictions == ("unknown", "unknown")),
            f"Cite the assertion for {key} or mark both predictions unknown",
        )
        if source:
            check_sources(root, [source], files, lengths)
            require(
                _assertion_at(root, source) is not False,
                f"Cite the line that starts the assertion for {key} or leave test_source empty",
            )


def _test_tree(path: Path) -> ast.Module | None:
    """Read a bounded Python source file without importing the project."""
    if path.suffix.lower() != ".py":
        return None
    try:
        with path.open("rb") as stream:
            data = stream.read(_MAX_TEST_BYTES + 1)
        if len(data) <= _MAX_TEST_BYTES:
            return ast.parse(data.decode("utf-8-sig"))
    except (OSError, SyntaxError, ValueError, RecursionError):
        pass
    return None


def _assertion_at(root: Path, source: str) -> bool | None:
    """Keep reader predictions separate from assertions we can identify."""
    path, _, number = source.rpartition(":")
    if Path(path).suffix.lower() in {".md", ".rst", ".txt"}:
        return False
    tree = _test_tree(root / path)
    if tree is None:
        return None
    line = int(number)
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) != line:
            continue
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner, method = node.func.value, node.func.attr
            if isinstance(owner, ast.Name) and method in _CHECKS.get(owner.id, ()):
                return True
    return False


def _direct_assertion(root: Path, source: str, case: str) -> bool:
    """A line shared by inputs cannot identify which one the reader meant."""
    path, _, number = source.rpartition(":")
    if not case.startswith(path + "::"):
        return False
    *classes, name = case[len(path) + 2 :].split("::")
    if "[" in name or (tree := _test_tree(root / path)) is None:
        return False
    body = tree.body
    for owner in classes:
        matches = [n for n in body if isinstance(n, ast.ClassDef) and n.name == owner]
        if len(matches) != 1:
            return False
        body = matches[0].body
    functions = [
        n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name
    ]
    if len(functions) != 1:
        return False
    # A different statement can raise AssertionError on the same line.
    # Nested statements can also see several inputs in a single case.
    line = int(number)
    statements = [n for n in functions[0].body if n.lineno <= line <= n.end_lineno]
    return (
        len(statements) == 1
        and isinstance(statements[0], ast.Assert)
        and statements[0].lineno == line
    )


def test_evidence(tests: dict, row: dict, root: Path) -> dict:
    """Infer discrimination from two predictions, and execution only from the run."""
    predictions = {row["test_current"], row["test_alternative"]}
    effect = "unknown"
    source = row["test_source"]
    if source and "unknown" not in predictions and _assertion_at(root, source):
        effect = "distinguishes" if len(predictions) == 2 else "misses"
    failures = assertion_failures(tests, source)
    direct = len(failures) == 1 and _direct_assertion(root, source, failures[0])
    return {
        "id": row["id"],
        "source": source,
        "effect": effect,
        "execution": "failed" if direct else "unconfirmed",
        "failed_cases": failures,
    }


def progress(state: dict, root: Path) -> dict:
    rows = state.get("adjudicator", {}).get("comparisons", [])
    total = len(examples(state))
    return {
        "behaviors_total": total,
        "behaviors_pending": total - len(rows),
        "behavior_tests": [test_evidence(state["tests"], row, root) for row in rows],
        **{
            f"behaviors_{result}": sum(row["result"] == result for row in rows)
            for result in ("supported", "contradicted", "unresolved")
        },
    }
