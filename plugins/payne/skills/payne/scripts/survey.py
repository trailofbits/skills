"""Join independent architecture and component reviews before drafting claims."""

from pathlib import Path

import behaviors
from coverage_plan import SURVEY_LIMIT, SURVEY_SCHEDULE, plan, review_order
from evidence import check_line, require, text

PARALLELISM = 3


def initialize(state: dict, priorities: list[str] | None = None) -> None:
    state["priorities"] = priorities or []
    state["plan"] = plan(state["inventory"], state["structure"])
    state["survey_schedule"] = SURVEY_SCHEDULE
    state["survey"] = []
    state["survey_restarts"] = []


def resume(state: dict) -> None:
    """Record the new invocation even when the previous one used all nine readers."""
    offset = len(state["survey"])
    starts = state["survey_restarts"]
    if pending(state) and offset > (starts[-1] if starts else 0):
        starts.append(offset)


def at_limit(state: dict) -> bool:
    starts = state["survey_restarts"]
    return len(state["survey"]) - (starts[-1] if starts else 0) >= SURVEY_LIMIT


def _order(state: dict) -> list[dict]:
    # Preserve old batch boundaries. Schedule 1 advanced only first-level
    # joins and schedule 2 advanced one preferred comparison per window.
    return review_order(
        state["plan"], behaviors.examples(state), version=state.get("survey_schedule", 1)
    )


def _batches(state: dict):
    """Never dispatch a parent with its children or split a submitted batch."""
    # Restore validates the overview before its examples can affect scheduling.
    yield state["plan"][0][:1]
    order = _order(state)
    restarts = set(state["survey_restarts"])
    start, offset = 0, 1
    while offset < len(order):
        if offset in restarts:
            start = offset
        slots = SURVEY_LIMIT - (offset - start) % SURVEY_LIMIT
        batch = []
        for job in order[offset : offset + min(PARALLELISM, slots)]:
            if any(other["id"] in job["children"] for other in batch):
                break
            batch.append(job)
        yield batch
        offset += len(batch)


def pending(state: dict) -> list[dict]:
    offset = len(state["survey"])
    for batch in _batches(state):
        if offset == 0:
            return batch
        offset -= len(batch)
    return []


def jobs(state: dict) -> dict:
    return {job["id"]: job for level in state["plan"] for job in level}


def assignments(state: dict) -> list[dict]:
    if at_limit(state):
        return []
    complete = {row["id"]: row for row in state["survey"]}
    by_id = jobs(state)
    result = []
    for job in pending(state):
        task = dict(job, scope=state["inventory"]["scope"], tests=state["tests"]["status"])
        if job["kind"] == "overview":
            task["priorities"] = state["priorities"]
            task["components"] = {group["id"]: group["files"] for group in state["plan"][0][1:]}
        if job["children"]:
            task["overview"] = complete[state["plan"][0][0]["id"]]
            task["child_reviews"] = [
                dict(complete[key], files=by_id[key]["files"]) for key in job["children"]
            ]
        result.append(task)
    return result


def _validate(
    root: Path, job: dict, row: dict, by_id: dict, lengths: dict, priorities: list
) -> None:
    key = job["id"]
    require(
        isinstance(row, dict)
        and set(row) == {"id", "summary", "evidence", "gaps", "concerns", "examples"}
        and row["id"] == key,
        f"Expected coverage review {key} in assignment order",
    )
    require(text(row["summary"]), f"Missing summary for {key}")
    for field in ("gaps", "concerns"):
        require(
            isinstance(row[field], list) and all(map(text, row[field])),
            f"Expected a list of {field} for {key}",
        )
    evidence = row["evidence"]
    require(isinstance(evidence, list) and evidence, f"Missing evidence for {key}")
    files, seen = set(job["files"]), set()
    if job["kind"] == "overview":
        behaviors.validate_examples(root, row, priorities, files, lengths)
    else:
        require(row["examples"] == [], "Only the overview selects examples")
    for entry in evidence:
        require(
            isinstance(entry, dict) and set(entry) == {"path", "line", "observation"},
            f"Invalid evidence entry for {key}",
        )
        path, line = entry["path"], entry["line"]
        require(
            isinstance(path, str) and path in files and path not in seen,
            f"Unexpected path for {key}: {path!r}",
        )
        require(text(entry["observation"]), f"Explain the evidence or omission for {path}")
        if line is None:
            require((root / path).stat().st_size == 0, f"Expected an empty file: {path}")
        else:
            require(type(line) is int and line >= 0, f"Invalid line for {path}")
            if line:
                check_line(root, path, line, lengths)
        seen.add(path)

    if job["kind"] == "component":
        require(seen == files, f"Missing files for {key}: {sorted(files - seen)}")
    if job["kind"] == "integration":
        for child in job["children"]:
            require(seen.intersection(by_id[child]["files"]), f"Missing evidence from {child}")
        endpoints = {link[k] for link in job["links"] for k in ("source", "target")}
        require(endpoints <= seen, f"Missing boundary files for {key}: {sorted(endpoints - seen)}")


def submit(root: Path, state: dict, answer: dict) -> None:
    require(not at_limit(state), "Survey limit reached. Use --resume in a fresh directory.")
    batch = pending(state)
    require(
        batch
        and isinstance(answer, dict)
        and set(answer) == {"reviews"}
        and isinstance(answer["reviews"], list)
        and len(answer["reviews"]) == len(batch),
        "Supply exactly one review per pending assignment",
    )
    by_id, lengths = jobs(state), {}
    for job, row in zip(batch, answer["reviews"], strict=True):
        _validate(root, job, row, by_id, lengths, state["priorities"])
    state["survey"].extend(answer["reviews"])


def restore(root: Path, state: dict) -> None:
    """Only complete batches from the same plan may advance the review."""
    behaviors.validate_priorities(state["priorities"])
    version = state.get("survey_schedule", 1)
    require(type(version) is int and 1 <= version <= SURVEY_SCHEDULE, "Unknown survey schedule")
    require(state["plan"] == plan(state["inventory"], state["structure"]), "Coverage plan changed")
    rows = state["survey"]
    require(isinstance(rows, list), "Expected saved coverage reviews")
    starts = state["survey_restarts"]
    require(
        isinstance(starts, list)
        and all(type(n) is int and 0 < n <= len(rows) for n in starts)
        and starts == sorted(set(starts)),
        "Invalid survey restart offsets",
    )
    by_id, lengths = jobs(state), {}
    offset = 0
    boundaries = set()
    for batch in _batches(state):
        if offset == len(rows):
            break
        require(offset + len(batch) <= len(rows), "Incomplete saved coverage batch")
        for job in batch:
            _validate(root, job, rows[offset], by_id, lengths, state["priorities"])
            offset += 1
        boundaries.add(offset)
    require(offset == len(rows), "Extra saved coverage reviews")
    require(set(starts) <= boundaries, "Restart inside a coverage batch")


def concerns(state: dict) -> dict[str, str]:
    return {
        f"{row['id']}.{index}": concern
        for row in state["survey"]
        for index, concern in enumerate(row["concerns"], 1)
    }


def gaps(state: dict):
    for item in behaviors.examples(state):
        if item["gap"]:
            yield f"{item['id']}: {item['gap']}"
    for row in state["survey"]:
        for gap in row["gaps"]:
            yield f"{row['id']}: {gap}"
        for entry in row["evidence"]:
            if entry["line"] == 0:
                yield f"{row['id']} omitted {entry['path']}: {entry['observation']}"


def progress(state: dict, root: Path) -> dict:
    by_id = jobs(state)
    completed = {row["id"] for row in state["survey"]}
    integrations = {key for key, job in by_id.items() if job["kind"] == "integration"}
    cited = {
        entry["path"]
        for row in state["survey"]
        if by_id[row["id"]]["kind"] == "component"
        for entry in row["evidence"]
        if entry["line"] != 0  # Zero is an omission. Null records a verified empty file.
    }
    pairs = 0
    for row in state["survey"]:
        job = by_id[row["id"]]
        if job["kind"] != "overview":
            paths = {entry["path"] for entry in row["evidence"] if entry["line"]}
            pairs += sum(
                link["source"] in paths and link["target"] in paths for link in job["links"]
            )
    return {
        "files_reviewed": len(cited),
        "files_total": len(state["inventory"]["files"]),
        "files_without_evidence": sorted(set(state["inventory"]["files"]) - cited),
        "pairs_with_both_ends_cited": pairs,
        "pairs_total": len(state["structure"]["module_links"]),
        "reviews_completed": len(completed),
        "reviews_total": len(by_id),
        "integrations_completed": len(integrations & completed),
        "integrations_total": len(integrations),
        "pending": [job["id"] for job in _order(state) if job["id"] not in completed],
        **behaviors.progress(state, root),
        "concerns": len(concerns(state)),
    }
