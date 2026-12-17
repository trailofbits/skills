"""Plan parallel component reviews and join them at their shared call boundaries."""

from collections import Counter, deque
from collections.abc import Sequence
from itertools import count, islice

SURVEY_LIMIT = 9
SURVEY_SCHEDULE = 5


def _groups(parts: list[dict], links: list[dict], limit: int):
    """Group close neighbors first, treating calls in either direction as affinity."""
    # A part's first path remains a unique, deterministic tie-breaker at every level.
    pending = {part["files"][0]: part for part in parts}
    owner = {path: name for name, part in pending.items() for path in part["files"]}
    neighbors = {name: Counter() for name in pending}
    for link in links:
        a, b = owner[link["source"]], owner[link["target"]]
        neighbors[a][b] += link["calls"]
        neighbors[b][a] += link["calls"]

    # Seed each group with a strong pair. Once links run out, paths put nearby
    # files together without repeatedly scanning the whole disconnected inventory.
    order = sorted(pending, key=lambda name: (-max(neighbors[name].values(), default=0), name))
    seeds = (name for name in order if name in pending)
    while pending:
        size = min(limit, len(pending))
        if len(pending) == size + 1:
            size -= 1  # Leave two parts for the final group, avoiding unary parents.
        group = []
        affinity = Counter()
        for _ in range(size):
            if affinity:
                name = min(affinity, key=lambda key: (-affinity[key], key))
                del affinity[name]
            else:
                name = next(seeds)
            group.append(pending.pop(name))
            for other, calls in neighbors[name].items():
                if other in pending:
                    affinity[other] += calls
        yield group


def plan(inv: dict, graph: dict) -> list[list[dict]]:
    """Assign every file to one component and every link to its lowest shared group."""
    files = sorted(inv["files"])
    if not files or len(files) != len(set(files)):
        raise ValueError("Expected a nonempty inventory of distinct files")
    if graph.get("other_links"):
        raise ValueError("Incomplete call graph. Start a fresh assessment.")
    links = sorted(graph["module_links"], key=lambda r: (-r["calls"], r["source"], r["target"]))
    inventory = set(files)
    if any(row[k] not in inventory for row in links for k in ("source", "target")):
        raise ValueError("Call graph refers to a file outside the inventory")

    overview = {"id": "O1", "kind": "overview", "files": files, "children": [], "links": links[:10]}
    parts = [{"files": [path]} for path in files]
    rounds = []
    parents = count(1)
    while True:
        leaf = not rounds
        jobs = []
        for group in _groups(parts, links, 6 if leaf else 3):
            jobs.append(
                {
                    "id": f"C{len(jobs) + 1}" if leaf else f"I{next(parents)}",
                    "kind": "component" if leaf else "integration",
                    "files": sorted(path for part in group for path in part["files"]),
                    "children": [] if leaf else [part["id"] for part in group],
                    "links": [],
                }
            )
        # A link is reviewed as soon as both endpoints belong to the same job.
        # Only links between separate groups need to move to the next level.
        owner = {path: job for job in jobs for path in job["files"]}
        crossing = []
        for link in links:
            caller = owner[link["source"]]
            if caller is owner[link["target"]]:
                caller["links"].append(link)
            else:
                crossing.append(link)
        rounds.append([overview, *jobs] if leaf else jobs)
        if len(jobs) == 1:
            return rounds
        parts, links = jobs, crossing


def comparison_steps(levels: list[list[dict]], paths: set[str]) -> list[dict]:
    """Follow both components up to their first shared integration."""
    steps = []
    for level in levels[1:]:
        for job in level:
            if paths.intersection(job["files"]):
                steps.append(job)
                if paths.issubset(job["files"]):
                    return steps
    raise ValueError("No integration covers the selected files")


def review_order(
    levels: list[list[dict]], examples: Sequence[dict] = (), *, version: int = SURVEY_SCHEDULE
) -> list[dict]:
    """Prioritize comparisons without changing who owns a file or call."""
    overview, *leaves = levels[0]
    if len(levels) == 1:
        return levels[0]

    nested = version >= 2
    anchors = [set(item["files"]) for item in examples]
    owner = {path: job["id"] for job in leaves for path in job["files"]}
    by_id = {job["id"]: job for level in levels for job in level}
    comparisons = {}
    targets = {}
    for index, files in enumerate(anchors):
        if len({owner[path] for path in files}) > 1:
            steps = comparison_steps(levels, files)
            comparisons[index] = steps
            targets.setdefault(steps[-1]["id"], []).append(index)

    def priority(paths):
        return next(
            (i for i, files in enumerate(anchors) if files.intersection(paths)), len(anchors)
        )

    def rank(job):
        matches = targets.get(job["id"], [])
        target = matches[0] if nested and matches else len(anchors)
        if version >= 4:
            # Only a requested comparison outranks the number of distinct pairs.
            return target, -len(job["links"])
        # Earlier schedules also favored links touching a selected file.
        endpoints = {link[key] for link in job["links"] for key in ("source", "target")}
        for index in matches:
            endpoints.update(anchors[index])
        if version == 3:
            return target, priority(endpoints), -len(job["links"])
        return priority(endpoints), target, -len(job["links"])

    # Repeated calls between the same files give the reader just one pair.
    # Stable sorting leaves the initial plan as the final tie-breaker.
    candidates = list(levels[1])
    if nested:
        candidates.extend(job for level in levels[2:] for job in level if job["id"] in targets)
    candidates.sort(key=rank)
    leaves.sort(key=lambda job: priority(job["files"]))
    remaining = {job["id"]: job for job in leaves}
    available = (job for job in leaves if job["id"] in remaining)
    advanced = set()
    preferred = deque(job["id"] for job in candidates if job["links"] or job["id"] in targets)
    order = [overview]

    def pending(key):
        job = by_id[key]
        if job["children"]:
            if key in advanced:
                return
            for child in job["children"]:
                yield from pending(child)
        elif key not in remaining:
            return
        yield job

    def schedule(jobs):
        for job in jobs:
            if job["children"]:
                advanced.add(job["id"])
            else:
                remaining.pop(job["id"])
            order.append(job)

    while remaining:
        slots = SURVEY_LIMIT - len(order) % SURVEY_LIMIT
        while preferred and preferred[0] in advanced:
            preferred.popleft()
        if preferred:
            # Start both sides of the first matching example before filling
            # in other prerequisites. A large comparison can span several windows.
            parent = preferred.popleft()
            matches = targets.get(parent)
            steps = comparisons[matches[0]] if matches else [by_id[parent]]
            for step in steps:
                schedule(pending(step["id"]))
            slots = -len(order) % SURVEY_LIMIT
            if version >= 3:
                # Fit whole groups before filling spare slots with leaves.
                # Schedules 3 and 4 only considered explicit comparisons here.
                for key in preferred if version >= 5 else targets:
                    if not slots:
                        break
                    group = list(islice(pending(key), slots + 1))
                    if len(group) <= slots:
                        schedule(group)
                        slots -= len(group)
        for job in islice(available, slots):
            order.append(remaining.pop(job["id"]))

    if version >= 4:
        # The last components can fill a window before their integrations run.
        # Keep their ranking across the boundary, even with no components left.
        for key in preferred:
            schedule(pending(key))
    order.extend(job for level in levels[1:] for job in level if job["id"] not in advanced)
    return order
