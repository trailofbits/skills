"""Plan parallel component reviews and join them at their shared call boundaries."""

from collections import Counter
from collections.abc import Sequence
from itertools import count, islice

SURVEY_LIMIT = 9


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


def review_order(levels: list[list[dict]], examples: Sequence[dict] = ()) -> list[dict]:
    """Bring one useful join forward without changing who owns a file or call."""
    overview, *leaves = levels[0]
    if len(levels) == 1:
        return levels[0]

    # An example spanning two children merits comparison even if Trailmark
    # missed the call. Otherwise prefer pairs touching an example file.
    anchors = [set(item["files"]) for item in examples]
    owner = {path: job["id"] for job in leaves for path in job["files"]}

    def priority(paths):
        return next(
            (i for i, files in enumerate(anchors) if files.intersection(paths)), len(anchors)
        )

    def rank(job):
        endpoints = {link[key] for link in job["links"] for key in ("source", "target")}
        for files in anchors:
            if len({owner[p] for p in files} & set(job["children"])) > 1:
                endpoints.update(files)
        return priority(endpoints), -len(job["links"])

    # Repeated calls between the same files give the reader just one pair.
    # Stable sorting leaves the initial plan as the final tie-breaker.
    candidates = sorted(levels[1], key=rank)
    leaves.sort(key=lambda job: priority(job["files"]))
    remaining = {job["id"]: job for job in leaves}
    available = (job for job in leaves if job["id"] in remaining)
    preferred = (job for job in candidates if job["links"] or rank(job)[0] < len(anchors))
    advanced = set()
    order = [overview]
    while remaining:
        slots = SURVEY_LIMIT - len(order) % SURVEY_LIMIT
        if parent := next(preferred, None):
            # At most three children and one parent fit even in the first
            # window, which also pays for the overview.
            for child in parent["children"]:
                if child in remaining:
                    order.append(remaining.pop(child))
                    slots -= 1
            order.append(parent)
            advanced.add(parent["id"])
            slots -= 1
        for job in islice(available, slots):
            order.append(remaining.pop(job["id"]))

    order.extend(job for level in levels[1:] for job in level if job["id"] not in advanced)
    return order
