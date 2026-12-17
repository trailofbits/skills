"""Bind an authored-file inventory and a single Trailmark graph to the same inputs."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

EXCLUDED = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "__pycache__",
    "node_modules",
    "vendor",
    "third_party",
    "build",
    "dist",
    "target",
    "out",
    "generated",
    ".next",
    ".gradle",
}


def _fingerprint(root: Path, files: list[str]) -> str:
    digest = hashlib.sha256()
    for name in files:
        digest.update(os.fsencode(name) + b"\0")
        with (root / name).open("rb") as source:
            # Executable bits determine whether the test runner can launch a script.
            execute_bits = os.fstat(source.fileno()).st_mode & 0o111
            digest.update(bytes([execute_bits]))
            digest.update(hashlib.file_digest(source, "sha256").digest())
    return digest.hexdigest()


def _revision(git: list[str]) -> str:
    """Only a symbolic HEAD pointing to a missing branch can be unborn."""
    head = subprocess.run(
        [*git, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"], capture_output=True
    )
    if head.returncode == 0:
        return head.stdout.decode().strip()
    if head.returncode == 1 and not head.stderr:
        branch = subprocess.run([*git, "symbolic-ref", "--quiet", "HEAD"], capture_output=True)
        ref = os.fsdecode(branch.stdout).strip()
        if branch.returncode == 0 and ref.startswith("refs/heads/"):
            lookup = subprocess.run(
                [*git, "show-ref", "--verify", "--quiet", ref], capture_output=True
            )
            if lookup.returncode == 1 and not lookup.stderr:
                return "unborn"
    raise RuntimeError(
        "Cannot resolve Git HEAD to a commit. Check the repository before reviewing."
    )


def _unversioned_files(root: Path, directory: Path, omitted: set[str]) -> Iterator[Path]:
    """Skip excluded subtrees before scanning, and never treat a failed scan as empty."""
    pending = [directory]
    while pending:
        current = pending.pop()
        try:
            # A checkout can use either a .git directory or a gitfile. Stop
            # before listing it, including files its own ignore rules hide.
            if (current / ".git").exists():
                omitted.add(current.relative_to(root).as_posix())
                continue
            with os.scandir(current) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in EXCLUDED:
                            pending.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        yield Path(entry.path)
        except OSError as exc:
            raise RuntimeError(f"Cannot inventory {current}: {exc}") from exc


def _excluded_warning(line: str, prefix: Path) -> bool:
    # Git reports skipped directories relative to the worktree, even if
    # the user selected a project root below it.
    skipped = re.fullmatch(r"warning: could not open directory '(.+)/': .+", line)
    if not skipped:
        return False
    path = Path(skipped[1])
    return path.is_relative_to(prefix) and not EXCLUDED.isdisjoint(path.relative_to(prefix).parts)


def _nested_checkout(root: Path, directory: Path) -> Path | None:
    """Find the first checkout below the selected root, including gitfiles."""
    parent = Path()
    for part in directory.parts:
        parent /= part
        if (root / parent).is_symlink():
            break
        if (root / parent / ".git").exists():
            return parent
    return None


def _git_files(
    git: list[str], root: Path, relative: Path, prefix: Path, omitted: set[str]
) -> Iterator[Path]:
    result = subprocess.run(
        [
            *git,
            "ls-files",
            "-z",
            "-t",
            "--stage",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            str(relative),
        ],
        capture_output=True,
        env={**os.environ, "LC_ALL": "C"},
    )
    diagnostic = os.fsdecode(result.stderr).strip()
    # Git can exit successfully after skipping a directory.
    if result.returncode or any(
        not _excluded_warning(line, prefix) for line in diagnostic.splitlines()
    ):
        raise RuntimeError(f"Cannot inventory Git tree: {diagnostic or result.returncode}")
    boundaries: dict[Path, Path | None] = {}
    for record in result.stdout.split(b"\0"):
        if not record:
            continue
        # -t distinguishes untracked names (which can themselves contain tabs
        # or look like index metadata) from --stage's mode, object and stage.
        if record.startswith(b"? "):
            name = record[2:]
            nested = name.endswith(b"/")  # Git stops at an embedded repository.
        else:
            header, _, name = record.partition(b"\t")
            if not name:
                raise RuntimeError("Cannot inventory Git tree: invalid index entry")
            nested = header[2:].startswith(b"160000 ")  # Includes unpopulated gitlinks.
        path = root / os.fsdecode(name)
        relative_path = path.relative_to(root)
        directory = relative_path if nested else relative_path.parent
        # Git's own ignore rules can fold case. Our exclusions are exact.
        if EXCLUDED.intersection(directory.parts):
            continue
        # A checkout created after git add still has ordinary entries in the
        # parent index. Inspect the working tree once per listed directory.
        if directory not in boundaries:
            boundaries[directory] = _nested_checkout(root, directory)
        boundary = boundaries[directory]
        if boundary or nested:
            omitted.add((boundary or relative_path).as_posix())
            continue
        try:
            mode = path.lstat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            continue  # A tracked file may have been deleted in the working tree.
        if stat.S_ISREG(mode) and path.resolve() == path:
            yield path


def worktree_root(root: Path) -> Path | None:
    """Find the checkout containing a resolved project root, including Git worktrees."""
    return next((p for p in (root, *root.parents) if (p / ".git").exists()), None)


def inventory(root: Path, scope: str = ".") -> dict:
    """Include tracked and non-ignored local files. Hash contents even in a dirty tree."""
    root = root.resolve()
    relative = Path(scope)
    directory = root / relative
    if (
        relative.is_absolute()
        or ".." in relative.parts
        or EXCLUDED.intersection(relative.parts)
        or directory.resolve() != directory
        or not directory.is_dir()
    ):
        raise ValueError("Scope must be an existing, authored directory relative to the repository")

    # An explicit scope can start below a checkout the walker would have skipped.
    if nested := _nested_checkout(root, relative):
        raise ValueError(f"Review nested repository {nested} separately.")

    revision = "unversioned"
    omitted: set[str] = set()
    repo = worktree_root(root)
    if repo is not None:
        git = ["git", "--literal-pathspecs", "-c", "core.fsmonitor=false", "-C", str(root)]
        revision = _revision(git)
        paths = _git_files(git, root, relative, root.relative_to(repo), omitted)
    else:
        paths = _unversioned_files(root, directory, omitted)
    files = sorted({path.relative_to(root).as_posix() for path in paths})
    if not files:
        if omitted:
            raise ValueError(
                f"No files in scope. Review nested repository {min(omitted)} separately."
            )
        raise ValueError("No files in scope after excluding ignored and generated content")
    selected = {
        "revision": revision,
        "scope": relative.as_posix(),
        "files": files,
        "fingerprint": _fingerprint(root, files),
    }
    if omitted:
        selected["gaps"] = [f"Nested Git repository omitted — {path}" for path in sorted(omitted)]
    return selected


@contextmanager
def verified_snapshot(root: Path, inventory: dict) -> Iterator[Path]:
    """Check the bytes and execute bits each consumer will actually read."""
    root = root.resolve()
    files = inventory["files"]
    if not files:
        raise ValueError("Empty source inventory.")
    with tempfile.TemporaryDirectory(prefix="payne-") as temporary:
        snapshot = Path(temporary).resolve()
        for name in files:
            path = Path(name)
            if path.is_absolute() or ".." in path.parts or ".git" in path.parts:
                raise ValueError(f"Invalid source path {name!r}.")
            source = root / path
            if source.resolve() != source or not source.is_file():
                raise ValueError(f"Source changed since inventory: {name}")
            (snapshot / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, snapshot / path)
        if _fingerprint(snapshot, files) != inventory["fingerprint"]:
            raise ValueError("Source changed since inventory. Start a fresh assessment.")
        yield snapshot


def structure(root: Path, inventory: dict) -> dict:
    """Analyze a disposable copy so Trailmark sees exactly the inventoried files."""
    with verified_snapshot(root, inventory) as snapshot:
        try:
            result = subprocess.run(
                ["trailmark", "analyze", "--language", "auto", str(snapshot)],
                cwd=snapshot,
                capture_output=True,
                timeout=300,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("Install Trailmark with uv tool install trailmark") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Trailmark timed out after 300 seconds. Narrow the scope.") from exc
        if result.returncode:
            detail = os.fsdecode(result.stderr).strip().replace(str(snapshot), ".")
            raise RuntimeError(f"Trailmark exited {result.returncode}: {detail[-500:]}")
        try:
            graph = _summarize(json.loads(result.stdout), snapshot, set(inventory["files"]))
            # A fresh graph must satisfy the same contract as a restored one
            # before we issue a packet or write a checkpoint for readers.
            validate_structure(inventory, graph)
            return graph
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise RuntimeError(f"Invalid Trailmark graph: {exc}") from exc


def _gaps(missing: set[str], unsupported: set[str], diagnostics: list) -> list[str]:
    gaps = []
    if missing - unsupported:
        gaps.append(f"Additional files omitted by Trailmark: {len(missing - unsupported)}")
    if diagnostics:
        gaps.append(f"Trailmark parse diagnostics: {len(diagnostics)}")
    return gaps


def _validate_metadata(version: str, summary: dict) -> None:
    """Require the same graph metadata at collection and on reuse."""
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Missing Trailmark version")
    for key in ("languages", "dependencies"):
        if not isinstance(summary[key], list) or not all(isinstance(s, str) for s in summary[key]):
            raise ValueError(f"Expected a list of {key}")
    if not summary["languages"]:
        raise ValueError("Missing language data")


def validate_structure(inv: dict, graph: dict) -> None:
    """Reconcile the saved parser coverage with the inventory and gap list."""
    try:
        _validate_metadata(graph["version"], graph)
        files = set(inv["files"])
        parsed = set(graph["parsed"])
        missing = files - parsed
        unsupported = set(graph.get("unsupported", []))
        diagnostics = graph["diagnostics"]
        links = graph["module_links"]
        pairs = {(link["source"], link["target"]) for link in links}
        if (
            not isinstance(links, list)
            or type(graph["other_links"]) is not int
            or graph["other_links"] != 0
            or len(pairs) != len(links)
            or any(a == b or a not in parsed or b not in parsed for a, b in pairs)
            or any(type(row["calls"]) is not int or row["calls"] < 1 for row in links)
            or any(
                type(graph[key]) is not int or graph[key] < 0
                for key in ("nodes", "edges", "calls", "unresolved_calls")
            )
            or not graph["nodes"]
            or graph["edges"] < graph["calls"]
            or sum(row["calls"] for row in links) + graph["unresolved_calls"] > graph["calls"]
        ):
            raise ValueError("Inconsistent call pairs")
        if (
            not parsed
            or not parsed <= files
            or graph["parsed"] != sorted(parsed)
            or graph["missing"] != sorted(missing)
            or not unsupported <= missing
            or graph.get("unsupported", []) != sorted(unsupported)
            or not isinstance(diagnostics, list)
            or any(
                d["file"] not in files
                or type(d["line"]) is not int
                or not isinstance(d["message"], str)
                for d in diagnostics
            )
            or graph["gaps"] != _gaps(missing, unsupported, diagnostics)
        ):
            raise ValueError("Inconsistent parser coverage")
        # Older checkpoints have only a total. The report keeps that gap open.
        if "node_counts" in graph or "proxy_nodes" in graph:
            counts, proxies = graph["node_counts"], graph["proxy_nodes"]
            if (
                not isinstance(counts, dict)
                or not counts
                or not counts.keys() <= parsed
                or any(type(n) is not int or n <= 0 for n in counts.values())
                or type(proxies) is not int
                or proxies < 0
                or sum(counts.values()) + proxies != graph["nodes"]
                or (graph["unresolved_calls"] and not proxies)
                or any(a not in counts or b not in counts for a, b in pairs)
            ):
                raise ValueError("Inconsistent node sources")
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Invalid Trailmark evidence. Start a fresh assessment.") from exc


def _summarize(graph: dict, root: Path, files: set[str]) -> dict:
    def relative(path: str) -> str:
        name = Path(path).relative_to(root).as_posix()
        if name not in files:
            raise ValueError(f"Path outside inventory: {name}")
        return name

    nodes, edges = graph["nodes"], graph["edges"]
    version, summary = graph["trailmark_version"], graph["summary"]
    if not nodes or not isinstance(nodes, dict) or not isinstance(edges, list):
        raise ValueError("Expected a nonempty graph and version")
    _validate_metadata(version, summary)
    decisions = graph["source_policy"]["files"]
    parsed = {relative(f["path"]) for f in decisions if f["status"] == "inspected"}
    if not parsed:
        raise ValueError("No in-scope source files inspected")

    # An isolated node never appears in a call. Check each record before
    # reducing the graph to file counts and cross-file calls.
    sources = {}
    for key, node in nodes.items():
        if (
            not key
            or not isinstance(node, dict)
            or node.get("id", key) != key
            or not isinstance(node.get("kind"), str)
            or not node["kind"].strip()
        ):
            raise ValueError("Invalid Trailmark node")
        proxy = node["kind"] == "proxy"
        # Unresolved symbols can have a synthetic location at the graph root.
        path = node["location"]["file_path"]
        if proxy and path in (str(root), "<proxy>"):
            continue
        name = relative(path)
        if name not in parsed:
            raise ValueError(f"Node names a file Trailmark did not inspect: {name}")
        if not proxy:
            sources[key] = name
    if not sources:
        raise ValueError("No concrete nodes in inspected files")

    missing = files - parsed
    unsupported = missing & {
        relative(f["path"]) for f in decisions if f["reason"] == "unsupported_extension"
    }
    diagnostics = [
        {
            "file": relative(item["location"]["file_path"]),
            "line": item["location"]["start_line"],
            "message": item["message"],
        }
        for item in summary["parse_diagnostics"]
    ]
    links = Counter()
    calls = unresolved = 0
    for edge in edges:
        if (
            not isinstance(edge["kind"], str)
            or not edge["kind"].strip()
            or edge["source"] not in nodes
            or edge["target"] not in nodes
        ):
            raise ValueError("Invalid Trailmark edge")
        if edge["kind"] != "calls":
            continue
        calls += 1
        source = sources[edge["source"]]
        if edge["target"] not in sources:
            unresolved += 1
            continue
        target = sources[edge["target"]]
        if source != target:
            links[source, target] += 1
    return {
        "version": version,
        "languages": sorted(summary["languages"]),
        "nodes": len(nodes),
        "node_counts": dict(Counter(sources.values())),
        "proxy_nodes": len(nodes) - len(sources),
        "edges": len(edges),
        "calls": calls,
        "unresolved_calls": unresolved,
        "dependencies": sorted(filter(None, summary["dependencies"])),
        "module_links": [
            {"source": a, "target": b, "calls": count}
            for (a, b), count in sorted(links.items(), key=lambda pair: (-pair[1], pair[0]))
        ],
        "other_links": 0,
        "parsed": sorted(parsed),
        "missing": sorted(missing),
        "unsupported": sorted(unsupported),
        "diagnostics": diagnostics,
        "gaps": _gaps(missing, unsupported, diagnostics),
    }
