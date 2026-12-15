"""Bind an authored-file inventory and a single Trailmark graph to the same inputs."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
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

    revision = "unversioned"
    if any((parent / ".git").exists() for parent in (root, *root.parents)):
        git = ["git", "--literal-pathspecs", "-c", "core.fsmonitor=false", "-C", str(root)]
        revision = _revision(git)
        result = subprocess.run(
            [
                *git,
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                str(relative),
            ],
            capture_output=True,
        )
        if result.returncode:
            raise RuntimeError(f"Cannot inventory Git tree: {os.fsdecode(result.stderr).strip()}")
        paths = (root / os.fsdecode(name) for name in result.stdout.split(b"\0") if name)
    else:
        paths = directory.rglob("*")
    files = sorted(
        {
            path.relative_to(root).as_posix()
            for path in paths
            if not EXCLUDED.intersection(path.relative_to(root).parts[:-1])
            and path.is_file()
            and path.resolve() == path
        }
    )
    if not files:
        raise ValueError("No files in scope after excluding ignored and generated content")
    return {
        "revision": revision,
        "scope": relative.as_posix(),
        "files": files,
        "fingerprint": _fingerprint(root, files),
    }


def structure(root: Path, inventory: dict) -> dict:
    """Analyze a disposable copy so Trailmark sees exactly the inventoried files."""
    root = root.resolve()
    files = inventory["files"]
    with tempfile.TemporaryDirectory(prefix="payne-") as temporary:
        snapshot = Path(temporary).resolve()
        for name in files:
            source = root / name
            if Path(name).is_absolute() or source.resolve() != source or not source.is_file():
                raise ValueError(f"Source changed since inventory: {name}")
            (snapshot / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, snapshot / name)
        if _fingerprint(snapshot, files) != inventory["fingerprint"]:
            raise ValueError("Source changed since inventory. Start a fresh assessment.")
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
            return _summarize(json.loads(result.stdout), snapshot, set(files))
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
            or any(a == b or a not in files or b not in files for a, b in pairs)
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
        if edge["kind"] != "calls":
            continue
        calls += 1
        caller, callee = nodes[edge["source"]], nodes[edge["target"]]
        if callee["kind"] == "proxy":
            unresolved += 1
            continue
        source = relative(caller["location"]["file_path"])
        target = relative(callee["location"]["file_path"])
        if source != target:
            links[source, target] += 1
    return {
        "version": version,
        "languages": sorted(summary["languages"]),
        "nodes": len(nodes),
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
