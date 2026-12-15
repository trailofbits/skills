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
            digest.update(hashlib.file_digest(source, "sha256").digest())
    return digest.hexdigest()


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
        head = subprocess.run(
            [*git, "rev-parse", "--verify", "--quiet", "HEAD"], capture_output=True
        )
        if head.returncode == 0:
            revision = head.stdout.decode().strip()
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
            shutil.copyfile(source, snapshot / name)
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
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Missing Trailmark version")
    for key in ("languages", "dependencies"):
        if not isinstance(summary[key], list) or not all(isinstance(s, str) for s in summary[key]):
            raise ValueError(f"Expected a list of {key}")
    if not summary["languages"]:
        raise ValueError("Missing language data")
    decisions = graph["source_policy"]["files"]
    parsed = {relative(f["path"]) for f in decisions if f["status"] == "inspected"}
    if not parsed:
        raise ValueError("No in-scope source files inspected")
    missing = files - parsed
    unsupported = {relative(f["path"]) for f in decisions if f["reason"] == "unsupported_extension"}
    diagnostics = [
        {
            "file": relative(item["location"]["file_path"]),
            "line": item["location"]["start_line"],
            "message": item["message"],
        }
        for item in summary["parse_diagnostics"]
    ]
    gaps = []
    if missing - unsupported:
        gaps.append(f"Additional files omitted by Trailmark: {len(missing - unsupported)}")
    if diagnostics:
        gaps.append(f"Trailmark parse diagnostics: {len(diagnostics)}")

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
            {"source": a, "target": b, "calls": count} for (a, b), count in links.most_common(100)
        ],
        "other_links": max(0, len(links) - 100),
        "parsed": sorted(parsed),
        "missing": sorted(missing),
        "diagnostics": diagnostics,
        "gaps": gaps,
    }
