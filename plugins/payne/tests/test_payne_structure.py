"""Exercise Payne's source selection and Trailmark boundary offline."""

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/payne/scripts"))
from structure import inventory, structure, validate_structure  # noqa: E402


def test_scope_and_fingerprint(tmp_path):
    root = tmp_path.resolve()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".gitignore").write_text("ignored.py\n")
    (root / "other.py").write_text("pass")
    source = root / "src"
    source.mkdir()
    (source / "vendor").mkdir()
    (source / "vendor/dep.py").write_text("pass")
    (source / "link.py").symlink_to(root / "other.py")
    (source / "ignored.py").write_text("pass")
    (source / "file.py").write_text("pass")
    subprocess.run(["git", "add", "src/file.py"], cwd=root, check=True)
    (source / "new.py").write_text("pass")
    first = inventory(root, "./src/")
    assert first["revision"] == "unborn"
    assert first["scope"] == "src"
    assert first["files"] == ["src/file.py", "src/new.py"]
    (root / "other.py").write_text("outside")
    assert inventory(root, "src") == first
    (source / "file.py").write_text("changed")
    assert inventory(root, "src")["fingerprint"] != first["fingerprint"]
    with pytest.raises(ValueError, match="changed"):
        structure(root, first)


@pytest.mark.parametrize("ref", ["broken", "1" * 40])
def test_broken_head_cannot_masquerade_as_an_unborn_branch(tmp_path, ref, monkeypatch):
    (tmp_path / "label.py").write_text("pass")
    assert inventory(tmp_path)["revision"] == "unversioned"
    # This fixture corrupts a loose ref. A reftable has no branch file.
    monkeypatch.setenv("GIT_DEFAULT_REF_FORMAT", "files")
    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True)
    (tmp_path / ".git/refs/heads/main").write_text(ref + "\n")
    with pytest.raises(RuntimeError, match="HEAD"):
        inventory(tmp_path)


@pytest.mark.parametrize("execute_bit", [0o100, 0o010, 0o001])
def test_executable_mode_change_invalidates_inventory(tmp_path, execute_bit):
    script = tmp_path / "run.sh"
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o755)
    selected = inventory(tmp_path)
    script.chmod(0o755 & ~execute_bit)
    assert inventory(tmp_path)["fingerprint"] != selected["fingerprint"]
    with patch("structure.subprocess.run") as run, pytest.raises(ValueError, match="changed"):
        structure(tmp_path, selected)
    run.assert_not_called()


def test_reject_escaping_scope(tmp_path):
    root = tmp_path.resolve()
    source = root / "src"
    source.mkdir()
    (source / "label.py").write_text("pass")
    (root / "alias").symlink_to(source, target_is_directory=True)
    assert inventory(root, "src")["files"] == ["src/label.py"]
    for scope in ["..", str(source), "alias"]:
        with pytest.raises(ValueError, match="Scope must be .* relative to the repository"):
            inventory(root, scope)


def test_reject_empty_scope(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError, match="No files in scope"):
        inventory(tmp_path, "empty")


def test_unversioned_inventory_surfaces_directory_errors(tmp_path):
    root = tmp_path.resolve()
    (root / "visible.py").write_text("pass")
    nested = root / "src" / "other"
    nested.mkdir(parents=True)
    (nested / "label.py").write_text("pass")
    assert inventory(root)["files"] == ["src/other/label.py", "visible.py"]
    scan = os.scandir

    def denied(path):
        if Path(path) == nested:
            raise PermissionError("cannot list directory")
        return scan(path)

    with patch("os.scandir", side_effect=denied), pytest.raises(RuntimeError, match="src/other"):
        inventory(root)


def test_unversioned_inventory_prunes_exclusions_and_symlinks(tmp_path):
    root = tmp_path.resolve()
    (root / "main.py").write_text("pass")
    (root / "vendor").mkdir()
    (root / "vendor/ignored.py").write_text("pass")
    (root / "alias").symlink_to(root / "vendor", target_is_directory=True)
    (root / "link.py").symlink_to(root / "main.py")
    scan = os.scandir

    def only_root(path):
        assert Path(path) == root
        return scan(path)

    with patch("os.scandir", side_effect=only_root):
        assert inventory(root)["files"] == ["main.py"]


def test_unversioned_parent_omits_git_directories_and_gitfiles(tmp_path):
    root = tmp_path / "work"
    src = root / "src"
    src.mkdir(parents=True)
    (src / "visible.py").write_text("pass\n")
    for name in ("src/lib", "src/linked", "src/vendor", "other"):
        checkout = root / name
        args = ["git", "init", "-q"]
        if name == "src/linked":
            args.extend(["--separate-git-dir", str(tmp_path / "metadata")])
        subprocess.run([*args, str(checkout)], check=True)
        (checkout / "code").mkdir()
        (checkout / "code/main.py").write_text("pass\n")
        (checkout / ".gitignore").write_text("scratch.py\n")
        (checkout / "scratch.py").write_text("ignored = True\n")
    selected = inventory(root, "src")
    assert selected["revision"] == "unversioned"
    assert selected["files"] == ["src/visible.py"]
    assert selected["gaps"] == [
        "Nested Git repository omitted — src/lib",
        "Nested Git repository omitted — src/linked",
    ]
    for name in ("src/lib", "src/linked"):
        for scope in (name, f"{name}/code"):
            with pytest.raises(ValueError, match=name):
                inventory(root, scope)
        child = inventory(root / name)
        assert child["revision"] == "unborn"
        assert child["files"] == [".gitignore", "code/main.py"]


def test_git_warning_cannot_turn_an_incomplete_listing_into_success(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "visible.py").write_text("pass")
    excluded = b"warning: could not open directory 'src/vendor/': Permission denied\n"
    listing = subprocess.CompletedProcess(["git", "ls-files"], 0, b"? visible.py\0", excluded)
    with (
        patch("structure._revision", return_value="unborn"),
        patch("structure.subprocess.run", return_value=listing),
    ):
        assert inventory(tmp_path)["files"] == ["visible.py"]
        inner = tmp_path / "src" / "vendor"
        inner.mkdir(parents=True)
        (inner / "visible.py").write_text("pass")
        listing.stderr = b"warning: could not open directory 'src/vendor/lib/': Permission denied\n"
        assert inventory(tmp_path)["files"] == ["visible.py"]
        # With vendor as the project root, lib is an in-scope directory.
        with pytest.raises(RuntimeError, match="Cannot inventory Git tree"):
            inventory(inner)
        for warning in [
            b"warning: could not open directory 'src/': Permission denied\n",
            b"warning: could not open directory 'src/Vendor/': Permission denied\n",
            b"unexpected diagnostic\n",
        ]:
            listing.stderr = excluded + warning
            with pytest.raises(RuntimeError, match="Cannot inventory Git tree"):
                inventory(tmp_path)
        listing.stderr = excluded
        listing.returncode = 1
        with pytest.raises(RuntimeError, match="Cannot inventory Git tree"):
            inventory(tmp_path)


def test_git_preserves_literal_scope_and_case_of_authored_directories(tmp_path):
    root = tmp_path.resolve()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "config", "core.ignorecase", "true"], cwd=root, check=True)
    for name in ["src[p]/Build/label.py", "src[p]/vendor/dep.py", "srcp/other.py"]:
        (root / name).parent.mkdir(parents=True)
        (root / name).write_text("pass")
    # Git's ignore rules still apply. Payne's own directory names are exact.
    (root / ".gitignore").write_text("generated.py\n")
    (root / "src[p]/Generated.py").write_text("pass")
    subprocess.run(["git", "add", ":(literal)src[p]/vendor/dep.py"], cwd=root, check=True)
    assert inventory(root, "src[p]")["files"] == ["src[p]/Build/label.py"]


def test_git_reports_only_in_scope_nested_repositories(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").touch()
    # A working-tree directory can replace a tracked file without becoming a submodule.
    (src / "data").touch()
    git("add", "src/data")
    (src / "data").unlink()
    (src / "data").mkdir()
    (src / "data/row.py").touch()
    for name in ("src/library", "src/other", "src/vendor", "outside"):
        git("init", "-q", name)
        (tmp_path / name / "local.py").write_text("pass\n")
    # Git reports ordinary embedded repositories with a trailing slash and
    # tracked submodules as bare gitlinks, even with no checkout on disk.
    oid = git("hash-object", "src/library/local.py")
    for name in ("library", "unpopulated"):
        git("update-index", "--add", "--cacheinfo", f"160000,{oid},src/{name}")
    selected = inventory(tmp_path, "src")
    assert selected["files"] == ["src/app.py", "src/data/row.py"]
    assert len(selected["gaps"]) == 3
    for name in ("src/library", "src/other", "src/unpopulated"):
        assert any(name in gap for gap in selected["gaps"])
    assert inventory(src)["files"] == ["app.py", "data/row.py"]
    assert len(inventory(src)["gaps"]) == 3
    with pytest.raises(ValueError, match="src/other"):
        inventory(tmp_path, "src/other")
    assert inventory(src / "other")["files"] == ["local.py"]


@pytest.mark.parametrize("gitfile", [False, True])
def test_tracked_directory_becomes_its_own_checkout(tmp_path, gitfile):
    root = tmp_path / "project"
    nested = root / "src" / "library"
    (nested / "inner").mkdir(parents=True)
    (root / "src/main.py").write_text("pass\n")
    (nested / "inner/data.py").write_text("pass\n")
    (nested / "unit.py").touch()
    subprocess.run(["git", "init", "-q", root], check=True)
    subprocess.run(["git", "add", "src"], cwd=root, check=True)
    original = inventory(root, "src")
    assert len(original["files"]) == 3 and not original.get("gaps")
    options = ["--separate-git-dir", tmp_path / "metadata"] if gitfile else []
    subprocess.run(["git", "init", "-q", *options, nested], check=True)
    (nested / ".gitignore").write_text("inner/\n")
    (nested / "extra.py").touch()
    # The parent still tracks both original paths as files, not gitlinks.
    assert subprocess.check_output(["git", "ls-files", "src/library"], cwd=root).count(b"\n") == 2
    selected = inventory(root, "src")
    assert selected["files"] == ["src/main.py"]
    assert selected["gaps"] == ["Nested Git repository omitted — src/library"]
    assert inventory(root / "src")["gaps"] == ["Nested Git repository omitted — library"]
    assert inventory(nested)["files"] == [".gitignore", "extra.py", "unit.py"]
    with pytest.raises(ValueError, match="src/library"):
        inventory(root, "src/library/inner")


def test_git_distinguishes_index_headers_from_literal_filenames(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    tracked = "name\twith a tab.py"
    untracked = f"160000 {'a' * 40} 0\tlocal.py"
    for name in [tracked, untracked]:
        (tmp_path / name).touch()
    subprocess.run(["git", "add", tracked], cwd=tmp_path, check=True)
    selected = inventory(tmp_path)
    assert selected["files"] == sorted([tracked, untracked])
    assert not selected.get("gaps")


def test_one_graph_covers_exactly_the_selected_files(tmp_path):
    for name in ["a.py", "b.py", "README.md"]:
        (tmp_path / name).write_text("pass")
    (tmp_path / "a.py").chmod(0o750)
    selected = inventory(tmp_path)
    (tmp_path / "outside.py").write_text("pass")

    def graph(argv, cwd, **_):
        assert argv == ["trailmark", "analyze", "--language", "auto", str(cwd)]
        assert sorted(p.name for p in cwd.iterdir()) == selected["files"]
        assert (cwd / "a.py").stat().st_mode & 0o111 == 0o110
        a, b = ({"file_path": str(cwd / name), "start_line": 1} for name in ["a.py", "b.py"])
        payload = {
            "trailmark_version": "0.8.0",
            "summary": {
                "languages": ["python"],
                "dependencies": ["pathlib"],
                "parse_diagnostics": [{"location": b, "message": "Incomplete parse"}],
            },
            "source_policy": {
                "files": [
                    {"path": loc["file_path"], "status": "inspected", "reason": "selected"}
                    for loc in [a, b]
                ]
            },
            "nodes": {
                "a": {"kind": "function", "location": a},
                "b": {"kind": "function", "location": b},
                "p": {"kind": "proxy", "location": {"file_path": str(cwd)}},
            },
            "edges": [{"kind": "calls", "source": "a", "target": t} for t in ["b", "b", "p"]],
        }
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload))

    with patch("structure.subprocess.run", side_effect=graph) as run:
        result = structure(tmp_path, selected)
        run.assert_called_once()
    assert result["parsed"] == ["a.py", "b.py"]
    assert result["missing"] == ["README.md"]
    assert result["module_links"] == [{"source": "a.py", "target": "b.py", "calls": 2}]
    assert result["node_counts"] == {"a.py": 1, "b.py": 1}
    assert result["proxy_nodes"] == 1
    assert result["unresolved_calls"] == 1
    assert result["diagnostics"][0]["file"] == "b.py"
    assert len(result["gaps"]) == 2
    validate_structure(selected, result)
    # Preserve the total but leave one of the two call endpoints without a node.
    for name in ("a.py", "b.py"):
        with pytest.raises(ValueError, match="fresh"):
            validate_structure(selected, dict(result, node_counts={name: 2}))
    with pytest.raises(ValueError, match="fresh"):
        validate_structure(selected, dict(result, proxy_nodes=0, nodes=2))
    with pytest.raises(ValueError, match="fresh"):
        validate_structure(selected, dict(result, gaps=result["gaps"][1:]))
    # Unsupported documentation stays in the reader inventory but needs no parser.
    docs = dict(result, unsupported=["README.md"], diagnostics=[], gaps=[])
    validate_structure(selected, docs)
    # Keep the documentation unsupported so this edit leaves the gap list valid.
    with pytest.raises(ValueError, match="fresh"):
        validate_structure(selected, dict(docs, unsupported=["README.md", "a.py"]))


@pytest.mark.parametrize(
    "target,omitted", [("b.py", "a.py"), ("b.py", "b.py"), ("a.py", "a.py"), ("proxy", "a.py")]
)
def test_fresh_graph_requires_inspected_call_endpoints(tmp_path, target, omitted):
    for name in ("a.py", "b.py"):
        (tmp_path / name).write_text("pass\n")
    selected = inventory(tmp_path)

    def graph(argv, cwd, **_):
        files = [
            {"path": str(cwd / name), "status": "inspected", "reason": "selected"}
            for name in selected["files"]
        ]
        if omit:
            row = next(row for row in files if row["path"] == str(cwd / omitted))
            row.update(status="unparsed", reason="unsupported_extension")
        nodes = {
            name: {"kind": "function", "location": {"file_path": str(cwd / name)}}
            for name in selected["files"]
        }
        nodes["proxy"] = {"kind": "proxy", "location": {"file_path": "<proxy>"}}
        payload = {
            "trailmark_version": "0.8.0",
            "summary": {"languages": ["python"], "dependencies": [], "parse_diagnostics": []},
            "source_policy": {"files": files},
            "nodes": nodes,
            "edges": [{"kind": "calls", "source": "a.py", "target": target}],
        }
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload))

    with patch("structure.subprocess.run", side_effect=graph):
        omit = False
        assert structure(tmp_path, selected)["calls"] == 1
        omit = True
        with pytest.raises(RuntimeError, match="Invalid Trailmark graph"):
            structure(tmp_path, selected)


@pytest.mark.parametrize(
    "outcome",
    [
        FileNotFoundError(),
        subprocess.TimeoutExpired("trailmark", 300),
        subprocess.CompletedProcess([], 1, stderr=b"No matching files"),
        subprocess.CompletedProcess([], 0, stdout=b"not JSON"),
    ],
)
def test_unavailable_or_invalid_graph_is_not_success(tmp_path, outcome):
    (tmp_path / "test.py").write_text("pass")
    selected = inventory(tmp_path)
    with (
        patch("structure.subprocess.run", side_effect=[outcome]),
        pytest.raises(RuntimeError, match="Trailmark"),
    ):
        structure(tmp_path, selected)


@pytest.mark.parametrize(
    "problem",
    [
        "empty_graph",
        "null",
        "no-kind",
        "no-location",
        "bad-kind",
        "wrong-id",
        "wrong-file",
        "unparsed",
        "outside",
        "proxy-only",
        "dangling-edge",
        "isolated",
        "bad-proxy",
        "unparsed-proxy",
    ],
)
def test_validate_every_node_without_calls(tmp_path, problem):
    (tmp_path / "test.py").write_text("pass\n")
    (tmp_path / "doc.md").write_text("# Notes\n")
    selected = inventory(tmp_path)

    def graph(argv, cwd, **_):
        path = str(cwd / "test.py")
        location = {"file_path": path}
        node = {"kind": "module", "location": location}
        nodes = {"test": node}
        edges = []
        if broken:
            if problem == "empty_graph":
                nodes.clear()
            elif problem == "isolated":
                nodes["unused"] = None
            elif problem == "bad-proxy":
                nodes["unused"] = {"kind": "proxy"}
            elif problem == "unparsed-proxy":
                nodes["unused"] = {"kind": "proxy", "location": {"file_path": str(cwd / "doc.md")}}
            elif problem == "dangling-edge":
                edges.append({"kind": "contains", "source": "test", "target": "missing"})
            else:
                nodes["test"] = {
                    "null": None,
                    "no-kind": {"location": location},
                    "no-location": {"kind": "module"},
                    "bad-kind": dict(node, kind="  "),
                    "wrong-id": dict(node, id="another"),
                    "wrong-file": dict(node, location={"file_path": str(cwd / "absent.py")}),
                    "unparsed": dict(node, location={"file_path": str(cwd / "doc.md")}),
                    "outside": dict(node, location={"file_path": str(tmp_path / "test.py")}),
                    "proxy-only": dict(node, kind="proxy"),
                }[problem]
        files = [
            {"path": path, "status": "inspected", "reason": "selected"},
            {"path": str(cwd / "doc.md"), "status": "unparsed", "reason": "unsupported_extension"},
        ]
        payload = {
            "trailmark_version": "0.8.0",
            "summary": {"languages": ["python"], "dependencies": [], "parse_diagnostics": []},
            "source_policy": {"files": files},
            "nodes": nodes,
            "edges": edges,
        }
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload))

    with patch("structure.subprocess.run", side_effect=graph):
        broken = False
        assert structure(tmp_path, selected)["nodes"] == 1
        broken = True
        with pytest.raises(RuntimeError, match="Invalid Trailmark graph"):
            structure(tmp_path, selected)
