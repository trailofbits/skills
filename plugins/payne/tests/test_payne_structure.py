"""Exercise Payne's source selection and Trailmark boundary offline."""

import json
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
def test_broken_head_cannot_masquerade_as_an_unborn_branch(tmp_path, ref):
    (tmp_path / "label.py").write_text("pass")
    assert inventory(tmp_path)["revision"] == "unversioned"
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


def test_reject_empty_or_escaping_scope(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "alias").symlink_to(tmp_path / "src", target_is_directory=True)
    for scope in ["..", str(tmp_path), "alias", "src"]:
        with pytest.raises(ValueError):
            inventory(tmp_path, scope)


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
                "p": {"kind": "proxy"},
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
    assert result["unresolved_calls"] == 1
    assert result["diagnostics"][0]["file"] == "b.py"
    assert len(result["gaps"]) == 2
    validate_structure(selected, result)
    with pytest.raises(ValueError, match="fresh"):
        validate_structure(selected, dict(result, gaps=result["gaps"][1:]))
    # Unsupported documentation stays in the reader inventory but needs no parser.
    docs = dict(result, unsupported=["README.md"], diagnostics=[], gaps=[])
    validate_structure(selected, docs)
    with pytest.raises(ValueError, match="fresh"):
        validate_structure(selected, dict(docs, unsupported=["a.py"]))


@pytest.mark.parametrize(
    "outcome",
    [
        FileNotFoundError(),
        subprocess.TimeoutExpired("trailmark", 300),
        subprocess.CompletedProcess([], 1, stderr=b"No matching files"),
        subprocess.CompletedProcess([], 0, stdout=b"not JSON"),
        subprocess.CompletedProcess([], 0, stdout=b'{"nodes":{},"edges":[]}'),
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
