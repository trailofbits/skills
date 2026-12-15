"""Exercise Payne's source selection and Trailmark boundary offline."""

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/payne/scripts"))
from structure import inventory, structure  # noqa: E402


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
    assert first["scope"] == "src"
    assert first["files"] == ["src/file.py", "src/new.py"]
    (root / "other.py").write_text("outside")
    assert inventory(root, "src") == first
    (source / "file.py").write_text("changed")
    assert inventory(root, "src")["fingerprint"] != first["fingerprint"]
    with pytest.raises(ValueError, match="changed"):
        structure(root, first)


def test_reject_empty_or_escaping_scope(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "alias").symlink_to(tmp_path / "src", target_is_directory=True)
    for scope in ["..", str(tmp_path), "alias", "src"]:
        with pytest.raises(ValueError):
            inventory(tmp_path, scope)


def test_one_graph_covers_exactly_the_selected_files(tmp_path):
    for name in ["a.py", "b.py", "README.md"]:
        (tmp_path / name).write_text("pass")
    selected = inventory(tmp_path)
    (tmp_path / "outside.py").write_text("pass")

    def graph(argv, cwd, **_):
        assert argv == ["trailmark", "analyze", "--language", "auto", str(cwd)]
        assert sorted(p.name for p in cwd.iterdir()) == selected["files"]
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
    assert result["gaps"]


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
