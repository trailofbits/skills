"""Evidence checks run without network access or a Docker daemon."""

import importlib.util
import io
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

SCRIPT = Path(__file__).parents[1] / "skills/payne/scripts/checks.py"
spec = importlib.util.spec_from_file_location("payne_checks", SCRIPT)
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)

ISSUE = {"number": 11, "state": "OPEN", "title": "Clarify units"}


def test_issue_export(tmp_path):
    export = tmp_path / "issues.json"
    with patch.object(subprocess, "run", side_effect=AssertionError):
        export.write_text(json.dumps([ISSUE]))
        result = checks.issues(tmp_path, str(export))
        assert result["status"] == "complete"
        assert result["items"][0]["number"] == 11
        export.write_text("[]")
        assert checks.issues(tmp_path, str(export))["status"] == "complete"
        for invalid in ("bad json", "{}", "[{}]", json.dumps([ISSUE, ISSUE])):
            export.write_text(invalid)
            failure = checks.issues(tmp_path, str(export))
            assert failure["status"] == "unavailable" and failure["gaps"]


def test_github_query(tmp_path):
    pr = {"number": 17, "state": "MERGED"}
    links = {"nodes": [pr], "pageInfo": {"hasNextPage": False}}
    page = {
        "nodes": [dict(ISSUE, closedByPullRequestsReferences=links)],
        "pageInfo": {"hasNextPage": True},
    }
    with patch.object(subprocess, "run") as run:
        run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout="git@github.com:owner/name.git\n"),
            subprocess.CompletedProcess(
                [], 0, stdout=json.dumps({"data": {"repository": {"issues": page}}})
            ),
        ]
        result = checks.issues(tmp_path, "auto")
        argv = run.call_args.args[0]
        assert argv[:3] == ["gh", "api", "graphql"]
        assert "owner=owner" in argv and "name=name" in argv
        assert "mutation" not in str(argv)
        assert result["status"] == "partial" and result["gaps"]
        assert result["items"][0]["closedByPullRequestsReferences"] == [pr]


def test_no_github_origin_or_access(tmp_path):
    with patch.object(subprocess, "run") as run:
        run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout="https://elsewhere.test/org/repo"),
            subprocess.CompletedProcess([], 0, stdout="https://github.com/org/repo"),
            subprocess.CompletedProcess([], 1),
        ]
        assert checks.issues(tmp_path, "auto")["status"] == "unavailable"
        assert run.call_count == 1
        assert checks.issues(tmp_path, "auto")["status"] == "unavailable"


@pytest.mark.parametrize("code,status", [(0, "passed"), (1, "failed"), (125, "unavailable")])
def test_docker_isolation(tmp_path, code, status):
    src = tmp_path / "file.txt"
    src.write_text("original")

    def fake_run(argv, name):
        assert argv[:3] == ["docker", "run", "--rm"]
        assert "--network=none" in argv and "--pull=never" in argv
        assert argv[-4:] == ["--entrypoint", "make", "test-image", "check"]
        mount = argv[argv.index("--mount") + 1]
        copied = Path(mount.split("src=")[1].split(",")[0]) / src.name
        assert copied.read_text() == "original"
        copied.write_text("changed")
        return code, "log"

    with patch.object(checks, "_run", fake_run):
        result = checks.project_tests(tmp_path, [src.name], "test-image", ["make", "check"])
    assert result["status"] == status and result["exit_code"] == code
    assert result["output"] == "log"
    assert bool(result["gaps"]) == (status == "unavailable")
    assert src.read_text() == "original"


def test_bad_test_inputs(tmp_path):
    (tmp_path / "link").symlink_to(SCRIPT)
    with patch.object(checks, "_run", side_effect=AssertionError):
        for files in ([], ["link"], ["../file"], [str(SCRIPT)]):
            assert checks.project_tests(tmp_path, files, "img", ["make"])["gaps"]
        assert checks.project_tests(tmp_path, ["file"], "", ["make"])["gaps"]
        assert checks.project_tests(tmp_path, ["file"], "img", [])["gaps"]
        assert checks.project_tests(tmp_path, ["file"], "img", "make test")["gaps"]


def test_mount_diagnostic(tmp_path):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(125, "bind source path does not exist")):
        result = checks.project_tests(tmp_path, ["file"], "img", ["make"])
    assert result["status"] == "unavailable" and "TMPDIR" in result["gaps"][0]


def test_timeout_stops_container_and_bounds_logs(tmp_path):
    (tmp_path / "test.txt").touch()
    proc = MagicMock()
    proc.stdout = io.BytesIO(b"x" * 20_000 + b"out")
    proc.wait.side_effect = subprocess.TimeoutExpired("docker", 600)
    with patch.object(subprocess, "Popen") as popen, patch.object(subprocess, "run") as cleanup:
        popen.return_value.__enter__.return_value = proc
        result = checks.project_tests(tmp_path, ["test.txt"], "img", ["make"])
    proc.kill.assert_called_once()
    argv = popen.call_args.args[0]
    name = argv[argv.index("--name") + 1]
    assert cleanup.call_args.args[0] == ["docker", "rm", "--force", name]
    assert result["status"] == "timeout" and result["gaps"]
    assert result["output"].endswith("out") and len(result["output"]) == 16_384


@pytest.mark.parametrize(
    "message",
    ["permission denied while trying to connect to the Docker API", "no space left on device"],
)
def test_runner_failure_is_an_evidence_gap(tmp_path, message):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(1, message)):
        result = checks.project_tests(tmp_path, ["file"], "img", ["make"])
    assert result["status"] == "unavailable" and result["gaps"]
