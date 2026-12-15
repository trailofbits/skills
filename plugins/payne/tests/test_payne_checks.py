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


@pytest.mark.parametrize(
    ("trace", "seen"),
    [
        ("test_cart.py:4: AssertionError", True),
        ("test_cart.py:4: in test_price\n    assert price() == 1\nE   assert 2 == 1", True),
        ("test_cart.py:4: in test_price\n    assert price() == 1\nE   ValueError: empty", False),
        ("test_cart.py:40: AssertionError", False),
        ("test_cart.py:4: in helper\n    assert price() == 1\nE   assert 2 == 1", False),
        ("other.py:4: AssertionError", False),
        ("test_cart.py::test_price PASSED", False),
        ("test_cart.py::test_price SKIPPED", False),
    ],
)
def test_assertion_requires_matching_traceback(trace, seen):
    tests = {
        "command": ["env", "LC_ALL=C", "python3", "-m", "pytest"],
        "status": "failed",
        "output": f"\x1b[31m{trace}\x1b[0m\nFAILED test_cart.py::test_price\n1 failed in 0.01s\n",
    }
    source = "test_cart.py:4"
    assert checks.assertion_seen(tests, source) is seen
    assert not checks.assertion_seen(dict(tests, status="passed"), source)
    assert not checks.assertion_seen(dict(tests, omitted_bytes=1), source)
    assert not checks.assertion_seen(dict(tests, command=["go", "test"]), source)
    assert not checks.assertion_seen(dict(tests, output=trace), source)


def test_issue_export(tmp_path):
    export = tmp_path / "issues.json"
    with patch.object(subprocess, "run", side_effect=AssertionError):
        export.write_text(json.dumps([ISSUE]))
        result = checks.issues(tmp_path, str(export))
        assert result["status"] == "complete"
        assert result["items"][0]["number"] == 11
        export.write_text("[]")
        assert checks.issues(tmp_path, str(export))["status"] == "complete"
        for invalid in (
            "bad json",
            "{}",
            "[{}]",
            json.dumps([ISSUE, ISSUE]),
            json.dumps([dict(ISSUE, closedByPullRequestsReferences=[None])]),
            json.dumps([dict(ISSUE, body=4)]),
        ):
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
    output = "1 failed in 0.04s" if code else "1 passed in 0.03s"

    def fake_run(argv, name):
        assert argv[:3] == ["docker", "run", "--rm"]
        assert "--network=none" in argv and "--pull=never" in argv
        assert argv[-4:] == ["--entrypoint", "pytest", "test-image", "-q"]
        mount = argv[argv.index("--mount") + 1]
        copied = Path(mount.split("src=")[1].split(",")[0]) / src.name
        assert copied.read_text() == "original"
        copied.write_text("changed")
        return code, output, 0

    with patch.object(checks, "_run", fake_run):
        result = checks.project_tests(tmp_path, [src.name], "test-image", ["pytest", "-q"])
    assert result["status"] == status and result["exit_code"] == code
    assert result["output"] == output
    assert bool(result["gaps"]) == (status == "unavailable")
    assert src.read_text() == "original"


GO = ["env", "GO111MODULE=off", "go", "test", "-v", "./..."]
UNIT = ["python3", "-m", "unittest", "discover"]
PASS = "--- PASS: TestLabel (0.01s)\nPASS\nok  \tlabel\t0.012s\n"
CACHED = PASS.replace("0.012s", "(cached)")
BUILD_FAILURE = "FAIL\tother [build failed]\n"
ERROR = (
    "ERROR: test_case (test_label.Label.test_case)\n"
    '  File "/project/test_label.py", line 3, in test_case\n'
    "ValueError: label\n\nRan 1 test in 0.002s\n\nFAILED (errors=1)\n"
)
ASSERTION = (
    ERROR.replace("ERROR:", "FAIL:")
    .replace("ValueError", "AssertionError")
    .replace("errors=1", "failures=1")
)
BEFORE_TEST = ASSERTION.replace("in test_case", "in setUp")
SKIP_SUMMARY = "Ran 1 test in 0.001s\n\nOK (skipped=1)\n"
CASE = "test_case (test_label.Label.test_case)"
SUBTEST_SKIP = f"{CASE} ... \n  {CASE} (i=2) ... skipped 'later'\n"
MULTIPLE_SKIPS = "Ran 2 tests in 0.001s\n\nOK (skipped=2)\n"


@pytest.mark.parametrize(
    "command,code,output",
    [
        (["true"], 0, ""),
        (["make", "check"], 0, "tests passed"),
        (["echo", "1 passed in 0.03s"], 0, "1 passed in 0.03s"),
        (["pytest"], 5, "no tests ran in 0.02s"),
        (["pytest"], 0, "2 skipped in 0.06s"),
        (["pytest"], 0, "1 xfailed in 0.01s"),
        (["pytest", "--color=yes"], 0, "\x1b[33m1 skipped\x1b[0m in 0.01s"),
        (["pytest", "--color=yes"], 0, "\x1b[0m"),
        (["pytest", "--collect-only"], 0, "2 tests collected in 0.01s"),
        (["pytest"], 1, "ERROR: could not collect tests"),
        (["pytest"], 1, "1 error in 0.01s"),
        (["pytest"], 0, "1 failed in 0.01s"),
        (UNIT, 0, "Ran 0 tests in 0.000s\n\nOK\n"),
        (UNIT, 5, "Ran 0 tests in 0.000s\n\nNO TESTS RAN\n"),
        (UNIT, 0, "Ran 2 tests in 0.001s\n\nOK (skipped=2)\n"),
        (UNIT, 0, "s\n" + SKIP_SUMMARY),
        (UNIT, 0, f"{CASE} ... skipped 'later'\n" + SKIP_SUMMARY),
        (UNIT, 0, SUBTEST_SKIP + SKIP_SUMMARY),
        (UNIT, 1, ERROR.replace("in test_case", "in setUp")),
        (UNIT, 1, ERROR.replace("in test_case", "in <module>")),
        (UNIT, 1, "Ran 1 test in 0.001s\n\nFAILED (failures=1)\n"),
        (UNIT, 1, BEFORE_TEST),
        (
            UNIT,
            1,
            BEFORE_TEST.replace("Ran 1 test", "Ran 2 tests").replace("=1)", "=1, skipped=1)"),
        ),
        (GO, 0, "ok  \tlabel\t0.003s [no tests to run]\n"),
        (GO, 0, "?   \tlabel\t[no test files]\n"),
        (GO, 0, "--- SKIP: TestLabel (0.01s)\nPASS\nok  \tlabel\t0.012s\n"),
        (GO, 0, CACHED),
        (GO, 0, CACHED + "ok  \tother\t0.005s [no tests to run]\n"),
        (GO, 1, BUILD_FAILURE),
        (GO, 1, CACHED + BUILD_FAILURE + "FAIL\n"),
        (GO, 0, PASS + BUILD_FAILURE),
    ],
)
def test_no_execution_evidence_is_a_gap(tmp_path, command, code, output):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(code, output, 0)):
        result = checks.project_tests(tmp_path, ["file"], "img", command)
    assert result["status"] == "inconclusive" and result["gaps"]
    assert result["exit_code"] == code and result["output"] == output


@pytest.mark.parametrize(
    "command,code,output",
    [
        (GO, 0, PASS),
        (GO, 0, CACHED + PASS.replace("label", "other")),
        (GO, 0, PASS + CACHED.replace("label", "other")),
        (GO, 1, "--- FAIL: TestLabel (0.01s)\nFAIL\nFAIL\tlabel\t0.021s\n"),
        (UNIT, 0, "Ran 2 tests in 0.001s\n\nOK (skipped=1)\n"),
        (UNIT, 0, "Ran 1 test in 0.001s\n\nOK (expected failures=1)\n"),
        (UNIT, 1, ASSERTION),
        (UNIT, 1, ASSERTION.replace("failures=1", "failures=1, skipped=1")),
        (UNIT, 0, ".ss\n" + "-" * 70 + "\n" + MULTIPLE_SKIPS),
        (UNIT, 0, "test_other (label.Other.test_other) ... ok\n" + SUBTEST_SKIP + MULTIPLE_SKIPS),
        (UNIT, 1, ASSERTION.replace("in test_case", "in tearDown") + "\nStdout:\nran\n"),
        (UNIT, 1, ERROR),
        (["python", "-m", "pytest"], 0, "=== 2 passed, 1 skipped in 0.03s ===\n"),
        (["pytest"], 1, "1 failed, 2 passed in 0.03s\n"),
        (["pytest"], 0, "1 xpassed in 0.02s"),
        (["pytest", "--color=yes"], 0, "\x1b[32m\x1b[1m1 passed\x1b[0m in 0.01s\x1b[0m\n"),
        (["pytest", "--color=yes"], 1, "\x1b[31m=== 1 failed\x1b[0m in 0.02s ===\x1b[0m"),
    ],
)
def test_executed_suites_supply_evidence(tmp_path, command, code, output):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(code, output, 0)):
        result = checks.project_tests(tmp_path, ["file"], "img", command)
    assert result["status"] == ("failed" if code else "passed")
    assert not result["gaps"]
    assert result["output"] == output and checks._valid_tests(result)


@pytest.mark.parametrize(
    "command,output",
    [
        (GO, PASS + BUILD_FAILURE + "FAIL\n"),
        (GO, BUILD_FAILURE.replace("build", "setup") + PASS + "FAIL\n"),
        (UNIT, BEFORE_TEST.replace("Ran 1 test", "Ran 2 tests")),
        (["pytest"], "1 passed, 1 error in 0.03s"),
    ],
)
def test_mixed_result_retains_execution_and_gap(tmp_path, command, output):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(1, output, 0)):
        result = checks.project_tests(tmp_path, ["file"], "img", command)
    assert result["status"] == "failed" and result["gaps"]
    assert checks._valid_tests(result)
    assert not checks._valid_tests(dict(result, gaps=[]))


def test_resume_preserves_old_inconclusive_build_evidence():
    record = {
        "command": GO,
        "image": "img",
        "exit_code": 1,
        "output": BUILD_FAILURE + "FAIL\n",
        "status": "inconclusive",
        "gaps": ["Test command exited 1. The retained output does not confirm a test ran."],
    }
    assert checks._valid_tests(record)
    assert not checks._valid_tests(dict(record, gaps=[]))
    assert not checks._valid_tests(dict(record, gaps=[" "]))
    assert not checks._valid_tests(dict(record, status="passed", gaps=[]))
    assert not checks._valid_tests(dict(record, output=PASS + BUILD_FAILURE))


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
    with patch.object(checks, "_run", return_value=(125, "bind source path does not exist", 0)):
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
    assert result["omitted_bytes"] == 20_003 - 16_384
    assert checks._valid_tests(result)


@pytest.mark.parametrize("code,extra", [(0, 0), (0, 1), (1, 8193)])
def test_log_limit_keeps_execution_and_reports_lost_evidence(tmp_path, code, extra):
    (tmp_path / "file").touch()
    prefix = BUILD_FAILURE if code else ""
    suffix = "\n" + PASS + ("FAIL\n" if code else "")
    transcript = prefix + "x" * (16_384 + extra - len(prefix + suffix)) + suffix
    proc = MagicMock()
    proc.stdout = io.BytesIO(transcript.encode())
    proc.wait.return_value = code
    with patch.object(subprocess, "Popen") as popen:
        popen.return_value.__enter__.return_value = proc
        result = checks.project_tests(tmp_path, ["file"], "img", GO)
    assert result["status"] == ("failed" if code else "passed")
    assert result["output"] == transcript[-16_384:]
    assert result["omitted_bytes"] == extra
    assert checks._valid_tests(result)
    assert bool(result["gaps"]) == bool(extra)
    if extra:
        assert str(extra) in result["gaps"][0]
        assert not checks._valid_tests(dict(result, gaps=[]))
        assert not checks._valid_tests(dict(result, omitted_bytes=0))
    del result["omitted_bytes"]
    assert not checks._valid_tests(result)


@pytest.mark.parametrize(
    "message",
    ["permission denied while trying to connect to the Docker API", "no space left on device"],
)
def test_runner_failure_is_an_evidence_gap(tmp_path, message):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(1, message, 0)):
        result = checks.project_tests(tmp_path, ["file"], "img", ["make"])
    assert result["status"] == "unavailable" and result["gaps"]
