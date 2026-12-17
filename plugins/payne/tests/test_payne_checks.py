"""Evidence checks run without network access or a Docker daemon."""

import io
import json
import os
import re
import shutil
import subprocess
import sys
from contextlib import contextmanager
from itertools import combinations_with_replacement, product
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

SCRIPT = Path(__file__).parents[1] / "skills/payne/scripts/checks.py"
sys.path.insert(0, str(SCRIPT.parent))
import behaviors  # noqa: E402
import checks  # noqa: E402
from structure import inventory  # noqa: E402

ISSUE = {"number": 11, "state": "OPEN", "title": "Clarify units"}


@pytest.mark.parametrize(
    ("trace", "seen"),
    [
        (
            "    def test_price():\n>       assert price() == 1\ntest_cart.py:4: AssertionError",
            True,
        ),
        ("test_cart.py:4: in test_price\n    assert price() == 1\nE   assert 2 == 1", True),
        ("test_cart.py:4: in test_price\n    assert price() == 1\nE   ValueError: empty", False),
        ("    def test_price():\ntest_cart.py:40: AssertionError", False),
        ("    def setUp(self):\ntest_cart.py:4: AssertionError", False),
        ("    def test_other():\ntest_cart.py:4: AssertionError", False),
        (
            "    def test_price():\n--- Captured stdout call ---\ntest_cart.py:4: AssertionError",
            False,
        ),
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
        "pytest_failures": [checks._failure_id("test_price", trace)],
        "output": (
            f"=== FAILURES ===\n___ test_price ___\n\x1b[31m{trace}\x1b[0m\n"
            "=== short test summary info ===\nFAILED test_cart.py::test_price\n1 failed in 0.01s\n"
        ),
    }
    source = "test_cart.py:4"
    assert bool(checks.assertion_failures(tests, source)) is seen
    assert bool(checks.assertion_failures(tests, "test_cart.py:004")) is seen
    assert bool(checks.assertion_failures(tests, "test_cart.py:0040")) is (
        "test_cart.py:40:" in trace
    )
    for suffix in ("", "0", "+4", " 4", "0_4", "0041", "9" * 5000):
        assert not checks.assertion_failures(tests, f"test_cart.py:{suffix}")
    assert not checks.assertion_failures(dict(tests, pytest_failures=[]), source)
    assert not checks.assertion_failures(
        dict(tests, pytest_failures=[checks._failure_id("test_other", trace)]), source
    )
    assert not checks.assertion_failures(dict(tests, status="passed"), source)
    assert not checks.assertion_failures(dict(tests, omitted_bytes=1), source)
    assert not checks.assertion_failures(dict(tests, command=["go", "test"]), source)
    assert not checks.assertion_failures(dict(tests, command=["pytest", "-pno:junitxml"]), source)
    assert not checks.assertion_failures(dict(tests, output=trace), source)
    other = tests["output"].replace("::test_price", "::test_other")
    assert not checks.assertion_failures(dict(tests, output=other), source)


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
            json.dumps(
                [dict(ISSUE, pull_request={"url": "https://api.github.com/repos/a/b/pulls/11"})]
            ),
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


@pytest.mark.parametrize(
    "origin",
    [
        "https://GitHub.com/First/Units.git",
        "https://GITHUB.COM:443/First/Units/",
        "git@GitHub.Com:First/Units.git",
        "ssh://git@github.com:22/First/Units.git",
        "ssh://git@GitHub.Com:22/First/Units.git",
    ],
)
def test_github_origin_selects_the_fetch_repository(tmp_path, origin):
    response = {"nodes": [ISSUE], "pageInfo": {"hasNextPage": False}}
    payload = json.dumps({"data": {"repository": {"issues": response}}})
    with patch.object(
        subprocess, "run", return_value=subprocess.CompletedProcess([], 0, payload)
    ) as run:
        result = checks.issues(tmp_path, "auto", origin)
    assert result["status"] == "complete"
    args = run.call_args.args[0]
    assert "owner=First" in args and "name=Units" in args
    similar = origin.lower().replace("github.com", "github.com.example")
    assert checks.github_repository(similar) is None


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
    output = PYTEST_BODY if code else "1 passed in 0.03s"

    def fake_run(argv, name):
        assert argv[:3] == ["docker", "run", "--rm"]
        assert "--network=none" in argv and "--pull=never" in argv
        module = name.replace("-", "_")
        assert argv[-7:-3] == ["--entrypoint", "pytest", "test-image", "-q"]
        assert argv[-3:] == ["-p", module, f"--junit-xml=.{name}.xml"]
        assert f"PYTHONPATH=/{name}:/image/library" in argv
        probe = next(arg for arg in argv if arg.endswith(f",dst=/{name},readonly"))
        folder = Path(probe.split("src=")[1].split(",")[0])
        assert (folder / f"{module}.py").read_bytes() == checks._PROBE.read_bytes()
        mount = argv[argv.index("--mount") + 1]
        copied = Path(mount.split("src=")[1].split(",")[0]) / src.name
        assert copied.read_text() == "original"
        copied.write_text("changed")
        assert not folder.is_relative_to(copied.parent)
        case = "test_total" if code else "test_file"
        failure = f"<failure>{PYTEST_TRACE}</failure>" if code else ""
        (copied.parent / f".{name}.xml").write_text(
            f'<testsuites><testsuite><testcase name="{case}">'
            f'<properties><property name="{module}" value="entered"/></properties>'
            f"{failure}</testcase></testsuite></testsuites>"
        )
        return code, output, 0

    with (
        patch.object(checks, "_image_pythonpath", return_value="/image/library"),
        patch.object(checks, "_run", fake_run),
    ):
        result = checks.project_tests(tmp_path, inventory(tmp_path), "test-image", ["pytest", "-q"])
    assert result["status"] == status and result["exit_code"] == code
    assert result["output"] == output
    assert bool(result["gaps"]) == (status == "unavailable")
    assert src.read_text() == "original"


@pytest.mark.parametrize("old", [None, "", "/vendor:/app/lib=1"])
def test_pytest_keeps_the_image_import_path(old):
    value = b"" if old is None else json.dumps(f"PYTHONPATH={old}").encode() + b"\n"
    with patch.object(subprocess, "run", return_value=MagicMock(stdout=value)) as inspect:
        flags = checks._pytest_env("local", "pytest", ["-q"], "/probe")
    argv = inspect.call_args.args[0]
    assert argv[:4] == ["docker", "image", "inspect", "--format"]
    assert "PYTHONPATH" in argv[4] and argv[5:] == ["--", "local"]
    suffix = f":{old}" if old is not None else ""
    assert flags == ["--env", f"PYTHONPATH=/probe{suffix}"]


GO = ["env", "GO111MODULE=off", "go", "test", "-v", "./..."]
UNIT = ["python3", "-m", "unittest", "discover"]
PASS = "\x16=== RUN   TestLabel\n\x16--- PASS: TestLabel (0.01s)\n\x16PASS\nok  \tlabel\t0.012s\n"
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
PYTEST_BODY = (
    "======= FAILURES =======\n"
    "___ Price.test_total ___\n"
    "test_price.py:5: in test_total\n    self.fail('price')\nE   AssertionError: price\n"
    "=== short test summary info ===\n"
    "FAILED test_price.py::Price::test_total - AssertionError: price\n"
    "1 failed in 0.04s\n"
)
PYTEST_SETUP = PYTEST_BODY.replace("in test_total", "in setUp")
PYTEST_TRACE = PYTEST_BODY.split("___ Price.test_total ___\n")[1].split("=== short")[0]


def test_pytest_xml_destination_is_outside_the_traceback():
    # Earlier pytest versions include this footer even in quiet mode.
    output = PYTEST_BODY.replace("=== short", "- generated xml file: /project/run.xml -\n=== short")
    failures = [checks._failure_id("test_total", PYTEST_TRACE)]
    assert [case for case, _ in checks._pytest_traces(output, failures)] == ["Price::test_total"]
    assert not list(checks._pytest_traces(output.replace("self.fail", "self.other"), failures))


def assert_replays_inconclusive(result):
    """Vary both what the runner prints and what survives in the retained tail."""
    assert result["status"] == "inconclusive" and result["gaps"]
    transcripts = {
        "go": (PASS, PASS.split("ok  \t")[0], PASS.replace("\x16", "")),
        "unittest": (f"{CASE} ... ok\n", ".\n" + "-" * 70 + "\n", ASSERTION),
        "pytest": ("1 passed in 0.03s\n", PYTEST_BODY),
    }
    output = result["output"]
    for transcript in transcripts[checks._runner(result["command"])]:
        padded = output + "x" * checks._LOG_LIMIT + "\n" + transcript
        for replay in (transcript + output, output + transcript, padded):
            raw = replay.encode()
            tail = raw[-checks._LOG_LIMIT :]
            omitted = result["omitted_bytes"] + len(raw) - len(tail)
            record = dict(result, output=tail.decode(errors="replace"), omitted_bytes=omitted)
            status, gaps = checks._outcome(record)
            assert status == "inconclusive" and gaps, record


def run_fixture(tmp_path, command, *, code, summary, entered=None, report=None):
    """Run the synthetic project in Payne's temporary copy, substituting only for Docker."""

    original = command.copy()
    capture = checks._run

    def run(argv, name):
        root = Path(argv[argv.index("--mount") + 1].split("src=")[1].split(",")[0])
        # Translate the second, read-only bind mount into a local search path.
        pythonpath = os.environ.get("PYTHONPATH", "")
        for arg in argv:
            if arg.endswith(f",dst=/{name},readonly"):
                probe = arg.split("src=")[1].split(",")[0]
                argv = [v.replace(f"PYTHONPATH=/{name}", f"PYTHONPATH={probe}") for v in argv]
                pythonpath = next(v.partition("=")[2] for v in argv if v.startswith("PYTHONPATH="))
        result = subprocess.run(
            [argv[argv.index("--entrypoint") + 1], *argv[argv.index("test-image") + 1 :]],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=dict(
                os.environ,
                PYTHONPATH=pythonpath,
                GOENV="off",
                GOFLAGS="",
                GOWORK="off",
                GOPROXY="off",
                GOTOOLCHAIN="local",
                PYTEST_ADDOPTS="",
                PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
            ),
            timeout=120 if checks._runner(command) == "go" else 15,
        )
        assert result.returncode == code and summary.encode() in result.stdout, result.stdout
        if entered is not None:
            assert (root / "entered").exists() == entered
        if report:
            assert (root / report).is_file()
        # Deliver the real byte stream through the same bounded reader as Docker.
        with patch.object(subprocess, "Popen") as popen:
            proc = popen.return_value.__enter__.return_value
            proc.stdout = io.BytesIO(result.stdout)
            proc.wait.return_value = result.returncode
            return capture(argv, name)

    with (
        patch.object(checks, "_image_pythonpath", return_value=None, create=True),
        patch.object(checks, "_run", run),
    ):
        result = checks.project_tests(tmp_path, inventory(tmp_path), "test-image", command)
    assert result["command"] == original == command and result["exit_code"] == code
    assert checks._valid_tests(result)
    assert not (tmp_path / "entered").exists()
    if entered is False:
        assert_replays_inconclusive(result)
    if result["status"] in {"passed", "failed"}:
        # Keep the real transcript and runner records, but change the
        # invocation to one that could not produce this evidence.
        option = {"go": "-list=.", "pytest": "-pno:junitxml", "unittest": "--help"}
        changed = dict(result, command=[*command, option[checks._runner(command)]])
        assert not checks._valid_tests(changed)
        assert checks._outcome(changed)[0] == "inconclusive"
    if result["status"] == "failed":
        # Preserve the runner evidence while a wrapper hides the exit status.
        zero = dict(result, exit_code=0)
        assert checks._outcome(zero)[0] == "inconclusive"
        assert not checks._valid_tests(dict(zero, status="passed", gaps=[]))
    return result


def quiet_pytest(*args):
    return [sys.executable, "-m", "pytest", "-q", *args]


def check_method(root, command, *, ran, failed=False):
    """Check one method against a body marker independent of the runner's summary."""
    verdict = "failed" if failed else "passed"
    summary = "FAILED (failures=1)" if failed else "OK"
    if "pytest" in command:
        summary = f"1 {verdict}"
    result = run_fixture(root, command, code=int(failed), summary=summary, entered=ran)
    assert result["status"] == (verdict if ran else "inconclusive")
    assert bool(result["gaps"]) == (not ran)
    if not ran:
        assert not checks._valid_tests(dict(result, status=verdict, gaps=[]))
    return result


needs_go = pytest.mark.skipif(
    not shutil.which("go"), reason="Needs Go for the offline runner fixture"
)
GO_ENTER = '    if err := os.WriteFile("entered", nil, 0600); err != nil { t.Fatal(err) }\n'
GO_SKIP = '    t.Skip("later")\n    os.WriteFile("entered", nil, 0600)\n'
GO_FRESH = ["go", "test", "-v", "-count=1"]
GO_OTHER = PASS.split("ok  \t")[0].replace("TestLabel", "TestOther")


def go_project(root, main, body=GO_ENTER, *, imports='"testing"; "fmt"; "os"', extra=""):
    """Keep the printed events and the test body independently selectable."""
    (root / "go.mod").write_text("module example.org/label\n\ngo 1.22\n")
    driver = "func TestMain(m *testing.M) {\n" + main + "}\n" if main else ""
    (root / "label_test.go").write_text(
        f"package label\nimport ({imports})\n{driver}{extra}"
        "func TestLabel(t *testing.T) {\n" + body + "}\n"
    )


@needs_go
@pytest.mark.parametrize("early", [True, False])
def test_go_main_printing_a_full_transcript_is_not_execution(tmp_path, early):
    go_project(
        tmp_path,
        f"  if {str(early).lower()} {{\n"
        '    fmt.Println("=== RUN   TestLabel")\n'
        '    fmt.Println("--- PASS: TestLabel (0.01s)")\n'
        '    fmt.Println("PASS")\n'
        "    return\n"
        "  }\n"
        "  os.Exit(m.Run())\n",
        '  if err := os.WriteFile("entered", nil, 0600); err != nil { t.Fatal(err) }\n',
    )
    command = [*GO_FRESH, "./..."]
    result = run_fixture(
        tmp_path, command, code=0, summary="--- PASS: TestLabel", entered=not early
    )
    assert result["status"] == ("inconclusive" if early else "passed")
    assert bool(result["gaps"]) == early
    if not early:
        assert result["go_logs"] == 1
        for bad in (0, -1, True):
            assert not checks._valid_tests(dict(result, go_logs=bad))
        assert not checks._valid_tests(dict(result, output=result["output"].replace("\x16", "")))


@needs_go
@pytest.mark.parametrize("printed", ["TestLabel", "TestOther"])
def test_go_printed_result_before_skips(tmp_path, printed):
    go_project(
        tmp_path,
        f'    fmt.Println("\\x16=== RUN   {printed}")\n'
        f'    fmt.Println("\\x16--- PASS: {printed} (0.01s)")\n'
        '    fmt.Println("\\x16=== NAME  ")\n'
        "    os.Exit(m.Run())\n",
        GO_SKIP,
    )
    command = [*GO_FRESH, "./..."]
    result = run_fixture(tmp_path, command, code=0, summary="--- SKIP: TestLabel", entered=False)
    assert result["go_logs"] == 1 and f"\x16--- PASS: {printed}" in result["output"]
    assert result["status"] == "inconclusive" and result["gaps"]
    assert not checks._valid_tests(dict(result, status="passed", gaps=[]))


@needs_go
@pytest.mark.parametrize("progress", ["", "before", "during"])
@pytest.mark.parametrize("outcome", ["skip", "pass", "fail"])
def test_go_framed_result_after_progress(tmp_path, progress, outcome):
    # A writer can leave a partial line before either framed event.
    # In the skip case an earlier printed pair must never replace the real result.
    replay = PASS.split("ok  \t")[0].replace("TestLabel", "TestEcho") if outcome == "skip" else ""
    go_project(
        tmp_path,
        f"    fmt.Print({json.dumps(replay)})\n"
        f'    if {str(progress == "before").lower()} {{ fmt.Print("step") }}\n'
        "    os.Exit(m.Run())\n",
        f'    if {str(progress == "during").lower()} {{ fmt.Print("step") }}\n'
        f"    if {str(outcome == 'skip').lower()} {{ t.SkipNow() }}\n"
        + GO_ENTER
        + f"    if {str(outcome == 'fail').lower()} {{ t.Fail() }}\n",
    )
    event = f"\x16--- {outcome.upper()}: TestLabel"
    command = [*GO_FRESH, "."]
    result = run_fixture(
        tmp_path, command, code=int(outcome == "fail"), summary=event, entered=outcome != "skip"
    )
    if progress:
        marker = "\x16=== RUN   TestLabel" if progress == "before" else event
        assert "step" + marker in result["output"]
    expected = {"skip": "inconclusive", "pass": "passed", "fail": "failed"}
    assert result["go_logs"] == 1 and result["status"] == expected[outcome]
    if outcome == "skip":
        assert not checks._valid_tests(dict(result, status="passed", gaps=[]))
    else:
        # Ordinary output that looks like a result lacks the framing byte.
        plain = result["output"].replace(event, event[1:])
        assert checks._outcome(dict(result, output=plain))[0] == "inconclusive"


@needs_go
@pytest.mark.parametrize("separator", ["? other [no test files]", "ok other (cached)", ""])
def test_go_untimed_output_cannot_erase_a_skip(tmp_path, separator):
    go_project(
        tmp_path,
        "    code := m.Run()\n"
        f"    fmt.Println({json.dumps(separator)})\n"
        f"    fmt.Print({json.dumps(GO_OTHER)})\n"
        "    os.Exit(code)\n",
        GO_SKIP,
    )
    result = run_fixture(tmp_path, [*GO_FRESH, "."], code=0, summary=GO_OTHER, entered=False)
    assert result["go_logs"] == 1 and "--- SKIP: TestLabel" in result["output"]
    assert not checks._valid_tests(dict(result, status="passed", gaps=[]))


@needs_go
@pytest.mark.parametrize("suppress", [True, False])
def test_go_case_failure_outweighs_a_successful_exit(tmp_path, suppress):
    go_project(
        tmp_path,
        "    code := m.Run()\n"
        f"    if {str(suppress).lower()} {{ os.Exit(0) }}\n"
        "    os.Exit(code)\n",
        GO_ENTER + '    t.Fatal("expected no space left on device")\n',
        imports='"testing"; "os"',
        extra="func TestFirst(t *testing.T) {}\n",
    )
    command = [*GO_FRESH, "."]
    result = run_fixture(
        tmp_path, command, code=int(not suppress), summary="\x16--- FAIL: TestLabel", entered=True
    )
    assert result["go_logs"] == 1 and "--- PASS: TestFirst" in result["output"]
    if suppress:
        assert re.search(r"^ok\s+example.org/label\s+", result["output"], re.M)
        assert result["status"] == "inconclusive" and result["gaps"]
        assert not checks._valid_tests(dict(result, status="passed", gaps=[]))
    else:
        assert result["status"] == "failed" and not result["gaps"]
        assert checks._outcome(dict(result, output="no space left on device"))[0] == "inconclusive"


@pytest.mark.parametrize(
    "event", ["--- FAIL: TestLabel (0.00s)", "    --- FAIL: TestLabel/sub (0.00s)", "FAIL"]
)
def test_go_failure_survives_other_package_results(event):
    other = PASS.replace("label", "other")
    suppressed = PASS.replace("\x16--- PASS: TestLabel (0.01s)", f"\x16{event}")
    failed = other.replace("PASS", "FAIL").replace("ok  ", "\x16FAIL")
    assert checks._go_result(1, failed + PASS, 2) == (True, [])
    for code, package in enumerate((other, failed)):
        for output in (suppressed + package, package + suppressed):
            ran, gaps = checks._go_result(code, output, 2)
            assert not ran and gaps


@needs_go
def test_go_truncated_replay_cannot_erase_a_skip(tmp_path):
    go_project(
        tmp_path,
        "    code := m.Run()\n"
        '    fmt.Println(strings.Repeat("x", 16384))\n'
        f"    fmt.Print({json.dumps(GO_OTHER)})\n"
        "    os.Exit(code)\n",
        GO_SKIP,
        imports='"testing"; "fmt"; "os"; "strings"',
    )
    result = run_fixture(tmp_path, [*GO_FRESH, "."], code=0, summary="--- SKIP:", entered=False)
    assert result["go_logs"] == 1 and result["omitted_bytes"] > 0
    assert "--- SKIP:" not in result["output"] and GO_OTHER in result["output"]
    assert not checks._valid_tests(dict(result, status="passed"))


@needs_go
@pytest.mark.parametrize("replay", [False, True])
def test_go_empty_selection_cannot_supply_another_package_log(tmp_path, replay):
    go_project(
        tmp_path,
        f"    if {str(replay).lower()} {{ fmt.Print({json.dumps(PASS)}) }}\n    os.Exit(m.Run())\n",
    )
    selector = "^Absent$" if replay else "^TestLabel$"
    command = [*GO_FRESH, "-run", selector, "."]
    result = run_fixture(
        tmp_path, command, code=0, summary="--- PASS: TestLabel", entered=not replay
    )
    assert result["go_logs"] == 1
    assert ("[no tests to run]" in result["output"]) == replay
    assert result["status"] == ("inconclusive" if replay else "passed")
    assert bool(result["gaps"]) == replay


@needs_go
@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ([], "completed"),
        (["-run=^Absent$"], "empty"),
        (["-cover", "-run=^Absent$"], "empty"),
        (["-bench=^Absent$", "-run=^Absent$"], "unsupported"),
        (["GOFLAGS=-bench=^Absent$", "-run=^Absent$"], "unsupported"),
        (["-short", "-v=false"], "unsupported"),
    ],
)
def test_go_local_directory_replay(tmp_path, options, expected):
    # With no package argument, Go can omit the summary's [no tests to run]
    # suffix. TestMain prints the same events after every selection.
    events = PASS.split("ok  \t")[0]
    go_project(
        tmp_path,
        f"    code := m.Run()\n    fmt.Print({json.dumps(events)})\n    os.Exit(code)\n",
        '    if testing.Short() { t.Skip("later") }\n' + GO_ENTER,
    )
    command = GO_FRESH.copy()
    if options and options[0].startswith("GOFLAGS="):
        command = ["env", options[0], *command, *options[1:]]
    else:
        command.extend(options)
    completed = expected == "completed"
    result = run_fixture(tmp_path, command, code=0, summary=events, entered=completed)
    assert result["status"] == ("passed" if completed else "inconclusive")
    if expected == "empty":
        assert "testing: warning: no tests to run" in result["output"]
        assert result["go_logs"] == 1
    if not completed:
        assert not checks._valid_tests(dict(result, status="passed", gaps=[], go_logs=1))


@needs_go
@pytest.mark.parametrize("options", [["-v", "-ldflags", "-v"], ["-ldflags", "-v", "-v"]])
def test_go_linker_verbosity_reaches_the_linker(tmp_path, options):
    # The linker accepts -v but rejects -v=test2json before the test can run.
    go_project(
        tmp_path,
        "",
        imports='"testing"; "os"',
    )
    command = ["go", "test", *options]
    result = run_fixture(tmp_path, command, code=0, summary="\x16--- PASS: TestLabel", entered=True)
    assert result["go_logs"] == 1 and result["status"] == "passed"


@pytest.mark.parametrize(
    "options",
    [
        ["-v", "-ldflags", "-v"],
        ["-ldflags", "-s -w", "-v"],
        ["-run", "-v", "-test.v=true", "."],
        ["-short", "-v", "./...", "-skip", "-test.v"],
        ["-race", "-v=true", "-gcflags", "-v=true"],
        ["-cover", "-v", "-tags=-v", "-count", "1"],
        ["-failfast", "-v", "-test.run", "-v=test2json"],
        ["-n=false", "-v"],
        ["-v", "--c=0"],
    ],
)
def test_go_probe_preserves_option_values(options):
    command = ["env", "GOFLAGS=-count=1", "go", "test", *options]
    original = command.copy()
    args = checks._go_command(command, "fresh.log")
    assert command == original
    assert args[: len(command)] == original
    assert args[len(command) :] == ["-args", "-test.v=test2json", "-test.testlogfile=fresh.log"]


@pytest.mark.parametrize(
    "options",
    [
        ["-ldflags", "-v"],
        ["--ldflags", "-v"],
        ["-run", "-v"],
        ["-skip", "-test.v"],
        ["-test.run", "-v=true"],
        ["-ldflags", "-v", "-tags", "-v"],
        ["-custom", "-v"],
        ["-v", "--args", "-v"],
        ["-v", "-n"],
        ["-v", "--n"],
        ["-v", "-n=1"],
        ["-v", "-n=true"],
        ["-v", "-n=TRUE"],
        ["-v", "--c"],
        ["-v", "-c=true"],
        ["-v", "--c=1"],
        ["-v", "--h"],
    ],
)
def test_go_probe_requires_verbose_execution(tmp_path, options):
    (tmp_path / "label_test.go").touch()
    command = ["go", "test", *options]
    with patch.object(checks, "_run", return_value=(0, PASS, 0)) as run:
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", command)
    argv = run.call_args.args[0]
    assert argv[argv.index("img") + 1 :] == command[1:]
    assert "go_logs" not in result and result["status"] == "inconclusive"
    assert checks._valid_tests(result)
    claimed = dict(result, go_logs=1, status="passed", gaps=[])
    assert not checks._valid_tests(claimed)
    claimed.pop("invocation_sha256")
    assert not checks._valid_tests(claimed)


@pytest.mark.parametrize(
    "option",
    [
        "-json",
        "-c",
        "-args",
        "--",
        "-test.testlogfile=user.log",
        "-bench=.",
        "--test.bench=.",
        "-v=0",
        "-test.v=false",
    ],
)
def test_go_preserves_user_output_and_test_arguments(tmp_path, option):
    (tmp_path / "label_test.go").touch()
    command = [*GO, option]
    with patch.object(checks, "_run", return_value=(0, PASS, 0)) as run:
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", command)
    args = run.call_args.args[0]
    assert args[args.index("img") + 1 :] == command[1:]
    assert result["status"] == "inconclusive" and checks._valid_tests(result)
    assert result["gaps"] == ["Go results lack matching test runner logs from this run."]
    assert not checks._valid_tests(dict(result, go_logs=0))


def test_go_empty_warning_belongs_to_the_timed_package():
    warning = "testing: warning: no tests to run\n"
    empty = warning + "? other [no test files]\n" + PASS
    assert not checks._go_result(0, empty, 1)[0]
    other = PASS.replace("label", "second")
    for output in (empty + other, other + empty):
        assert checks._go_result(0, output, 2) == (True, [])


def test_go_needs_fresh_logs_and_matching_events(tmp_path):
    files = ["label_test.go", "value_test.go", "sub/id_test.go"]
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub/run.log").write_bytes(b"# test log\n")
    log = tmp_path / "run.log"
    log.symlink_to(tmp_path / "sub/run.log")
    assert checks._go_logs(tmp_path, files, "run.log") == 1
    log.unlink()
    log.write_bytes(b"unrelated\n")
    assert checks._go_logs(tmp_path, files, "run.log") == 1
    log.write_bytes(b"# test log\nopen example\n")
    assert checks._go_logs(tmp_path, files, "run.log") == 2
    both = PASS + PASS.replace("label", "sub")
    assert checks._go_result(0, both, 2) == (True, [])
    for output, logs in ((both, 1), (PASS, 2)):
        ran, gaps = checks._go_result(0, output, logs)
        assert not ran and any("matching test runner logs" in gap for gap in gaps)
    skipped = PASS.replace("--- PASS", "--- SKIP").replace("label", "sub")
    assert not checks._go_result(0, PASS + skipped, 1)[0]
    for output in (PASS + skipped, skipped + PASS):
        assert checks._go_result(0, output, 2) == (True, [])
    assert not checks._go_result(0, PASS.replace("TestLabel", "TestOther", 1), 1)[0]


@pytest.mark.parametrize("coverage", ["", " coverage: 0.0% of statements"])
def test_go_empty_package_log_is_accounted_for_exactly_once(coverage):
    empty = f"\x16PASS\nok  \tother\t0.012s{coverage} [no tests to run]\n"
    events = PASS.split("ok  \t")[0]
    for combined in (events + empty, PASS + empty, empty + PASS):
        assert not checks._go_result(0, combined, 1)[0]
    assert checks._go_result(0, PASS + empty, 2) == (True, [])


@pytest.mark.parametrize("early", [True, False])
def test_pytest_failure_during_collection_needs_a_runner_record(tmp_path, early):
    (tmp_path / "test_price.py").write_text(
        "import os\nfrom pathlib import Path\n"
        f"if {early}:\n"
        f"    print({PYTEST_BODY!r}, flush=True)\n"
        "    os._exit(1)\n"
        "def test_total():\n"
        "    Path('entered').touch()\n"
        "    assert 1 == 2\n"
    )
    command = quiet_pytest("-s", "--tb=short")

    result = run_fixture(tmp_path, command, code=1, summary="1 failed", entered=not early)
    assert result["status"] == ("inconclusive" if early else "failed")
    assert bool(result["gaps"]) == early
    if not early:
        assert checks.assertion_failures(result, "test_price.py:8")
        stale = dict(result, output=result["output"].replace("assert 1 == 2", "assert 3 == 4"))
        assert not checks.assertion_failures(stale, "test_price.py:8")
        assert not checks._valid_tests(stale)
        for bad in ([], ["0" * 64], [True], "not a list"):
            assert not checks._valid_tests(dict(result, pytest_failures=bad))
        del result["pytest_failures"]
        assert not checks._valid_tests(result)


@pytest.mark.parametrize("method", ["testPrice", "test", "test_price", "checkPrice"])
def test_pytest_short_trace_uses_the_collected_name(tmp_path, method):
    if method == "checkPrice":
        (tmp_path / "pytest.ini").write_text("[pytest]\npython_functions = check*\n")
    case = method == "testPrice"
    indent = "    " if case else ""
    (tmp_path / "test_price.py").write_text(
        "from pathlib import Path\nfrom unittest import TestCase\n"
        + ("class Price(TestCase):\n" if case else "\n")
        + f"{indent}def {method}({'self' if case else ''}):\n"
        f"{indent}    Path('entered').touch()\n"
        f"{indent}    assert 1 == 2\n"
    )
    command = quiet_pytest("--tb=short")
    result = run_fixture(tmp_path, command, code=1, summary="1 failed", entered=True)
    assert result["status"] == "failed" and not result["gaps"]
    assert checks.assertion_failures(result, "test_price.py:6")
    assert not checks.assertion_failures(result, "test_price.py:5")
    assert not checks.assertion_failures(result, "other.py:6")


@pytest.mark.parametrize("style", ["short", "long"])
@pytest.mark.parametrize("selection", ["both", "two", "three"])
def test_parameterized_failure_only_identifies_its_case(tmp_path, style, selection):
    (tmp_path / "test_convert.py").write_text(
        "import pytest\n"
        '@pytest.mark.parametrize("miles,yards", [(2, 3520), (3, 123)], ids=["two", "three"])\n'
        "def test_distance(miles, yards):\n"
        "    assert miles * 1760 == yards\n"
    )
    command = quiet_pytest(f"--tb={style}")
    if selection != "both":
        command.append(f"test_convert.py::test_distance[{selection}]")
    failed = selection != "two"
    result = run_fixture(
        tmp_path, command, code=int(failed), summary="1 failed" if failed else "1 passed"
    )
    assert result["status"] == ("failed" if failed else "passed")
    assert result["pytest_observed_passes"] == int(selection != "three")
    assert len(result["pytest_failures"]) == int(failed)
    if failed:
        assert "FAILED test_convert.py::test_distance[three]" in result["output"]
    # The comparison cites the two-mile input. Both cases use this line,
    # even if the command ran only the three-mile case.
    row = dict(
        id="B1", test_source="test_convert.py:4", test_current="pass", test_alternative="fail"
    )
    evidence = behaviors.test_evidence(result, row, tmp_path)
    assert evidence["execution"] == "unconfirmed"
    assert evidence["failed_cases"] == (["test_convert.py::test_distance[three]"] if failed else [])


@pytest.mark.parametrize("style", ["short", "long"])
@pytest.mark.parametrize("kind", ["helper", "external", "loop", "direct"])
@pytest.mark.parametrize("alone", [False, True])
def test_assertion_attribution_requires_a_single_input(tmp_path, style, kind, alone):
    helper = "def check(miles, expected):\n    assert miles * 1760 == expected\n"
    tests = "def test_two():\n    check(2, 3520)\ndef test_three():\n    check(3, 123)\n"
    source = "test_units.py:002"
    if kind == "helper":
        tests = helper + tests
    elif kind == "external":
        (tmp_path / "units.py").write_text(helper)
        tests = "from units import check\n" + tests
        source = "units.py:002"
    elif kind == "loop":
        tests = (
            "def test_two():\n    assert True\n"
            "def test_three():\n"
            "    for miles, expected in [(2, 3520), (3, 123)]:\n"
            "        assert miles * 1760 == expected\n"
        )
        source = "test_units.py:5"
    else:
        tests = "def test_two():\n    assert True\ndef test_three():\n    assert 3 * 1760 == 123\n"
        source = "test_units.py:4"
    (tmp_path / "test_units.py").write_text(tests)
    node = "test_units.py::test_three"
    cmd = quiet_pytest(f"--tb={style}")
    if alone:
        cmd.append(node)
    run = run_fixture(tmp_path, cmd, code=1, summary="1 failed")
    assert run["status"] == "failed" and not run["gaps"]
    assert run["pytest_observed_passes"] == int(not alone)
    comparison = dict(id="B1", test_source=source, test_current="pass", test_alternative="fail")
    observation = behaviors.test_evidence(run, comparison, tmp_path)
    assert observation["failed_cases"] == [node]
    assert observation["execution"] == ("failed" if kind == "direct" else "unconfirmed")


@pytest.mark.parametrize("style", ["short", "long"])
@pytest.mark.parametrize(
    "body,expected",
    [
        ("assert True; raise AssertionError('later')", "unconfirmed"),
        ("raise AssertionError('earlier'); assert True", "unconfirmed"),
        ("assert False; raise AssertionError('later')", "unconfirmed"),
        ("assert False  # only this assertion can fail", "failed"),
        ("assert 'a;b' == 'ab'", "failed"),
    ],
    ids=["later", "earlier", "first", "direct", "literal"],
)
def test_assertion_attribution_on_a_shared_statement_line(tmp_path, style, body, expected):
    (tmp_path / "test_units.py").write_text(f"def test_units():\n    {body}\n")
    command = quiet_pytest("--color=yes", f"--tb={style}")
    run = run_fixture(tmp_path, command, code=1, summary="1 failed")
    assert run["status"] == "failed" and len(run["pytest_failures"]) == 1
    row = dict(
        id="B1", test_source="test_units.py:02", test_current="pass", test_alternative="fail"
    )
    observation = behaviors.test_evidence(run, row, tmp_path)
    assert observation["execution"] == expected


@pytest.mark.parametrize("helper", ["test_helper", "helper"])
def test_pytest_short_trace_matches_the_assertion_in_a_called_helper(tmp_path, helper):
    (tmp_path / "test_price.py").write_text(
        "from pathlib import Path\n"
        "def test_total():\n"
        "    Path('entered').touch()\n"
        f"    {helper}(2)\n"
        f"def {helper}(value):\n"
        "    assert value == 1\n"
    )
    command = quiet_pytest("--tb=short", "test_price.py::test_total")
    result = run_fixture(tmp_path, command, code=1, summary="1 failed", entered=True)
    assert result["status"] == "failed" and not result["gaps"]
    assert checks.assertion_failures(result, "test_price.py:6")
    assert not checks.assertion_failures(result, "test_price.py:4")


@pytest.mark.parametrize("style", ["short", "long"])
@pytest.mark.parametrize("rewrite", [False, True])
def test_pytest_assertion_in_another_module(tmp_path, style, rewrite):
    if rewrite:
        (tmp_path / "conftest.py").write_text(
            'import pytest\npytest.register_assert_rewrite("prices")\n'
        )
    (tmp_path / "test_cart.py").write_text(
        "from pathlib import Path\nfrom prices import check\n"
        "def test_total():\n    Path('entered').touch()\n    check('USD:42:each')\n"
    )
    (tmp_path / "prices.py").write_text("def check(value):\n    assert value == 'USD:24:each'\n")
    command = quiet_pytest(f"--tb={style}")
    result = run_fixture(tmp_path, command, code=1, summary="1 failed", entered=True)
    assert result["status"] == "failed" and not result["gaps"]
    assert checks.assertion_failures(result, "prices.py:2")
    assert checks.assertion_failures(result, "prices.py:0002")
    for other in ("prices.py:1", "prices.py:001", "other.py:002", "test_cart.py:5"):
        assert not checks.assertion_failures(result, other)
    assert not checks.assertion_failures(dict(result, pytest_failures=[]), "prices.py:2")
    for other in ("prices.py::test_total", "other.py::test_total", "test_cart.py::test_other"):
        changed = result["output"].replace("test_cart.py::test_total", other)
        assert not checks.assertion_failures(dict(result, output=changed), "prices.py:2")


@pytest.mark.parametrize("source", ["env", "pytest.ini", "pyproject.toml", "custom.ini"])
def test_pytest_preserves_configured_destination(tmp_path, source):
    (tmp_path / "test_value.py").write_text("def test_value():\n    assert True\n")
    command = quiet_pytest()
    if source == "env":
        command = ["env", "PYTEST_ADDOPTS=--junitxml=chosen.xml", *command]
    elif source == "pyproject.toml":
        (tmp_path / source).write_text(
            '[tool.pytest.ini_options]\naddopts = "--junit-xml chosen.xml"\n'
        )
    else:
        (tmp_path / source).write_text("[pytest]\naddopts = --junitxml=chosen.xml\n")
        if source == "custom.ini":
            command.extend(["-c", source])

    result = run_fixture(tmp_path, command, code=0, summary="1 passed", report="chosen.xml")
    assert result["status"] == "inconclusive"
    assert not (tmp_path / "chosen.xml").exists()


@pytest.mark.parametrize("option", ["--co", "--collect-only", "--setup-plan", "--setup-only"])
def test_pytest_project_options_must_allow_saved_evidence(tmp_path, option):
    (tmp_path / "test_price.py").write_text(
        "from pathlib import Path\ndef test_price(): Path('entered').touch()\n"
    )
    command = quiet_pytest()
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n# See pytest --help\naddopts = --tb=short\n")
    good = run_fixture(tmp_path, command, code=0, summary="1 passed", entered=True)
    assert good["status"] == "passed" and checks._valid_tests(good, [config])
    config.write_text(f"[pytest]\naddopts = {option}\n")
    plain = run_fixture(tmp_path, command, code=0, summary="test", entered=False)
    assert not checks._valid_tests(good, [config])
    assert checks._valid_tests(plain, [config]) and "pytest_passes" not in plain


@pytest.mark.parametrize(
    "name,settings,allowed",
    [
        ("pytest.toml", '[pytest]\naddopts = ["--setup-only"]', False),
        (".pytest.toml", '[pytest]\naddopts = ["--tb=short"]', True),
        ("pyproject.toml", '[tool.pytest]\naddopts = ["-p", "no:junitxml"]', False),
        ("pyproject.toml", '[tool.pytest.ini_options]\naddopts = "--co"', False),
        ("pyproject.toml", '[tool.other]\naddopts = "--help"', True),
        ("setup.cfg", "[tool:pytest]\naddopts =\n    --fixtures-per-test", False),
        ("tox.ini", "[pytest]\naddopts = --collect-only", False),
        (".pytest.ini", "[pytest]\naddopts = '", False),
        ("pytest.ini", "#" * (1024 * 1024 + 1), False),
    ],
    ids=["toml", "ordinary", "plugin", "ini_options", "other_tool", "cfg", "tox", "bad", "large"],
)
def test_pytest_saved_evidence_configuration_formats(tmp_path, name, settings, allowed):
    (tmp_path / "test_price.py").touch()
    with matching_reports(0, "1 passed in 0.01s"):
        good = checks.project_tests(tmp_path, inventory(tmp_path), "img", ["pytest"])
        config = tmp_path / name
        config.write_text(settings)
        current = checks.project_tests(tmp_path, inventory(tmp_path), "img", ["pytest"])
    assert good["status"] == "passed"
    assert checks._valid_tests(good, [config]) is allowed
    assert current["status"] == ("passed" if allowed else "inconclusive")
    assert checks._valid_tests(current, [config])


@pytest.mark.parametrize("early", [True, False])
@pytest.mark.parametrize("verbose", [False, True])
def test_unittest_discovery_prints_a_successful_summary(tmp_path, early, verbose):
    detail = "test_count (test_count.Case.test_count) ... ok" if verbose else "."
    summary = f"{detail}\n{'-' * 70}\nRan 1 test in 0.001s\n\nOK"
    (tmp_path / "test_count.py").write_text(
        "import os, sys, unittest\nfrom pathlib import Path\n"
        f"if {early}:\n"
        f"    print({summary!r}, file=sys.stderr, flush=True)\n"
        "    os._exit(0)\n"
        "class Case(unittest.TestCase):\n"
        "    def test_count(self):\n"
        "        Path('entered').touch()\n"
    )
    command = [sys.executable, "-m", "unittest", "discover"]
    if verbose:
        command = ["env", "PAYNE_TEST=1", *command, "-v"]

    result = run_fixture(tmp_path, command, code=0, summary="Ran 1 test", entered=not early)
    assert result["status"] == ("inconclusive" if early else "passed")
    assert bool(result["gaps"]) == early
    if not early:
        assert result["unittest_methods"] == result["unittest_completed"] == 1
        for key in ("unittest_methods", "unittest_completed"):
            for wrong in (0, True, -1, 2):
                assert not checks._valid_tests({**result, key: wrong})
            assert not checks._valid_tests({k: v for k, v in result.items() if k != key})
        assert not checks._valid_tests(
            {k: v for k, v in result.items() if k != "unittest_unobserved"}
        )
    assert [p.name for p in tmp_path.iterdir()] == ["test_count.py"]


@pytest.mark.parametrize("stage", ["decorator", "setUp", "ordinary", "with_skips"])
def test_unittest_skips_need_a_real_success(tmp_path, stage):
    (tmp_path / "test_counter.py").write_text(
        "import sys, unittest\nfrom pathlib import Path\n"
        "def announce():\n"
        "    print('\\ntest_real (test_counter.Case.test_real) ... ok', file=sys.stderr)\n"
        f"if {stage == 'decorator'}: announce()\n"
        "class Case(unittest.TestCase):\n"
        "    def setUp(self):\n"
        f"        if {stage == 'setUp'}:\n"
        "            announce()\n"
        "            self.skipTest('later')\n"
        f"    @unittest.skipIf({stage == 'decorator'}, 'later')\n"
        "    def test_real(self):\n"
        "        Path('entered').touch()\n"
        f"    if {stage == 'with_skips'}:\n"
        "        def test_subtests(self):\n"
        "            for i in range(2):\n"
        "                with self.subTest(i=i): self.skipTest('later')\n"
    )
    ran = stage in ("ordinary", "with_skips")
    command = [sys.executable, "-m", "unittest", "discover", "-v"]
    result = run_fixture(tmp_path, command, code=0, summary=" ... ok", entered=ran)
    assert result["status"] == ("passed" if ran else "inconclusive")
    assert bool(result["gaps"]) != ran
    assert result["unittest_completed"] == int(ran)
    if not ran:
        assert result["unittest_methods"] == 1 and "skipped=1" in result["output"]
        assert not checks._valid_tests(dict(result, status="passed", gaps=[]))


@pytest.mark.parametrize(
    "passes,methods,subtests,fixture,legacy_valid",
    [
        (0, 1, 0, False, True),
        (0, 2, 0, False, True),
        (0, 2, 3, False, True),
        (1, 1, 0, False, True),
        (1, 1, 3, False, False),
        (1, 0, 0, True, False),
        (1, 1, 3, True, False),
    ],
)
def test_unittest_skip_observations(tmp_path, passes, methods, subtests, fixture, legacy_valid):
    # A skipped method and a real pass plus a skipped class both report
    # "Ran 1 test" and "OK (skipped=1)". Quiet mode hides the progress dots.
    source = "import unittest\nfrom pathlib import Path\nclass Case(unittest.TestCase):\n"
    if passes:
        source += "    def test_ok(self): Path('entered').touch()\n"
    for i in range(methods):
        source += (
            f"    def test_skip_{i}(self):\n"
            f"        for n in range({subtests}):\n"
            "            with self.subTest(n=n): self.skipTest('later')\n"
            f"        if not {subtests}: self.skipTest('later')\n"
        )
    if fixture:
        source += (
            "class Other(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls): raise unittest.SkipTest('later')\n"
            "    def test_unused(self): self.fail('unexpected')\n"
        )
    (tmp_path / "test_label.py").write_text(source)
    skipped = methods * max(subtests, 1) + int(fixture)
    result = run_fixture(
        tmp_path,
        [sys.executable, "-m", "unittest", "-q"],
        code=0,
        summary=f"OK (skipped={skipped})",
        entered=bool(passes),
    )
    assert result["status"] == ("passed" if passes else "inconclusive")
    assert result["unittest_completed"] == passes
    assert result["unittest_methods"] == passes + methods
    for extra in range(1, methods + 1):
        claimed = dict(result, unittest_completed=passes + extra, status="passed", gaps=[])
        assert checks._outcome(claimed)[0] == "inconclusive"
        assert not checks._valid_tests(claimed)
    assert result.get("unittest_skipped_methods") == methods
    assert result.get("unittest_fixture_skips") == int(fixture)
    counters = ("unittest_skipped_methods", "unittest_fixture_skips")
    legacy = {k: v for k, v in result.items() if k not in counters}
    assert checks._valid_tests(legacy) is legacy_valid
    # A legacy record with one pass and one skip can support one completion.
    # It cannot attribute the skip to a fixture and claim both methods passed.
    if methods:
        all_passed = dict(legacy, unittest_completed=passes + methods, status="passed", gaps=[])
        assert not checks._valid_tests(all_passed)
    for name in counters:
        for value in (-1, True, skipped + 1):
            assert not checks._valid_tests({**result, name: value})
        assert not checks._valid_tests({k: v for k, v in result.items() if k != name})


def test_unittest_pass_requires_a_possible_history():
    # Derive the allowed records from whole methods, independently of the
    # validator. An integer represents that many skips within one method.
    outcomes = ("completed", "unobserved", 1, 2, 3, 4, 5)
    for methods in range(1, 5):
        possible = set()
        for history in combinations_with_replacement(outcomes, methods):
            skips = [event for event in history if isinstance(event, int)]
            for fixtures in range(6):
                possible.add(
                    (
                        sum(skips) + fixtures,
                        history.count("completed"),
                        history.count("unobserved"),
                        len(skips),
                        fixtures,
                    )
                )

        # Vary each saved count independently, including values beyond the
        # number of methods or skips. A pass needs an observed completion.
        for counts in product(range(6), range(1, 6), range(6), range(6), range(7)):
            total, completed, unseen, skipped_methods, fixtures = counts
            suffix = f" (skipped={total})" if total else ""
            name = "test" if methods == 1 else "tests"
            record = dict(
                command=UNIT,
                image="offline",
                exit_code=0,
                output=f"Ran {methods} {name} in 0.001s\n\nOK{suffix}\n",
                omitted_bytes=0,
                unittest_methods=methods,
                unittest_completed=completed,
                unittest_unobserved=unseen,
                unittest_body_failures=0,
                unittest_skipped_methods=skipped_methods,
                unittest_fixture_skips=fixtures,
                status="passed",
                gaps=["Unittest reported a completion without observed test method entry."]
                if unseen
                else [],
            )
            assert checks._valid_tests(record) == (counts in possible), (methods, counts)


@pytest.mark.parametrize("stage", ["setUp", "body", "tearDown", "subtest", "mixed", "expected"])
def test_unittest_observes_real_callbacks(tmp_path, stage):
    (tmp_path / "test_value.py").write_text(
        "import sys, unittest\nfrom pathlib import Path\n"
        "class Value(unittest.TestCase):\n"
        "    def setUp(self):\n"
        f"        if {stage == 'setUp'}:\n"
        f"            print({ERROR!r}.split('Ran ')[0], file=sys.stderr)\n"
        "            self.fail('before the test')\n"
        + ("    @unittest.expectedFailure\n" if stage == "expected" else "")
        + "    def test_price(self):\n"
        "        Path('entered').touch()\n"
        f"        if {stage == 'mixed'}:\n"
        "            with self.subTest(n=0): self.skipTest('later')\n"
        f"        if {stage in ('subtest', 'mixed')}:\n"
        "            with self.subTest(n=1): self.fail('subtest')\n"
        f"        if {stage in ('body', 'expected')}: raise ValueError('value')\n"
        "    def tearDown(self):\n"
        f"        if {stage == 'tearDown'}: self.fail('after the test')\n"
    )
    expected = stage == "expected"
    result = run_fixture(
        tmp_path,
        [sys.executable, "-m", "unittest"],
        code=int(not expected),
        summary="Ran 1 test",
        entered=stage != "setUp",
    )
    if stage == "setUp":
        assert "in test_case" in result["output"]
        assert result["status"] == "inconclusive" and result["gaps"]
        assert not checks._valid_tests(dict(result, status="failed", gaps=[]))
    else:
        assert result["status"] == ("passed" if expected else "failed") and not result["gaps"]
        assert result["unittest_body_failures"] == int(not expected)
        assert result["unittest_completed"] == int(expected)
        if not expected:
            assert not checks._valid_tests(dict(result, unittest_body_failures=0))
            assert not checks._valid_tests(dict(result, unittest_completed=1))
        if stage == "mixed":
            assert result["unittest_skipped_methods"] == 1


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("stage", ["cleanup", "setup", "skip", "teardown"])
def test_unittest_same_teardown_needs_method_entry(tmp_path, stage, asynchronous):
    base = "IsolatedAsyncioTestCase" if asynchronous else "TestCase"
    prefix, call = ("async ", "await ") if asynchronous else ("", "")
    setup, teardown, cleanup = (
        ("asyncSetUp", "asyncTearDown", "addAsyncCleanup")
        if asynchronous
        else ("setUp", "tearDown", "addCleanup")
    )
    (tmp_path / "test_label.py").write_text(
        "import unittest\nfrom pathlib import Path\n"
        f"class Case(unittest.{base}):\n"
        f"    {prefix}def {setup}(self):\n"
        f"        if {stage == 'cleanup'}:\n"
        f"            self.{cleanup}(self.{teardown})\n"
        "            self.skipTest('later')\n"
        f"        if {stage == 'setup'}: {call}self.{teardown}()\n"
        f"    {prefix}def test_label(self):\n"
        + ("        self.skipTest('later')\n" if stage == "skip" else "")
        + "        Path('entered').touch()\n"
        f"    {prefix}def {teardown}(self):\n"
        "        raise ValueError('same error')\n"
    )
    ran = stage == "teardown"
    result = run_fixture(
        tmp_path, [sys.executable, "-m", "unittest"], code=1, summary="same error", entered=ran
    )
    assert result["status"] == ("failed" if ran else "inconclusive")
    assert result["unittest_body_failures"] == int(ran)
    if not ran:
        assert not checks._valid_tests(dict(result, status="failed", gaps=[]))


@pytest.mark.parametrize("kind", ["async", "generator", "async_generator", "awaited", "ordinary"])
@pytest.mark.parametrize("runner", ["unittest", "pytest"])
def test_unittest_lazy_method_needs_execution(tmp_path, runner, kind):
    base = "IsolatedAsyncioTestCase" if kind == "awaited" else "TestCase"
    prefix = "async " if kind in ("async", "async_generator", "awaited") else ""
    (tmp_path / "test_label.py").write_text(
        "import unittest\nfrom pathlib import Path\n"
        f"class Case(unittest.{base}):\n"
        f"    {prefix}def test_label(self):\n"
        "        Path('entered').touch()\n" + ("        yield 1\n" if "generator" in kind else "")
    )
    ran = kind in ("awaited", "ordinary")
    command = [sys.executable, "-m", runner]
    if runner == "pytest":
        command.extend(["-q", "-p", "no:cacheprovider"])
    check_method(tmp_path, command, ran=ran)


@pytest.mark.parametrize(
    "kind", ["sync", "fail", "coroutine", "generator", "async_generator", "drop", "awaited"]
)
def test_unittest_function_adapter_requires_execution(tmp_path, kind):
    # FunctionTestCase.runTest always returns None, even for a discarded coroutine.
    prefix = "" if kind in ("sync", "fail", "generator") else "async "
    (tmp_path / "test_label.py").write_text(
        "import asyncio, unittest\nfrom pathlib import Path\n"
        "def decorate(fn):\n"
        "    def wrapper():\n"
        + ("        asyncio.run(fn())\n" if kind == "awaited" else "        fn()\n")
        + "    return wrapper\n"
        + ("@decorate\n" if kind in ("drop", "awaited") else "")
        + f"{prefix}def check_label():\n"
        "    Path('entered').touch()\n"
        + ("    yield 1\n" if "generator" in kind else "")
        + ("    assert False\n" if kind == "fail" else "")
        + "def load_tests(loader, tests, pattern):\n"
        "    return unittest.TestSuite([unittest.FunctionTestCase(check_label)])\n"
    )
    ran = kind in ("sync", "fail", "awaited")
    command = ["env", "PYTHONWARNINGS=ignore", sys.executable, "-m", "unittest", "-q"]
    result = check_method(tmp_path, command, ran=ran, failed=kind == "fail")
    assert result["unittest_unobserved"] == int(not ran)


@pytest.mark.parametrize(
    "callback,body,ran",
    [
        ("log", "fn(); return check()", False),
        ("log", "fn(); check()", False),
        ("log", "fn(); return asyncio.run(check())", True),
        ("mark", "if enabled: fn()", False),
        ("mark", "fn()", True),
        ("Case().run", "fn()", False),
        ("Case().run", "asyncio.run(fn())", True),
    ],
)
def test_function_adapter_must_enter_the_test(tmp_path, callback, body, ran):
    (tmp_path / "test_label.py").write_text(
        "import asyncio, unittest\nfrom pathlib import Path\n"
        "def log(): print('LOG-ONLY')\n"
        "def mark(): Path('entered').touch()\n"
        "async def check(): mark()\n"
        "class Case:\n"
        "    async def run(self): mark()\n"
        "def decorate(fn, enabled=False):\n"
        f"    def wrapper():\n        {body}\n"
        "    return wrapper\n"
        "def load_tests(loader, tests, pattern):\n"
        f"    check_case = decorate({callback})\n"
        "    return unittest.TestSuite([unittest.FunctionTestCase(check_case)])\n"
    )
    command = ["env", "PYTHONWARNINGS=ignore", sys.executable, "-m", "unittest", "-q"]
    result = check_method(tmp_path, command, ran=ran)
    assert ("LOG-ONLY" in result["output"]) == (callback == "log")
    assert result["unittest_completed"] == int(ran)


@pytest.mark.parametrize("runner", ["unittest", "pytest"])
@pytest.mark.parametrize(
    "kind",
    ["coroutine", "generator", "async_generator", "drop", "same_name", "noop", "sync", "awaited"],
)
@pytest.mark.parametrize("teardown", [False, True])
def test_opaque_wrapper_requires_method_execution(tmp_path, runner, kind, teardown):
    # Without __wrapped__, unwrap() stops at the synchronous wrapper. Only
    # the inner method writes the marker, even when both runners report OK.
    ran = kind in ("sync", "awaited")
    prefix = "" if kind in ("generator", "sync") else "async "
    name = "test_label" if kind == "same_name" else "wrapper"
    invoke = {
        "drop": "method(self)",
        "same_name": "method(self)",
        "noop": "pass",
        "awaited": "return asyncio.run(method(self))",
    }.get(kind, "return method(self)")
    (tmp_path / "test_label.py").write_text(
        "import asyncio, unittest\nfrom pathlib import Path\n"
        "def decorate(method):\n"
        f"    def {name}(self):\n"
        "        Path('wrapper').touch()\n"
        f"        {invoke}\n"
        f"    return {name}\n"
        "class Case(unittest.TestCase):\n"
        "    @decorate\n"
        f"    {prefix}def test_label(self):\n"
        "        Path('entered').touch()\n"
        + ("        yield 1\n" if "generator" in kind else "")
        + "    def tearDown(self):\n"
        "        self.assertTrue(Path('wrapper').exists())\n"
        f"        if {teardown}: self.fail('after the test')\n"
    )
    command = ["env", "PYTHONWARNINGS=ignore", sys.executable, "-m", runner]
    if runner == "pytest":
        command.extend(["-q", "-W", "ignore", "--tb=short", "-p", "no:cacheprovider"])
    check_method(tmp_path, command, ran=ran, failed=teardown)


@pytest.mark.parametrize("runner", ["unittest", "pytest"])
@pytest.mark.parametrize("kind", ["coroutine", "generator", "async_generator"])
def test_opaque_wrapper_returning_a_lazy_result(tmp_path, runner, kind):
    prefix = "" if kind == "generator" else "async "
    (tmp_path / "test_label.py").write_text(
        "import unittest\nfrom pathlib import Path\n"
        "class Case(unittest.TestCase):\n"
        "    def test_label(self): return self.check_label()\n"
        f"    {prefix}def check_label(self):\n"
        "        Path('entered').touch()\n" + ("        yield 1\n" if "generator" in kind else "")
    )
    command = ["env", "PYTHONWARNINGS=ignore", sys.executable, "-m", runner]
    if runner == "pytest":
        command.extend(["-q", "-W", "ignore", "-p", "no:cacheprovider"])
    check_method(tmp_path, command, ran=False)


@pytest.mark.parametrize("args", ["fn=original", "*, fn=original", "fn=original, other=second"])
def test_pytest_opaque_wrapper_with_default_arguments(tmp_path, args):
    # Both originals have the selected name. Only a unique match can
    # establish which function the decorator was meant to call.
    (tmp_path / "test_label.py").write_text(
        "from pathlib import Path\n"
        "def test_label(): Path('entered').touch()\n"
        "original = test_label\n"
        "def test_label(): raise AssertionError\n"
        "second = test_label\n"
        f"def wrapper({args}): fn()\n"
        "test_label = wrapper\n"
    )
    result = run_fixture(tmp_path, quiet_pytest(), code=0, summary="1 passed", entered=True)
    assert result["status"] == ("inconclusive" if "second" in args else "passed")


@pytest.mark.parametrize("kind", ["generator", "unawaited", "noop", "sync", "awaited"])
@pytest.mark.parametrize("teardown", [False, True])
@pytest.mark.parametrize("filtered", [False, True])
def test_pytest_requires_observed_method_entry(tmp_path, kind, teardown, filtered):
    """Neither a clean pass nor a real teardown failure implies the body ran."""
    ran = kind in ("sync", "awaited")
    base = "IsolatedAsyncioTestCase" if kind == "awaited" else "TestCase"
    prefix = "async " if kind in ("unawaited", "awaited") else ""
    warning = "ignore::DeprecationWarning" if kind == "generator" else "ignore"
    (tmp_path / "test_label.py").write_text(
        "import pytest, unittest\nfrom pathlib import Path\n"
        + (f"@pytest.mark.filterwarnings({warning!r})\n" if filtered else "")
        + f"class Case(unittest.{base}):\n"
        f"    if {kind == 'noop'}:\n"
        "        def _callTestMethod(self, method): pass\n"
        f"    {prefix}def test_label(self):\n"
        "        Path('entered').touch()\n"
        + ("        yield 1\n" if kind == "generator" else "")
        + "    def tearDown(self):\n"
        f"        if {teardown}: self.fail('after the test')\n"
    )
    command = ["pytest"] if filtered else [sys.executable, "-m", "pytest"]
    command.extend(["-q", "--tb=short", "-p", "no:cacheprovider"])
    check_method(tmp_path, command, ran=ran, failed=teardown)


@pytest.mark.parametrize("ran", [False, True])
@pytest.mark.parametrize("mode", ["disabled", "ignore", "config", "brief", "unrelated"])
def test_pytest_unittest_warning_evidence(tmp_path, mode, ran):
    (tmp_path / "test_label.py").write_text(
        "import unittest, warnings\nfrom pathlib import Path\n"
        "class Case(unittest.TestCase):\n"
        "    def test_label(self):\n"
        "        Path('entered').touch()\n"
        + ("        warnings.warn('old label format')\n" if ran else "        yield 1\n")
    )
    command = quiet_pytest("-p", "no:cacheprovider")
    if mode == "disabled":
        command.extend(["-p", "no:warnings"])
    elif mode == "ignore":
        command.extend(["-W", "ignore"])
    elif mode == "config":
        (tmp_path / "pytest.ini").write_text("[pytest]\nfilterwarnings =\n    ignore\n")
    elif mode == "brief":
        command.append("--disable-warnings")
    check_method(tmp_path, command, ran=ran)


@pytest.mark.parametrize("runner", ["unittest", "pytest"])
@pytest.mark.parametrize("mode", ["profile", "decorated", "skipped_dispatch", "mixed"])
def test_unittest_watches_the_method_without_replacing_a_profiler(tmp_path, mode, runner):
    (tmp_path / "test_label.py").write_text(
        "import functools, sys, unittest\nfrom pathlib import Path\n"
        f"mode = {mode!r}\n"
        "def existing(*args): pass\n"
        "if mode == 'profile': sys.setprofile(existing)\n"
        "def wrap(method):\n"
        "    @functools.wraps(method)\n"
        "    def wrapper(self): return method(self)\n"
        "    return wrapper\n"
        "class Case(unittest.TestCase):\n"
        "    if mode == 'skipped_dispatch':\n"
        "        def _callTestMethod(self, method): pass\n"
        "    @wrap\n"
        "    async def test_lazy(self): Path('lazy').touch()\n"
        "    if mode in ('mixed', 'profile'):\n"
        "        def test_other(self):\n"
        "            self.assertFalse(Path('lazy').exists())\n"
        "            if mode == 'profile': self.assertIs(sys.getprofile(), existing)\n"
        "            Path('entered').touch()\n"
        "        def tearDown(self):\n"
        "            if self._testMethodName == 'test_other':\n"
        "                self.assertIs(sys.getprofile(), existing if mode == 'profile' else None)\n"
    )
    result = run_fixture(
        tmp_path,
        [sys.executable, "-m", runner],
        code=0,
        summary="OK" if runner == "unittest" else "passed",
        entered=mode in ("mixed", "profile"),
    )
    assert result["status"] == ("passed" if mode == "mixed" else "inconclusive")
    unobserved = (
        result["unittest_unobserved"]
        if runner == "unittest"
        else result["pytest_passes"] - result["pytest_observed_passes"]
    )
    assert result["gaps"] and unobserved == (2 if mode == "profile" else 1)
    assert not checks._valid_tests(dict(result, status="passed", gaps=[]))


@pytest.mark.parametrize("teardown", [False, True])
def test_pytest_mixed_evidence_preserves_imports_and_each_case(tmp_path, teardown):
    library = tmp_path / "library"
    library.mkdir()
    (library / "example.py").write_text("VALUE = 42\n")
    (tmp_path / "test_label.py").write_text(
        "from pathlib import Path\nimport unittest\nfrom example import VALUE\n"
        "class Case(unittest.TestCase):\n"
        "    def test_label(self):\n"
        "        raise AssertionError('never consumed')\n"
        "        yield 1\n"
        "    def tearDown(self):\n"
        f"        if {teardown}: self.fail('unrelated failure')\n"
        "def test_label():\n"
        "    assert VALUE == 42\n"
        "    Path('entered').touch()\n"
    )
    command = [
        "env",
        "PYTHONPATH=old",
        "PYTHONPATH=library",
        "pytest",
        "-q",
        "--tb=short",
        "-W",
        "ignore",
        "--",
        "test_label.py",
    ]
    result = run_fixture(
        tmp_path,
        command,
        code=int(teardown),
        summary="1 failed, 1 passed" if teardown else "2 passed",
        entered=True,
    )
    assert result["status"] == ("failed" if teardown else "passed")
    assert result["pytest_passes"] == (1 if teardown else 2)
    assert result["pytest_observed_passes"] == 1
    assert result["pytest_failures"] == [] and result["gaps"]
    assert not checks._valid_tests(dict(result, gaps=[]))


def test_unittest_counts_must_come_from_a_small_regular_file(tmp_path):
    report = tmp_path / "methods"
    assert not checks._unittest_counts(report)
    report.write_bytes(b"17 15 1 1 0 0")
    assert checks._unittest_counts(report) == {
        "unittest_methods": 17,
        "unittest_completed": 15,
        "unittest_body_failures": 1,
        "unittest_unobserved": 1,
        "unittest_skipped_methods": 0,
        "unittest_fixture_skips": 0,
    }
    alias = tmp_path / "alias"
    alias.symlink_to(report)
    assert not checks._unittest_counts(alias)
    for data in (
        b"17 15 1 1",
        b"17 15 1 1 0",
        b"1\nOK",
        b"1" * 13 + b" 1 0 0 0 0",
        b"\xff",
        b"-1 0 0 0 0 0",
        b"",
    ):
        report.write_bytes(data)
        assert not checks._unittest_counts(report)


def test_unittest_output_after_the_summary_needs_one_consistent_result():
    # Docker can deliver buffered stdout after the runner's stderr summary.
    summary = "Ran 1 test in 0.003s\n\nOK\n"
    log = f"{CASE} ... ok\n{'-' * 70}\n{summary}label output\n"
    record = dict(
        command=UNIT, exit_code=0, output=log, unittest_completed=1, unittest_body_failures=0
    )
    assert checks._outcome(dict(record, unittest_methods=1)) == ("passed", [])
    for ambiguous in (log + summary, SKIP_SUMMARY + log, ERROR + log):
        status, gaps = checks._outcome(dict(record, output=ambiguous, unittest_methods=1))
        assert status == "inconclusive" and gaps
    assert checks._outcome(record)[0] == "inconclusive"


@pytest.mark.parametrize("early", [True, False])
def test_pytest_collection_prints_a_successful_summary(tmp_path, early):
    # Identical exit codes and believable terminal output. Only the real test
    # enters its body and produces an independent runner result.
    (tmp_path / "test_count.py").write_text(
        "import os\nfrom pathlib import Path\n"
        f"if {early}:\n"
        "    print('.   [100%]\\n1 passed in 0.01s', flush=True)\n"
        "    os._exit(0)\n"
        "def test_count():\n"
        "    Path('entered').touch()\n"
    )
    command = quiet_pytest("-s", "-p", "no:cacheprovider")

    result = run_fixture(tmp_path, command, code=0, summary="1 passed", entered=not early)
    assert result["status"] == ("inconclusive" if early else "passed")
    assert bool(result["gaps"]) == early
    if not early:
        assert result["pytest_passes"] == result["pytest_observed_passes"] == 1
        extra = dict(result, output="1 passed in 0.03s\n" + result["output"])
        assert checks._outcome(extra)[0] == "inconclusive"
        for key in ("pytest_passes", "pytest_observed_passes"):
            for wrong in (0, True, -1, 2):
                assert not checks._valid_tests({**result, key: wrong})
            assert not checks._valid_tests({k: v for k, v in result.items() if k != key})
    assert not list(tmp_path.glob("*.xml"))


def test_pytest_report_counts_only_passes_and_ignores_invalid_input(tmp_path):
    xml = tmp_path / "cases.xml"
    assert checks._pytest_cases(xml, "fresh") == {}
    xml.write_text(
        '<testsuites><testsuite><testcase name="pass"><system-out>ok</system-out></testcase>'
        '<testcase name="skip"><skipped/></testcase><testcase name="error"><error/></testcase>'
        '<testcase name="failure"><failure/></testcase><testcase/>'
        '<testcase name="prior"><properties><property name="old" value="entered"/>'
        "</properties><failure>old trace</failure></testcase>"
        '<testcase name="wrong"><properties><property name="fresh" value="other"/>'
        "</properties></testcase></testsuite></testsuites>"
    )
    assert checks._pytest_cases(xml, "fresh") == {
        "pytest_passes": 2,
        "pytest_observed_passes": 0,
        "pytest_failures": [],
    }
    link = tmp_path / "link.xml"
    link.symlink_to(xml)
    assert checks._pytest_cases(link, "fresh") == {}
    oversized = xml.read_bytes() + b" " * (4 * 1024 * 1024)
    for data in (b"<broken", b"\xff", b"<!DOCTYPE d>", b"\0", oversized):
        xml.write_bytes(data)
        assert checks._pytest_cases(xml, "fresh") == {}


@pytest.mark.parametrize(
    "arg", ["--junit-xml=custom.xml", "--junitxml=custom.xml", "-pno:junitxml"]
)
def test_explicit_pytest_report_settings_are_untouched(tmp_path, arg):
    (tmp_path / "custom.xml").write_text(
        '<testsuites><testsuite><testcase name="stale"/></testsuite></testsuites>'
    )
    with patch.object(checks, "_run", return_value=(0, "1 passed in 0.01s", 0)) as run:
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", ["pytest", arg])
    assert run.call_args.args[0][-3:] == ["pytest", "img", arg]
    assert result["status"] == "inconclusive" and checks._valid_tests(result)


@pytest.mark.parametrize("traceback", ["short", "long", "no"])
@pytest.mark.parametrize("site", ["setUp", "test_total", "tearDown"])
def test_pytest_unittest_evidence_depends_on_method_entry(tmp_path, traceback, site):
    # Both setup and body failures count as "1 failed". Observe entry independently.
    (tmp_path / "test_price.py").write_text(
        "from pathlib import Path\n"
        "from unittest import TestCase\n\n"
        "class Price(TestCase):\n"
        "    def setUp(self):\n"
        f"        self.assertTrue({site != 'setUp'})\n"
        "    def test_total(self):\n"
        "        Path('entered').touch()\n"
        f"        self.assertTrue({site != 'test_total'})\n"
        "    def tearDown(self):\n"
        f"        self.assertTrue({site != 'tearDown'})\n"
    )
    command = quiet_pytest("-p", "no:cacheprovider", f"--tb={traceback}")
    entered = site != "setUp"
    result = run_fixture(tmp_path, command, code=1, summary="1 failed", entered=entered)
    assert result["pytest_passes"] == 0
    assert len(result["pytest_failures"]) == int(entered)
    status, gaps = result["status"], result["gaps"]
    if entered and traceback != "no":
        assert (status, gaps) == ("failed", [])
    else:
        assert status == "inconclusive" and gaps
    assert checks._valid_tests(result)
    if gaps:
        assert not checks._valid_tests(dict(result, status="failed", gaps=[]))


@contextmanager
def matching_reports(code, output, *, completed=0, body_failures=0, skipped_methods=None):
    """Exercise log classification with matching runner data, including for skips and setup."""
    methods = re.search(r"Ran (\d+) tests?", output)
    passes = re.search(r"(\d+) (?:passed|xpassed)", output)
    failures = [checks._failure_id("test_total", PYTEST_TRACE)] if " failed" in output else []
    skips = {}
    if skipped_methods is not None:
        skips = {"unittest_skipped_methods": skipped_methods, "unittest_fixture_skips": 0}
    with (
        patch.object(checks, "_run", return_value=(code, output, 0)),
        patch.object(checks, "_go_logs", return_value=1),
        patch.object(
            checks,
            "_unittest_counts",
            return_value={
                "unittest_methods": int(methods[1]) if methods else 0,
                "unittest_completed": completed,
                "unittest_body_failures": body_failures,
                "unittest_unobserved": 0,
                **skips,
            },
        ),
        patch.object(checks, "_image_pythonpath", return_value=None),
        patch.object(
            checks,
            "_pytest_cases",
            return_value={
                "pytest_passes": int(passes[1]) if passes else 0,
                "pytest_observed_passes": int(passes[1]) if passes else 0,
                "pytest_failures": failures,
            },
        ),
    ):
        yield


@pytest.mark.parametrize("code", [0, 1])
@pytest.mark.parametrize(
    "command",
    [
        ["pytest", "-pno:junitxml"],
        ["python", "-m", "pytest", "-p", "no:junitxml"],
        ["pytest", "--junit-xml=chosen.xml"],
        ["pytest", "--junitxml", "chosen.xml"],
        ["pytest", "-c", "options.ini"],
        ["pytest", "--config-file=options.ini"],
        ["pytest", "@options"],
        ["env", "PYTEST_ADDOPTS=-p 'no:junitxml'", "pytest"],
        ["env", "PYTEST_ADDOPTS='", "python3", "-m", "pytest"],
        ["env", "PYTEST_ADDOPTS=--collect-only", "pytest"],
        ["pytest", "--co"],
        ["pytest", "--setup-only"],
        ["pytest", "--help"],
        ["pytest", "--version"],
    ],
)
def test_pytest_command_must_allow_saved_evidence(tmp_path, code, command):
    (tmp_path / "test_price.py").touch()
    selected = inventory(tmp_path)
    output = PYTEST_BODY if code else "1 passed in 0.01s"
    # Hold the exit code and transcript constant. Only the first invocation
    # can produce Payne's method entry records.
    with matching_reports(code, output):
        good = checks.project_tests(tmp_path, selected, "img", ["pytest", "-q"])
        plain = checks.project_tests(tmp_path, selected, "img", command)
    assert good["status"] == ("failed" if code else "passed") and checks._valid_tests(good)
    assert plain["status"] == "inconclusive" and checks._valid_tests(plain)
    assert "pytest_passes" not in plain
    good.pop("invocation_sha256", None)
    changed = dict(good, command=command)
    assert not checks._valid_tests(changed)
    status, gaps = checks._outcome(changed)
    assert status == "inconclusive"
    # Even a corrected verdict cannot justify keeping impossible probe records.
    assert not checks._valid_tests(dict(changed, status=status, gaps=gaps))


def test_go_saved_evidence_needs_a_directory_per_log(tmp_path):
    (tmp_path / "sub").mkdir()
    for name in ("a_test.go", "b_test.go", "sub/c_test.go"):
        (tmp_path / name).touch()
    files = inventory(tmp_path)["files"]
    output = PASS + PASS.replace("label", "other")
    with matching_reports(0, output), patch.object(checks, "_go_logs", return_value=2):
        tests = checks.project_tests(tmp_path, inventory(tmp_path), "img", GO)
    assert tests["status"] == "passed" and tests["go_logs"] == 2
    state = {"issues": {"status": "complete", "items": [], "gaps": []}, "tests": tests}
    checks.validate_collection(state, tmp_path, files)
    with pytest.raises(ValueError, match="Inconsistent test records"):
        checks.validate_collection(state, tmp_path, ["a_test.go", "b_test.go"])


@pytest.mark.parametrize(
    "base,option,output",
    [
        (GO, ["-list=."], PASS),
        (GO, ["-test.list=TestLabel"], PASS),
        (GO, ["-count=0"], PASS),
        (GO, ["-count", "00"], PASS),
        (GO, ["-test.count=0x0"], PASS),
        (GO, ["--count=+0"], PASS),
        (GO, ["-run=^$"], PASS),
        (UNIT, ["--help"], "Ran 1 test in 0.003s\n\nOK\n"),
        (UNIT, ["-h"], "Ran 1 test in 0.003s\n\nOK\n"),
    ],
)
def test_go_and_unittest_commands_that_skip_execution(tmp_path, base, option, output):
    (tmp_path / "label_test.go").touch()
    selected = inventory(tmp_path)
    command = [*base, *option]
    with matching_reports(0, output, completed=1):
        good = checks.project_tests(tmp_path, selected, "img", base)
        plain = checks.project_tests(tmp_path, selected, "img", command)
    assert good["status"] == "passed" and checks._valid_tests(good)
    assert plain["status"] == "inconclusive" and checks._valid_tests(plain)
    good.pop("invocation_sha256", None)
    assert not checks._valid_tests(dict(good, command=command))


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
        (["pytest"], 1, PYTEST_SETUP),
        (["pytest"], 1, "1 failed in 0.01s"),
        (["pytest"], 1, "FAILED test_price.py::Price::test_total\n1 failed in 0.04s"),
        (["pytest"], 1, PYTEST_BODY.replace("in test_total", "in test_other")),
        (["pytest", "--color=yes"], 1, "\x1b[31m=== 1 failed\x1b[0m in 0.02s ===\x1b[0m"),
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
    with matching_reports(code, output):
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", command)
    assert result["status"] == "inconclusive" and result["gaps"]
    assert result["exit_code"] == code and result["output"] == output


@pytest.mark.parametrize(
    "command,code,output",
    [
        (GO, 0, PASS),
        (GO, 0, CACHED + PASS.replace("label", "other")),
        (GO, 0, PASS + CACHED.replace("label", "other")),
        (GO, 1, PASS.replace("PASS", "FAIL").replace("ok  ", "FAIL")),
        (GO, 1, PASS.replace("PASS", "FAIL").replace("ok  ", "\x16FAIL") + "FAIL\n"),
        (UNIT, 0, "Ran 2 tests in 0.001s\n\nOK (skipped=1)\n"),
        (UNIT, 0, "Ran 1 test in 0.001s\n\nOK (expected failures=1)\n"),
        (UNIT, 1, ASSERTION),
        (UNIT, 1, ASSERTION.replace("failures=1", "failures=1, skipped=1")),
        (UNIT, 0, ".ss\n" + "-" * 70 + "\n" + MULTIPLE_SKIPS),
        (UNIT, 0, "test_other (label.Other.test_other) ... ok\n" + SUBTEST_SKIP + MULTIPLE_SKIPS),
        (UNIT, 1, ASSERTION.replace("in test_case", "in tearDown") + "\nStdout:\nran\n"),
        (UNIT, 1, ERROR),
        (["python", "-m", "pytest"], 0, "=== 2 passed, 1 skipped in 0.03s ===\n"),
        (["pytest"], 1, PYTEST_BODY.replace("1 failed", "1 failed, 2 passed")),
        (["pytest"], 0, "1 xpassed in 0.02s"),
        (["pytest", "--color=yes"], 0, "\x1b[32m\x1b[1m1 passed\x1b[0m in 0.01s\x1b[0m\n"),
        (["pytest", "--color=yes"], 1, "\x1b[31m" + PYTEST_BODY + "\x1b[0m"),
    ],
)
def test_executed_suites_supply_evidence(tmp_path, command, code, output):
    (tmp_path / "file").touch()
    # Both skipped subtests belong to the second method.
    skipped_methods = 1 if MULTIPLE_SKIPS in output else None
    with matching_reports(
        code, output, completed=int(not code), body_failures=code, skipped_methods=skipped_methods
    ):
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", command)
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
        (["pytest"], PYTEST_SETUP.replace("1 failed", "1 failed, 1 passed")),
        (["pytest"], PYTEST_BODY.replace("1 failed", "2 failed")),
    ],
)
def test_mixed_result_retains_execution_and_gap(tmp_path, command, output):
    (tmp_path / "file").touch()
    with matching_reports(1, output, completed=1):
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", command)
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
    assert not checks._valid_tests(dict(record, go_logs=1, output=PASS + BUILD_FAILURE))
    assert not checks._valid_tests(dict(record, output=PASS, exit_code=0, status="passed", gaps=[]))


def test_bad_test_inputs(tmp_path):
    (tmp_path / "file").touch()
    (tmp_path / "link").symlink_to(SCRIPT)
    selected = inventory(tmp_path)
    with patch.object(checks, "_run", side_effect=AssertionError):
        for files in ([], ["link"], ["../file"], [str(SCRIPT)], [".git/config"]):
            bad = dict(selected, files=files)
            assert checks.project_tests(tmp_path, bad, "img", ["make"])["gaps"]
        assert checks.project_tests(tmp_path, selected, "", ["make"])["gaps"]
        assert checks.project_tests(tmp_path, selected, "img", [])["gaps"]
        assert checks.project_tests(tmp_path, selected, "img", "make test")["gaps"]


def test_mount_diagnostic(tmp_path):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(125, "bind source path does not exist", 0)):
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", ["make"])
    assert result["status"] == "unavailable" and "TMPDIR" in result["gaps"][0]


def test_timeout_stops_container_and_bounds_logs(tmp_path):
    (tmp_path / "test.txt").touch()
    proc = MagicMock()
    proc.stdout = io.BytesIO(b"x" * 20_000 + b"out")
    proc.wait.side_effect = subprocess.TimeoutExpired("docker", 600)
    with patch.object(subprocess, "Popen") as popen, patch.object(subprocess, "run") as cleanup:
        popen.return_value.__enter__.return_value = proc
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", ["make"])
    proc.kill.assert_called_once()
    argv = popen.call_args.args[0]
    name = argv[argv.index("--name") + 1]
    assert cleanup.call_args.args[0] == ["docker", "rm", "--force", name]
    assert result["status"] == "timeout" and result["gaps"]
    assert result["output"].endswith("out") and len(result["output"]) == 16_384
    assert result["omitted_bytes"] == 20_003 - 16_384
    assert checks._valid_tests(result)


@pytest.mark.parametrize("code", [0, 1])
@pytest.mark.parametrize("extra", [0, 1, 8193])
def test_go_log_limit_preserves_exit_code_but_needs_the_whole_log(tmp_path, code, extra):
    (tmp_path / "file").touch()
    prefix = BUILD_FAILURE if code else ""
    suffix = "\n" + PASS + ("FAIL\n" if code else "")
    transcript = prefix + "x" * (16_384 + extra - len(prefix + suffix)) + suffix
    proc = MagicMock()
    proc.stdout = io.BytesIO(transcript.encode())
    proc.wait.return_value = code
    with (
        patch.object(subprocess, "Popen") as popen,
        patch.object(checks, "_go_logs", return_value=1),
    ):
        popen.return_value.__enter__.return_value = proc
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", GO)
    assert result["exit_code"] == code
    assert result["output"] == transcript[-16_384:]
    assert result["omitted_bytes"] == extra
    assert checks._valid_tests(result)
    verdict = "failed" if code else "passed"
    if extra:
        assert result["status"] == "inconclusive"
        assert f"omits {extra} earlier bytes" in result["gaps"][-1]
        stale = dict(result, status=verdict, gaps=result["gaps"][-1:])
        assert not checks._valid_tests(stale)
        assert not checks._valid_tests(dict(result, gaps=[]))
        assert not checks._valid_tests(dict(result, omitted_bytes=0))
    else:
        assert result["status"] == verdict
        assert bool(result["gaps"]) == bool(code)
    del result["omitted_bytes"]
    assert not checks._valid_tests(result)


DIAGNOSTICS = [
    "permission denied while trying to connect to the Docker API",
    "Cannot connect to the Docker daemon",
    "no space left on device",
]


@pytest.mark.parametrize("runner", ["pytest", "unittest"])
@pytest.mark.parametrize("message", DIAGNOSTICS)
def test_pytest_and_unittest_keep_diagnostics_in_assertions(tmp_path, runner, message):
    (tmp_path / "test_label.py").write_text(
        "import unittest\nfrom pathlib import Path\n"
        "class Label(unittest.TestCase):\n"
        "    def test_error(self):\n"
        "        Path('entered').touch()\n"
        f"        assert 'other' == {message!r}\n"
        "    def test_success(self): pass\n"
    )
    args = ["-q", "--tb=short"] if runner == "pytest" else []
    command = [sys.executable, "-m", runner, *args]
    result = run_fixture(tmp_path, command, code=1, summary=message, entered=True)
    assert result["status"] == "failed" and not result["gaps"]
    assert checks._outcome(dict(result, output=message))[0] == "inconclusive"
    if runner == "pytest":
        assert checks.assertion_failures(result, "test_label.py:6")
        plain = run_fixture(
            tmp_path, [*command, "-pno:junitxml"], code=1, summary=message, entered=True
        )
        assert "pytest_passes" not in plain and plain["status"] == "inconclusive"
        assert not checks.assertion_failures(plain, "test_label.py:6")
        summary = "1 passed in 0.01s"
    else:
        summary = "Ran 2 tests in 0.01s\n\nOK (failures=1)\n"
    # One genuine pass cannot erase the other case's recorded failure.
    masked = dict(result, exit_code=0, output=summary)
    assert checks._outcome(masked)[0] == "inconclusive"
    assert not checks._valid_tests(dict(masked, status="passed", gaps=[]))


@pytest.mark.parametrize("message", DIAGNOSTICS)
def test_runner_failure_is_an_evidence_gap(tmp_path, message):
    (tmp_path / "file").touch()
    with patch.object(checks, "_run", return_value=(1, message, 0)):
        result = checks.project_tests(tmp_path, inventory(tmp_path), "img", ["make"])
    assert result["status"] == "unavailable" and result["gaps"]
    assert (
        checks._outcome(dict(result, output=f"docker: {message}\nSee docker run."))[0]
        == "unavailable"
    )
    for output in (
        f"AssertionError: {message}",
        f"{message}\n1 failed in 0.01s",
        f"docker: {message}\n1 failed in 0.01s",
    ):
        assert checks._outcome(dict(result, output=output))[0] == "inconclusive"


def test_junit_color_after_a_diff_marker_requires_a_terminal_match():
    # Pytest can append color codes after the marker for a one-character diff.
    marker = "E     ?  +"
    xml = marker + "#x1B[90m#x1B[39;49;00m"
    printed = marker + "\x1b[90m\x1b[39;49;00m"
    assert checks._junit_trace(xml, printed) == printed
    assert checks._junit_trace(xml, xml) == xml
    assert checks._junit_trace(xml, printed.replace("+", "-")) == xml


@pytest.mark.parametrize("style", ["short", "long"])
@pytest.mark.parametrize("literal", [False, True])
def test_pytest_color_in_comparison_keeps_the_assertion(tmp_path, style, literal):
    # Color escapes in a string diff reach JUnit as #x1B. A test can also
    # use those characters literally. In either case the text must match.
    statement = (
        "assert False, '#x1B[31mlabel'"
        if literal
        else "assert 'wrong' == 'no space left on device'"
    )
    (tmp_path / "test_label.py").write_text(
        "from pathlib import Path\ndef test_label():\n"
        f"    Path('entered').touch()\n    {statement}\n"
    )
    command = [sys.executable, "-m", "pytest", "-v", "--color=yes", f"--tb={style}"]
    result = run_fixture(tmp_path, command, code=1, summary="1 failed", entered=True)
    assert "\x1b[" in result["output"]
    assert result["status"] == "failed" and not result["gaps"]
    assert checks.assertion_failures(result, "test_label.py:4")
    word = "#x1B[31m" if literal else "wrong"
    changed = dict(result, output=result["output"].replace(word, ""))
    assert not checks.assertion_failures(changed, "test_label.py:4")
    assert not checks._valid_tests(changed)
