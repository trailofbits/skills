"""Gather issue history and project test evidence without editing the checkout."""

import configparser
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import tomllib
import uuid
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import ExitStack
from pathlib import Path
from xml.etree import ElementTree

from structure import verified_snapshot

_LOG_LIMIT = 16_384
_GO_VERBOSE = {"-v", "-v=true", "-test.v", "-test.v=true", "-v=test2json"}
# These Go build and test switches never consume the next argument.
_GO_SWITCH = re.compile(
    r"--?(?:a|asan|buildvcs|cover|linkshared|modcacherw|msan|n|race|trimpath|work|x"
    r"|(?:test\.)?(?:artifacts|benchmem|failfast|fullpath|short))"
)
_GO_FALSE = {"0", "f", "F", "false", "False", "FALSE"}

_PROBE = Path(__file__).with_name("runner_probe.py")
_UNITTEST_COUNTS = (
    "unittest_methods",
    "unittest_completed",
    "unittest_body_failures",
    "unittest_unobserved",
    "unittest_skipped_methods",
    "unittest_fixture_skips",
)

_ISSUES = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    issues(first: 100, orderBy: {field: UPDATED_AT, direction: DESC}) {
      pageInfo { hasNextPage }
      nodes {
        number title state url body
        closedByPullRequestsReferences(first: 10, includeClosedPrs: true) {
          pageInfo { hasNextPage }
          nodes { number url state }
        }
      }
    }
  }
}"""


def git_origin(root: Path) -> str:
    """Use Git's fetch URL, including URL rewrites, for issues and checkpoints."""
    # A remote can have several URLs. Git fetch uses the first, whereas
    # git config --get returns the last. get-url resolves this locally.
    result = subprocess.run(
        ["git", "remote", "get-url", "origin"],
        cwd=root,
        capture_output=True,
        timeout=10,
    )
    if result.returncode == 2:  # No such remote.
        return ""
    if result.returncode or result.stderr:
        raise ValueError("Could not determine the project's Git origin.")
    return os.fsdecode(result.stdout).removesuffix("\n")


def github_repository(origin: str) -> str | None:
    match = re.fullmatch(
        r"(?:https://github\.com(?::443)?/|git@github\.com:|ssh://git@github\.com(?::22)?/)"
        r"([\w.-]+)/([\w.-]+?)(?:\.git)?/?",
        origin,
        flags=re.ASCII | re.IGNORECASE,
    )
    return "/".join(match.groups()) if match else None


def _github(origin: str, gaps: list[str]) -> list:
    repository = github_repository(origin)
    if not repository:
        raise ValueError("No GitHub origin. Supply a local issue export.")
    owner, repo = repository.split("/")
    result = subprocess.run(
        [
            "gh",
            "api",
            "graphql",
            "--hostname",
            "github.com",
            "-f",
            f"query={_ISSUES}",
            "-f",
            f"owner={owner}",
            "-f",
            f"name={repo}",
        ],
        capture_output=True,
        text=True,
        timeout=45,
        env={**os.environ, "GH_PROMPT_DISABLED": "1"},
    )
    response = json.loads(result.stdout) if result.returncode == 0 else {}
    if not isinstance(response, dict) or not response or response.get("errors"):
        raise ValueError("GitHub query failed. Check gh authentication and repository access.")
    page = response["data"]["repository"]["issues"]
    if page["pageInfo"]["hasNextPage"]:
        gaps.append("GitHub results cover only the 100 most recently updated issues.")
    return page["nodes"]


def _issue_items(rows: list, gaps: list[str]) -> list[dict]:
    """Normalize fresh exports and verify normalized records on resume."""
    items = []
    seen = set()
    if not isinstance(rows, list):
        raise ValueError("Expected an array of issues.")
    for row in rows:
        if "pull_request" in row:
            raise ValueError("Exclude pull requests from the issue export.")
        number, title, state = row["number"], row["title"], row["state"]
        if (
            type(number) is not int
            or number <= 0
            or number in seen
            or not isinstance(title, str)
            or not title.strip()
            or state not in ("OPEN", "CLOSED")
            or not isinstance(row.get("url", ""), str)
            or not isinstance(row.get("body", ""), str)
        ):
            raise ValueError("Expected issue number, title, OPEN or CLOSED state and text fields.")
        seen.add(number)
        prs = row.get("closedByPullRequestsReferences", [])
        if isinstance(prs, dict):
            if prs["pageInfo"]["hasNextPage"]:
                gaps.append(f"Issue #{number} has more than ten linked pull requests.")
            prs = prs["nodes"]
        if not isinstance(prs, list) or any(
            not isinstance(pr, dict)
            or type(pr.get("number")) is not int
            or pr["number"] <= 0
            or pr.get("state", "OPEN") not in ("OPEN", "CLOSED", "MERGED")
            or not isinstance(pr.get("url", ""), str)
            for pr in prs
        ):
            raise ValueError(f"Invalid pull requests for issue #{number}.")
        items.append(
            {
                "number": number,
                "title": title,
                "state": state,
                "url": row.get("url", ""),
                "body": row.get("body", ""),
                "closedByPullRequestsReferences": prs,
            }
        )
    return items


def issues(root: Path, source: str, origin: str | None = None) -> dict:
    """Read a gh issue list JSON export or query the checkout's GitHub origin."""
    gaps = []
    try:
        if source == "auto":
            rows = _github(git_origin(root) if origin is None else origin, gaps)
        else:
            rows = json.loads(Path(source).read_bytes())
        items = _issue_items(rows, gaps)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        gaps.append(f"Issue evidence unavailable. {exc}")
        return {"status": "unavailable", "items": [], "gaps": gaps}
    return {"status": "partial" if gaps else "complete", "items": items, "gaps": gaps}


def _run(argv: list[str], name: str) -> tuple[int | None, str, int]:
    """Keep a bounded tail while draining the test process, including during teardown."""
    tail = bytearray()
    total = 0
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:

        def drain():
            nonlocal total
            for chunk in iter(lambda: proc.stdout.read(8192), b""):
                total += len(chunk)
                tail.extend(chunk)
                del tail[:-_LOG_LIMIT]

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            code = proc.wait(timeout=600)
        except subprocess.TimeoutExpired:
            code = None
            proc.kill()
            subprocess.run(
                ["docker", "rm", "--force", name], capture_output=True, timeout=15, check=True
            )
        reader.join()
    return code, tail.decode("utf-8", errors="replace"), total - len(tail)


def _runner_options(args: list[str], variable: str) -> list[str] | None:
    """Include options supplied through an explicit environment assignment."""
    options = []
    for arg in args:
        if arg.startswith(f"{variable}="):
            try:
                options.extend(shlex.split(arg.partition("=")[2]))
            except ValueError:
                return None
        else:
            options.append(arg)
    return options


def _go_verbose(args: list[str]) -> bool:
    """Distinguish explicit verbosity from an option value such as -ldflags -v."""
    words = iter(args)
    for word in words:
        if word in _GO_VERBOSE:
            return True
        # An unfamiliar option might consume the next word.
        if word.startswith("-") and "=" not in word and not _GO_SWITCH.fullmatch(word):
            next(words, None)
    return False


def _go_supported(args: list[str]) -> bool:
    # Benchmarks suppress the empty-selection warning. Conflicting verbosity
    # options can hide skips. Leave these commands and their output alone.
    options = _runner_options(args, "GOFLAGS")
    if options is None or not _go_verbose(args):
        return False
    for i, arg in enumerate(options):
        if arg in _GO_VERBOSE:
            continue
        flag, sep, value = arg.partition("=")
        if arg in {"-args", "--args", "--"} or flag in {"-h", "--h", "-help", "--help"}:
            return False
        # Dry runs and compile-only commands never enter a test. Go boolean
        # flags accept a value only after '='.
        if flag in {"-n", "--n", "-c", "--c"} and value not in _GO_FALSE:
            return False
        if re.match(r"--?(?:test\.)?(?:bench|list|v|json|testlogfile)(?:=|$)", arg):
            return False
        if not sep and i + 1 < len(options):
            value = options[i + 1]
        if re.fullmatch(r"--?(?:test\.)?run", flag) and value == "^$":
            return False
        if re.fullmatch(r"--?(?:test\.)?count", flag):
            # Go accepts zero in several bases and as a separate argument.
            try:
                if int(value, 10 if value.isdecimal() else 0) <= 0:
                    return False
            except ValueError:
                return False
    return True


def _go_command(args: list[str], filename: str) -> list[str]:
    """Ask verbose Go tests for framed events and a fresh log in each package."""
    if not _go_supported(args):
        return args
    # Pass both probes directly to the test binary. Leave all user arguments
    # intact, including any -v consumed by a linker, compiler or test filter.
    return [*args, "-args", "-test.v=test2json", f"-test.testlogfile={filename}"]


def _go_test_dirs(files: list[str]) -> set[Path]:
    return {Path(f).parent for f in files if f.endswith("_test.go")}


def _go_logs(root: Path, files: list[str], filename: str) -> int:
    # M.Run starts the testing package's action log. A TestMain that just
    # prints a transcript creates no log. Retain only the number of headers.
    header = b"# test log\n"
    count = 0
    for directory in _go_test_dirs(files):
        path = root / directory / filename
        try:
            if path.resolve() == path and path.is_file():
                with path.open("rb") as stream:
                    count += stream.read(len(header)) == header
        except (OSError, RuntimeError):
            continue
    return count


def _go_result(code: int, output: str, logs: int) -> tuple[bool, list[str]]:
    # test2json framing distinguishes a runner event from ordinary output.
    # A cached package can replay individual results. Require a timed run.
    started = set()
    packages = 0
    saw_case = skipped = empty = False
    case_failed = contradiction = False
    ran = failed = incomplete = ambiguous = False
    for line in output.splitlines():
        # In local directory mode (no package argument) this may be the
        # only indication that a selector matched nothing.
        if "testing: warning: no tests to run" in line:
            empty = True
        # TestMain can ignore m.Run's return code. Keep failures even
        # for subtests and when a different case supplies the paired RUN.
        if re.search(r"\x16(?:[ \t]*--- FAIL: |FAIL$)", line):
            case_failed = failed = True
        # Progress output without a newline can precede any framed event.
        # Count skips independently of a matching start or result.
        if re.search(r"\x16[ \t]*--- SKIP: ", line):
            skipped = True
        if match := re.search(r"\x16=== RUN +((?:Test|Example|Fuzz)\S*)$", line):
            started.add(match[1])
        elif match := re.search(r"\x16--- (?:PASS|FAIL): (\S+) \([\d.]+s\)$", line):
            saw_case |= match[1] in started
        elif re.match(r"^\x16?(?:ok|FAIL|\?)\s+\S+\s+", line):
            # Go also frames the timed package summary on failure.
            line = line.removeprefix("\x16")
            failed |= line.startswith("FAIL")
            incomplete |= line.endswith(("[build failed]", "[setup failed]"))
            # Every timed package consumes one log, even if the selector matched
            # nothing. Its header cannot also vouch for a printed package result.
            timed = re.fullmatch(r"(?:ok|FAIL)\s+\S+\s+[\d.]+s(?:\s+(.*))?", line)
            if timed:
                packages += 1
                contradiction |= case_failed and line.startswith("ok")
                case_failed = False
                suffix = timed[1] or ""
                empty |= "[no tests to run]" in suffix
                eligible = not empty and (not suffix or suffix.startswith("coverage:"))
                # A package log proves M.Run started, but cannot distinguish a
                # printed PASS followed by a real skip from a mixed package.
                ambiguous |= eligible and saw_case and skipped
                ran |= eligible and saw_case and not skipped
                # Only a timed result consumes this package's log.
                skipped = empty = False
            started.clear()
            saw_case = False
    gaps = ["Some Go packages failed to build or start."] if incomplete else []
    if packages != logs:
        gaps.append("Go results lack matching test runner logs from this run.")
    if ambiguous and not ran:
        gaps.append("Go results mix skips and apparent executions in the same package.")
    if contradiction or (failed and not code):
        gaps.append("Go reported a failure despite a successful package result or exit code.")
        return False, gaps
    return ran and packages == logs, gaps


def _unittest_skips_match(tests: dict, methods: int, skipped: int, problems: int) -> bool:
    """Count methods once even when several subtests skip or fail."""
    finished = tests.get("unittest_completed", 0) + tests.get("unittest_unobserved", 0)
    if finished > methods or (finished == methods and tests.get("unittest_body_failures")):
        return False
    if "unittest_skipped_methods" not in tests:
        # Older checkpoints counted events only. If skips could cover every
        # method, they cannot establish a completion. Nor can we attribute
        # all skips to fixtures when every method claims to have finished.
        if skipped and finished and (skipped >= methods or finished == methods):
            return False
        return finished + skipped + problems >= methods

    skipped_methods = tests["unittest_skipped_methods"]
    events = skipped - tests["unittest_fixture_skips"]
    if events < skipped_methods or (events and not skipped_methods):
        return False
    # One method can both skip and fail subtests. Each method without a
    # completion or a skip needs at least one reported failure or error.
    remaining = methods - finished - skipped_methods
    return 0 <= remaining <= problems


def _unittest_result(code: int, output: str, tests: dict) -> tuple[bool, list[str]]:
    # The runner writes to stderr. Buffered stdout can follow the verdict
    # in Docker's combined log. Never choose between competing summaries.
    summaries = list(
        re.finditer(
            r"^Ran (\d{1,12}) tests? in [\d.]+s\s+(OK|FAILED)(?: \(([^)\n]*)\))?[ \t\r]*$",
            output,
            re.M,
        )
    )
    if len(summaries) != 1 or summaries[0][2] != ("FAILED" if code else "OK"):
        return False, []
    summary = summaries[0]
    counts = dict(re.findall(r"(?:^|, )(skipped|errors|failures)=(\d{1,12})\b", summary[3] or ""))
    methods = int(summary[1])
    if methods != tests.get("unittest_methods", 0):
        return False, ["Unittest method count lacks a matching result from this run."]
    skipped = int(counts.get("skipped", 0))
    problems = int(counts.get("failures", 0)) + int(counts.get("errors", 0))
    if not code and problems:
        return False, ["Unittest reported success despite failures or errors."]
    completed = tests.get("unittest_completed", 0)
    confirmed = tests.get("unittest_body_failures", 0)
    unobserved = tests.get("unittest_unobserved", 0)
    if confirmed > problems or not _unittest_skips_match(tests, methods, skipped, problems):
        return False, ["Unittest outcomes do not match the runner summary."]
    ran = methods > 0 and (completed > 0 or confirmed > 0)
    if (
        not ran
        and skipped
        and not problems
        and re.search(r"^  \w+ \(.+\) .+ \.\.\. skipped ", output[: summary.start()], re.M)
    ):
        return False, [
            "unittest entered a method but reported only skipped subtests. "
            "The output does not show whether another subtest passed."
        ]
    gaps = ["Some unittest failures lack evidence of a test body."] if problems > confirmed else []
    if unobserved:
        gaps.append("Unittest reported a completion without observed test method entry.")
    return ran, gaps


def _runner(command: list[str]) -> str:
    args = command
    if args and Path(args[0]).name == "env":
        args = args[1:]
        while args and re.match(r"[A-Za-z_]\w*=", args[0]):
            args = args[1:]
    if not args:
        return ""
    tool = Path(args[0]).name
    if tool == "go" and args[1:2] == ["test"]:
        return "go"
    module = re.fullmatch(r"python(?:3(?:\.\d+)?)?", tool) and args[1:2] == ["-m"]
    if module and args[2:3] == ["unittest"]:
        return "unittest"
    if tool == "pytest" or (module and args[2:3] == ["pytest"]):
        return "pytest"
    return ""


def _unstyled(output: str) -> str:
    # Drop terminal styling only for parsing. The checkpoint keeps the original log.
    return re.sub(r"\x1b\[[0-9;:]*m", "", output)


def assertion_failures(tests: dict, source: str) -> list[str]:
    """Name the failing cases that reached this line, regardless of the predicted input."""
    if (
        not source
        or tests["status"] != "failed"
        or tests.get("omitted_bytes")
        or _eligible_runner(tests["command"]) != "pytest"
    ):
        return []
    output = _unstyled(tests["output"])
    # Short tracebacks can show a caret line and a bare AssertionError when
    # pytest did not rewrite the helper's assertions.
    # check_sources accepts decimal spellings such as :004. Pytest prints
    # :4. Normalize only the line number and keep the cited path literal.
    path, _, number = source.rpartition(":")
    if not path or not number.isdecimal():
        return []
    try:
        line = int(number)
    except ValueError:
        return []
    if not line:
        return []
    ref = re.escape(f"{path}:{line}")
    assertion = re.compile(
        rf"^{ref}: (?:AssertionError\b|in \w+\n"
        r"[ \t]+assert .+\n(?:[ \t]+[~^]+\n)?E[ \t]+(?:AssertionError\b|assert ))",
        re.M,
    )
    failures = []
    for case, trace in _pytest_traces(output, tests.get("pytest_failures", [])):
        # The summary names the collected test. A later frame can identify
        # a failed assertion in a helper, possibly in another module.
        first = re.search(r"^(.+?):\d+:[ \t]*(?:in \w+|AssertionError\b.*)?$", trace, re.M)
        if not first or not assertion.search(trace):
            continue
        node = f"{first[1]}::{case}"
        if re.search(rf"^FAILED {re.escape(node)}(?:\s|$)", output, re.M):
            failures.append(node)
    return failures


def _failure_id(name: str, trace: str) -> str:
    """Match the JUnit case name and traceback without saving another copy of the log."""
    data = json.dumps([name, _unstyled(trace).strip()]).encode()
    return hashlib.sha256(data).hexdigest()


def _pytest_traces(output: str, failures: list[str]) -> Iterator[tuple[str, str]]:
    """Require both a runner failure record and a frame in the method or teardown."""
    remaining = Counter(failures)
    # pytest reports unittest setUp failures as FAILED, even though the body
    # never ran. Neither the case heading nor the final FAILED line is a frame.
    sections = re.split(r"^=+ FAILURES =+$", output, maxsplit=1, flags=re.M)
    if len(sections) != 2:
        return
    section = re.split(r"^=+ .+ =+$", sections[1], maxsplit=1, flags=re.M)[0]
    parts = re.split(r"^_{2,} (.+) _{2,}$", section, flags=re.M)
    for title, block in zip(parts[1::2], parts[2::2], strict=True):
        name, bracket, params = title.partition("[")
        method = name.rsplit(".", 1)[-1]
        # Short tracebacks name the frame. Long ones show the definition.
        # Captured output and the JUnit destination footer are outside the trace.
        footer = r"^-+ (?:Captured |generated xml file: .+ -+$)"
        trace = re.split(footer, block, maxsplit=1, flags=re.M)[0]
        frame = re.search(r"^(?:.+:\d+: in (\w+)$|>?[ \t]+(?:async )?def (\w+)\()", trace, re.M)
        if not frame or (frame[1] or frame[2]) not in (method, "tearDown", "asyncTearDown"):
            continue
        key = _failure_id(method + bracket + params, trace)
        if remaining[key]:
            remaining[key] -= 1
            yield name.replace(".", "::") + bracket + params, trace


def _read_report(report: Path, limit: int) -> bytes:
    try:
        if report.is_symlink() or not report.is_file():
            return b""
        with report.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError:
        return b""
    return data if len(data) <= limit else b""


def _unittest_counts(report: Path) -> dict[str, int]:
    data = _read_report(report, 77)  # Six 12-digit counts and five spaces.
    if not re.fullmatch(rb"(?:\d{1,12} ){5}\d{1,12}", data):
        return {}
    return dict(zip(_UNITTEST_COUNTS, map(int, data.split()), strict=True))


def _junit_trace(trace: str, output: str) -> str:
    # Pytest escapes ANSI styling in comparison lines as #x1B in XML.
    # Styling can follow a diff marker. Restore it only when the terminal
    # printed the same text and color codes together.
    def restore(match):
        line = match[0].replace("#x1B[", "\x1b[")
        return line if line in output else match[0]

    return re.sub(r"^E[ \t].*#x1B\[.*$", restore, trace, flags=re.M)


def _pytest_cases(report: Path, marker: str, output: str = "") -> dict:
    """Count all passes, but only credit cases this run observed entering the body."""
    data = _read_report(report, 4 * 1024 * 1024)
    try:
        # Pytest emits UTF-8 without DTDs.
        if b"<!" in data or b"\0" in data:
            return {}
        suites = ElementTree.fromstring(data.decode("utf-8"))
    except (ValueError, ElementTree.ParseError):
        return {}
    if suites.tag != "testsuites":
        return {}
    passes = observed = 0
    failures = []
    for case in suites.findall("./testsuite/testcase"):
        name = case.get("name")
        if not name:
            continue
        entered = any(
            prop.get("name") == marker and prop.get("value") == "entered"
            for prop in case.findall("./properties/property")
        )
        if trace := case.findtext("failure"):
            if entered:
                failures.append(_failure_id(name, _junit_trace(trace, output)))
        elif all(item.tag in {"properties", "system-out", "system-err"} for item in case):
            passes += 1
            observed += entered
    return {
        "pytest_passes": passes,
        "pytest_observed_passes": observed,
        "pytest_failures": failures,
    }


def _image_pythonpath(image: str) -> str | None:
    """Read just the local image's Python search path, without starting a container."""
    template = (
        '{{range .Config.Env}}{{if eq (index (split . "=") 0) "PYTHONPATH"}}'
        "{{json .}}{{println}}{{end}}{{end}}"
    )
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", template, "--", image],
        capture_output=True,
        timeout=10,
        check=True,
    )
    if not result.stdout.strip():
        return None
    path = json.loads(result.stdout)
    if not isinstance(path, str) or not path.startswith("PYTHONPATH="):
        raise ValueError("Cannot determine the image's Python search path.")
    return path.removeprefix("PYTHONPATH=")


def _pytest_env(image: str, program: str, args: list[str], directory: str) -> list[str]:
    """Add the probe to the effective import path, preserving an explicit env prefix."""
    override = None
    if Path(program).name == "env":
        for i, arg in enumerate(args):
            if not re.match(r"[A-Za-z_]\w*=", arg):
                break
            if arg.startswith("PYTHONPATH="):
                override = i
    if override is not None:
        args[override] = f"PYTHONPATH={directory}:" + args[override].removeprefix("PYTHONPATH=")
        return []
    old = _image_pythonpath(image)
    return ["--env", f"PYTHONPATH={directory}" + (f":{old}" if old is not None else "")]


def _pytest_addopts(path: Path) -> list[str] | None:
    """Read pytest's options without treating comments or other tools as pytest flags."""
    if path.resolve() != path or not path.is_file():
        return None
    with path.open("rb") as stream:
        content = stream.read(1024 * 1024 + 1)
    if len(content) > 1024 * 1024:
        return None
    try:
        text = content.decode("utf-8")
        if path.suffix == ".toml":
            settings = tomllib.loads(text)
            if path.name == "pyproject.toml":
                settings = settings.get("tool", {})
            section = settings.get("pytest", {})
            options = section.get("ini_options", section).get("addopts", [])
        else:
            config = configparser.ConfigParser(interpolation=None, strict=False)
            config.read_string(text)
            key = "tool:pytest" if path.name == "setup.cfg" else "pytest"
            options = config.get(key, "addopts", fallback="")
        if isinstance(options, str):
            return shlex.split(options)
        if isinstance(options, list) and all(isinstance(arg, str) for arg in options):
            return options
    except (AttributeError, ValueError, configparser.Error, RecursionError):
        pass
    return None


def _can_add_junit(args: list[str], files: Iterable[Path]) -> bool:
    """Never override a supplied destination. Decline ambiguous external options."""
    options = _runner_options(args, "PYTEST_ADDOPTS")
    if options is None:
        return False
    setting = re.compile(r"--junit-?xml|no:junitxml")
    no_calls = {
        "-h",
        "--help",
        "-V",
        "--version",
        "--markers",
        "--fixtures",
        "--funcargs",
        "--fixtures-per-test",
        "--co",
        "--collect-only",
        "--collectonly",
        "--setup-only",
        "--setuponly",
        "--setup-plan",
        "--setupplan",
    }

    def supported(values: list[str]) -> bool:
        return not any(
            arg in no_calls or arg.startswith(("-c", "--config-file", "@")) or setting.search(arg)
            for arg in values
        )

    if not supported(options):
        return False
    configs = {
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "pyproject.toml",
        "tox.ini",
        "setup.cfg",
    }
    for path in files:
        if path.name in configs:
            configured = _pytest_addopts(path)
            if configured is None or not supported(configured):
                return False
    return True


def _eligible_runner(command: list[str], files: Iterable[Path] = ()) -> str:
    """Use the same eligibility rules when collecting and replaying runner evidence."""
    runner = _runner(command)
    args = command[1:]
    if runner == "pytest" and not _can_add_junit(args, files):
        return ""
    if runner == "go" and not _go_supported(args):
        return ""
    if runner == "unittest" and {"-h", "--help"}.intersection(args):
        return ""
    return runner


def _execution(tests: dict) -> tuple[bool, list[str]]:
    """Separate evidence of executed cases from the command's overall exit code."""
    command, code, output = tests["command"], tests["exit_code"], _unstyled(tests["output"])
    if code not in (0, 1) or not output.strip() or not command:
        return False, []
    runner = _runner(command)
    if runner == "go":
        ran, gaps = _go_result(code, output, tests.get("go_logs", 0))
        # Unlike Python's per-method evidence, a Go log header only proves
        # M.Run started. The discarded prefix may contain the only skip.
        return ran and not tests.get("omitted_bytes"), gaps
    if runner == "unittest":
        return _unittest_result(code, output, tests)
    if runner == "pytest":
        summary = output.strip().splitlines()[-1].strip("= ")
        verdicts = re.findall(
            r"^=*[ \t]*(\d{1,12} \w+(?:, \d{1,12} \w+)* in [\d.]+s(?: \([\d:]+\))?)[ \t=]*$",
            output.strip(),
            re.M,
        )
        if verdicts != [summary]:
            return False, []
        counts = {name: int(n) for n, name in re.findall(r"\b([1-9]\d*) (\w+)", summary)}
        results = set(counts)
        errors = results & {"error", "errors"}
        if bool(code) != bool(errors or "failed" in results):
            return False, []
        gaps = ["pytest also reported errors outside test calls."] if errors else []
        failures = tests.get("pytest_failures", [])
        if not code and failures:
            return False, ["Pytest reported success despite a recorded JUnit failure."]
        failed = counts.get("failed", 0)
        confirmed = sum(1 for _ in _pytest_traces(output, failures)) if failed else 0
        if failed != len(failures) or failed != confirmed:
            gaps.append("Some pytest failures lack a matching JUnit record and test body.")
        # XPASS ran. XFAIL can also mean a test was marked xfail(run=False).
        # A collection hook can print a successful summary and exit before
        # running anything. Require matching cases from pytest's own report.
        passed = counts.get("passed", 0) + counts.get("xpassed", 0)
        runner_count = tests.get("pytest_passes", 0)
        if passed != runner_count:
            gaps.append("Pytest pass count lacks a matching JUnit report from this run.")
        observed = tests.get("pytest_observed_passes", 0)
        if observed < runner_count:
            gaps.append("Some pytest passes lack evidence of test method entry.")
        supported = passed == runner_count and observed > 0
        return bool(confirmed or supported), gaps
    return False, []


def _unconfirmed(code: int) -> str:
    return f"Test command exited {code}. The retained output does not confirm a test ran."


def _runner_diagnostic(output: str) -> bool:
    """Recognize standalone startup errors, including Docker's optional help line."""
    message = output.strip().lower()
    if message.startswith("docker: "):
        message, _, trailer = message.partition("\n")
        if trailer and not re.fullmatch(r"(?:see|run) ['\"]?docker run[^\n]*", trailer.strip()):
            return False
    elif "\n" in message or not message.startswith(
        ("cannot connect to ", "permission denied while trying to ", "no space left on device")
    ):
        return False
    return any(
        text in message
        for text in (
            "connect to the docker api",
            "connect to the docker daemon",
            "no space left on device",
        )
    )


def _status(tests: dict) -> tuple[str, list[str]]:
    code, output = tests["exit_code"], tests["output"]
    if code is None:
        return "timeout", ["Project tests exceeded 600 seconds."]
    # A test can quote a Docker or filesystem diagnostic in its assertion.
    # Check the runner's own results before interpreting the combined log.
    ran, gaps = _execution(tests)
    # Keep the original diagnostic for incomplete transcripts, even when
    # the command did not allow Payne to collect independent evidence.
    if ran and _eligible_runner(tests["command"]):
        return ("failed" if code else "passed"), gaps
    if code == 125 and "bind source path does not exist" in output:
        return "unavailable", ["Set TMPDIR to a directory shared with Docker."]
    started = tests.get("go_logs") or "unittest_methods" in tests or "pytest_passes" in tests
    if code and not started and not tests.get("omitted_bytes") and _runner_diagnostic(output):
        return "unavailable", ["Runner access or storage failure. See the recorded test output."]
    if code in (125, 126, 127):
        return "unavailable", [f"Docker or the test executable failed to start (exit {code})."]
    return "inconclusive", gaps or [_unconfirmed(code)]


def _outcome(tests: dict) -> tuple[str, list[str]]:
    status, gaps = _status(tests)
    omitted_bytes = tests.get("omitted_bytes", 0)
    if omitted_bytes:
        gaps.append(
            f"The 16 KiB test log omits {omitted_bytes} earlier bytes. "
            "Build, setup or test results may be missing."
        )
    return status, gaps


def _invocation_id(image: str, command: list[str]) -> str:
    """Detect changes to the image name or any argument, including test selectors."""
    return hashlib.sha256(json.dumps([image, command]).encode()).hexdigest()


def current_tests(tests: dict) -> dict:
    """Keep historical Python observations separate from evidence we can still credit."""
    if (
        tests["status"] in {"passed", "failed"}
        and ("unittest_methods" in tests or "pytest_passes" in tests)
        and tests.get("probe_sha256") != hashlib.sha256(_PROBE.read_bytes()).hexdigest()
    ):
        gap = "An older Python probe could count a wrapper without running the test. Collect again."
        return dict(tests, status="inconclusive", gaps=[*tests["gaps"], gap])
    return tests


def project_tests(root: Path, inventory: dict, image: str, command: list[str]) -> dict:
    """Run documented argv against a disposable copy. A failed suite is still evidence."""
    result = {"command": command, "image": image, "exit_code": None, "output": ""}
    try:
        if (
            not image
            or image.startswith("-")
            or not isinstance(command, list)
            or not command
            or not all(isinstance(arg, str) for arg in command)
            or not command[0]
        ):
            raise ValueError("Supply a local Docker image and documented test command.")
        with verified_snapshot(root, inventory) as tmp, ExitStack() as cleanup:
            name = f"payne-{uuid.uuid4().hex}"
            args = command[1:]
            runner = _eligible_runner(command, (tmp / path for path in inventory["files"]))
            report = None
            options = []
            if runner in ("unittest", "pytest"):
                probe = _PROBE.read_bytes()
                result["probe_sha256"] = hashlib.sha256(probe).hexdigest()
            if runner == "go":
                args = _go_command(args, f".{name}.log")
            elif runner == "unittest":
                report = tmp / f".{name}.count"
                start = args.index("-m")
                args[start : start + 2] = ["-c", probe.decode("utf-8"), report.name]
            elif runner == "pytest":
                # Keep the plugin outside the inventoried project. Its fresh module
                # name is also the JUnit property that ties entry to this invocation.
                module = name.replace("-", "_")
                folder = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir=tmp.parent)))
                (folder / f"{module}.py").write_bytes(probe)
                options = _pytest_env(image, command[0], args, f"/{name}")
                options.extend(["--mount", f"type=bind,src={folder},dst=/{name},readonly"])
                report = tmp / f".{name}.xml"
                end = args.index("--") if "--" in args else len(args)
                args[end:end] = ["-p", module, f"--junit-xml={report.name}"]
            code, output, omitted = _run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--name",
                    name,
                    "--pull=never",
                    "--network=none",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--pids-limit=512",
                    "--user",
                    f"{os.getuid()}:{os.getgid()}",
                    "--env",
                    "HOME=/tmp",
                    "--mount",
                    f"type=bind,src={tmp},dst=/project",
                    *options,
                    "--workdir",
                    "/project",
                    "--entrypoint",
                    command[0],
                    image,
                    *args,
                ],
                name,
            )
            if code in (0, 1):
                if runner == "go" and args != command[1:]:
                    result["go_logs"] = _go_logs(tmp, inventory["files"], f".{name}.log")
                elif runner == "unittest":
                    result.update(_unittest_counts(report))
                elif report is not None:
                    result.update(_pytest_cases(report, module, output))
        result.update(exit_code=code, output=output, omitted_bytes=omitted)
        result["invocation_sha256"] = _invocation_id(image, command)
        status, gaps = _outcome(result)
        return dict(result, status=status, gaps=gaps)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return dict(result, status="unavailable", gaps=[f"Isolated tests unavailable. {exc}"])


def _valid_gaps(gaps: list, required: bool) -> bool:
    return (
        isinstance(gaps, list)
        and bool(gaps) == required
        and all(isinstance(gap, str) and gap.strip() for gap in gaps)
    )


def _valid_tests(tests: dict, files: Iterable[Path] = ()) -> bool:
    command, image = tests["command"], tests["image"]
    code, output, status = tests["exit_code"], tests["output"], tests["status"]
    omitted = tests.get("omitted_bytes", 0)
    if (
        not isinstance(command, list)
        or not all(isinstance(arg, str) for arg in command)
        or not isinstance(image, str)
        or not isinstance(output, str)
        or (code is not None and type(code) is not int)
        or type(omitted) is not int
        or omitted < 0
    ):
        return False
    # Earlier checkpoints have no checksum. Both formats still need a
    # command and configuration that permit the recorded observations.
    if "invocation_sha256" in tests and tests["invocation_sha256"] != _invocation_id(
        image, command
    ):
        return False
    runner = _eligible_runner(command, files)
    counts = set(_UNITTEST_COUNTS).intersection(tests)
    if counts and counts not in (set(_UNITTEST_COUNTS[:4]), set(_UNITTEST_COUNTS)):
        return False
    cases = {"pytest_passes", "pytest_observed_passes", "pytest_failures"}
    if cases.intersection(tests) and not cases.issubset(tests):
        return False
    for field, owner in (
        ("pytest_passes", "pytest"),
        ("pytest_observed_passes", "pytest"),
        *((count, "unittest") for count in counts),
        ("go_logs", "go"),
    ):
        if field in tests and (
            runner != owner
            or code not in (0, 1)
            or type(tests[field]) is not int
            or tests[field] < 0
        ):
            return False
    if "pytest_failures" in tests:
        failures = tests["pytest_failures"]
        if (
            tests["pytest_observed_passes"] > tests["pytest_passes"]
            or not isinstance(failures, list)
            or not all(isinstance(f, str) and re.fullmatch(r"[0-9a-f]{64}", f) for f in failures)
        ):
            return False
    if status == "unavailable" and code is None:
        # No container started. Preserve the original preparation error.
        return not output and not omitted and _valid_gaps(tests["gaps"], True)
    if not command or not command[0] or not image or image.startswith("-"):
        return False
    # An older full buffer cannot establish whether earlier lines were lost.
    full = len(output.encode()) >= _LOG_LIMIT
    if (full and "omitted_bytes" not in tests) or (omitted and not full):
        return False
    expected, gaps = _outcome(tests)
    if status != expected:
        return False
    # Older short logs used a single explanation for every inconclusive run.
    if "omitted_bytes" not in tests and status == "inconclusive" and code is not None:
        return tests["gaps"] in (gaps, [_unconfirmed(code)])
    return tests["gaps"] == gaps


def validate_collection(state: dict, root: Path, files: list[str]) -> None:
    """Check stored facts before trusting either the status or the gap list."""
    try:
        saved = state["issues"]
        status, items = saved["status"], saved["items"]
        if (
            status not in ("complete", "partial", "unavailable")
            or not _valid_gaps(saved["gaps"], status != "complete")
            or (status == "unavailable" and items)
            or _issue_items(items, []) != items
        ):
            raise ValueError("Inconsistent issue records")
        # Use the current inventory. Only directories with test files can
        # supply Go log headers, and project settings can rule out JUnit.
        tests = state["tests"]
        if not _valid_tests(tests, (root / path for path in files)) or (
            tests.get("go_logs") and tests["go_logs"] > len(_go_test_dirs(files))
        ):
            raise ValueError("Inconsistent test records")
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid collection evidence ({exc}). Start a fresh assessment.") from exc
