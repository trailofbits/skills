"""Gather issue history and project test evidence without editing the checkout."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path

_LOG_LIMIT = 16_384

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


def _github(root: Path, gaps: list[str]) -> list:
    origin = subprocess.run(
        ["git", "config", "--get", "remote.origin.url"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.strip()
    match = re.fullmatch(
        r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
        r"([\w.-]+)/([\w.-]+?)(?:\.git)?/?",
        origin,
    )
    if not match:
        raise ValueError("No GitHub origin. Supply a local issue export.")
    owner, repo = match.groups()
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


def issues(root: Path, source: str) -> dict:
    """Read a gh issue list JSON export or query the checkout's GitHub origin."""
    gaps = []
    try:
        rows = _github(root, gaps) if source == "auto" else json.loads(Path(source).read_bytes())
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


def _go_result(code: int, output: str) -> tuple[bool, list[str]]:
    # Each package has its own cache status. Cached logs replay individual PASS lines.
    saw_case = ran = failed = incomplete = False
    for line in output.splitlines():
        if re.fullmatch(r"--- (?:PASS|FAIL): (?:Test|Example|Fuzz)\S* \([\d.]+s\)", line):
            saw_case = True
        elif re.match(r"^(?:ok|FAIL|\?)\s+\S+\s+", line):
            failed |= line.startswith("FAIL")
            incomplete |= line.endswith(("[build failed]", "[setup failed]"))
            if saw_case and re.fullmatch(r"(?:ok|FAIL)\s+\S+\s+[\d.]+s(?:\s+coverage:.*)?", line):
                ran = True
            saw_case = False
    gaps = ["Some Go packages failed to build or start."] if incomplete else []
    return ran and (code != 0 or not failed), gaps


def _unittest_result(code: int, output: str) -> tuple[bool, list[str]]:
    result = "FAILED" if code else "OK"
    summary = re.search(
        rf"^Ran (\d{{1,12}}) tests? in [\d.]+s\s+{result}(?: \(([^)]*)\))?"
        r"\s*(?:\Z|(?:Stdout|Stderr):\n)",
        output,
        re.M,
    )
    if not summary:
        return False, []
    counts = dict(re.findall(r"(?:^|, )(skipped|errors|failures)=(\d{1,12})\b", summary[2] or ""))
    methods = int(summary[1])
    skipped = int(counts.get("skipped", 0))
    problems = int(counts.get("failures", 0)) + int(counts.get("errors", 0))
    # Both exceptions and assertions in setUp count toward "Ran". Match each
    # traceback to its own test. Reaching tearDown also implies the body ran.
    confirmed = 0
    for block in re.split(r"^(?:ERROR|FAIL): ", output[: summary.start()], flags=re.M)[1:]:
        method = re.match(r"(\w+) \(", block)
        if not method or method[1] in {
            "setUpClass",
            "setUpModule",
            "tearDownClass",
            "tearDownModule",
        }:
            continue
        frames = set(re.findall(r'^  File ".*", line \d+, in (\w+)$', block, re.M))
        if frames & {method[1], "tearDown", "asyncTearDown"}:
            confirmed += 1
    # "Ran" counts methods. Skips and failures can count individual subtests,
    # so the summary supplies only a lower bound. Look for a passed method too.
    detail = output[: summary.start()]
    passed = re.search(r"^\w+ \(.+\) \.\.\. ok$", detail, re.M) or re.search(
        r"^[sFxuE]*\.[.sFxuE]*\n(?:-{70}|={70})$", detail, re.M
    )
    ran = methods > 0 and (methods > skipped + problems or confirmed > 0 or bool(passed))
    if (
        not ran
        and skipped
        and not problems
        and re.search(r"^  \w+ \(.+\) .+ \.\.\. skipped ", detail, re.M)
    ):
        return False, [
            "unittest entered a method but reported only skipped subtests. "
            "The output does not show whether another subtest passed."
        ]
    gaps = ["Some unittest failures lack evidence of a test body."] if problems > confirmed else []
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


def assertion_seen(tests: dict, source: str) -> bool:
    """A suite or named case can pass without reaching the cited assertion."""
    if (
        not source
        or tests["status"] != "failed"
        or tests.get("omitted_bytes")
        or _runner(tests["command"]) != "pytest"
    ):
        return False
    output = _unstyled(tests["output"])
    path = re.escape(source.rpartition(":")[0])
    if not re.search(rf"^FAILED {path}::", output, re.MULTILINE):
        return False
    # Pytest's long and short tracebacks identify the failed assertion differently.
    ref = re.escape(source)
    return bool(
        re.search(
            rf"^{ref}: (?:AssertionError\b|in test_\w+\n"
            r"[ \t]+assert .+\nE[ \t]+(?:AssertionError: )?assert )",
            output,
            re.MULTILINE,
        )
    )


def _execution(command: list[str], code: int, output: str) -> tuple[bool, list[str]]:
    """Separate evidence of executed cases from the command's overall exit code."""
    output = _unstyled(output)
    if code not in (0, 1) or not output.strip() or not command:
        return False, []
    runner = _runner(command)
    if runner == "go":
        return _go_result(code, output)
    if runner == "unittest":
        return _unittest_result(code, output)
    if runner == "pytest":
        summary = output.strip().splitlines()[-1].strip("= ")
        if not re.fullmatch(r"\d+ \w+(?:, \d+ \w+)* in [\d.]+s(?: \([\d:]+\))?", summary):
            return False, []
        results = set(re.findall(r"\b[1-9]\d* (\w+)", summary))
        errors = results & {"error", "errors"}
        if bool(code) != bool(errors or "failed" in results):
            return False, []
        gaps = ["pytest also reported errors outside test calls."] if errors else []
        # XPASS ran. XFAIL can also mean a test was marked xfail(run=False).
        return bool(results & {"passed", "failed", "xpassed"}), gaps
    return False, []


def _unconfirmed(code: int) -> str:
    return f"Test command exited {code}. The retained output does not confirm a test ran."


def _status(command: list[str], code: int | None, output: str) -> tuple[str, list[str]]:
    if code is None:
        return "timeout", ["Project tests exceeded 600 seconds."]
    if code == 125 and "bind source path does not exist" in output:
        return "unavailable", ["Set TMPDIR to a directory shared with Docker."]
    if code and any(
        message in output.lower()
        for message in (
            "connect to the docker api",
            "connect to the docker daemon",
            "no space left on device",
        )
    ):
        return "unavailable", ["Runner access or storage failure. See the recorded test output."]
    if code in (125, 126, 127):
        return "unavailable", [f"Docker or the test executable failed to start (exit {code})."]
    ran, gaps = _execution(command, code, output)
    if not ran:
        return "inconclusive", gaps or [_unconfirmed(code)]
    return ("failed" if code else "passed"), gaps


def _outcome(
    command: list[str], code: int | None, output: str, omitted_bytes: int = 0
) -> tuple[str, list[str]]:
    status, gaps = _status(command, code, output)
    if omitted_bytes:
        gaps.append(
            f"The 16 KiB test log omits {omitted_bytes} earlier bytes. "
            "Build, setup or test results may be missing."
        )
    return status, gaps


def project_tests(root: Path, files: list[str], image: str, command: list[str]) -> dict:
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
        if not files:
            raise ValueError("Empty test scope.")
        root = root.resolve()
        with tempfile.TemporaryDirectory(prefix="payne-") as tmp:
            for path in files:
                src = root / path
                if (
                    Path(path).is_absolute()
                    or ".." in Path(path).parts
                    or src.resolve() != src
                    or not src.is_file()
                    or ".git" in Path(path).parts
                ):
                    raise ValueError(f"Invalid test input {path!r}.")
                dest = Path(tmp) / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(src, dest)
            name = f"payne-{uuid.uuid4().hex}"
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
                    "--workdir",
                    "/project",
                    "--entrypoint",
                    command[0],
                    image,
                    *command[1:],
                ],
                name,
            )
        result.update(exit_code=code, output=output, omitted_bytes=omitted)
        status, gaps = _outcome(command, code, output, omitted)
        return dict(result, status=status, gaps=gaps)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return dict(result, status="unavailable", gaps=[f"Isolated tests unavailable. {exc}"])


def _valid_gaps(gaps: list, required: bool) -> bool:
    return (
        isinstance(gaps, list)
        and bool(gaps) == required
        and all(isinstance(gap, str) and gap.strip() for gap in gaps)
    )


def _valid_tests(tests: dict) -> bool:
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
    if status == "unavailable" and code is None:
        # No container started. Preserve the original preparation error.
        return not output and not omitted and _valid_gaps(tests["gaps"], True)
    if not command or not command[0] or not image or image.startswith("-"):
        return False
    # An older full buffer cannot establish whether earlier lines were lost.
    full = len(output.encode()) >= _LOG_LIMIT
    if (full and "omitted_bytes" not in tests) or (omitted and not full):
        return False
    expected, gaps = _outcome(command, code, output, omitted)
    if status != expected:
        return False
    # Older short logs used a single explanation for every inconclusive run.
    if "omitted_bytes" not in tests and status == "inconclusive" and code is not None:
        return tests["gaps"] in (gaps, [_unconfirmed(code)])
    return tests["gaps"] == gaps


def validate_collection(state: dict) -> None:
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
        if not _valid_tests(state["tests"]):
            raise ValueError("Inconsistent test records")
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid collection evidence ({exc}). Start a fresh assessment.") from exc
