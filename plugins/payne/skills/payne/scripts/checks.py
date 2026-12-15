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


def issues(root: Path, source: str) -> dict:
    """Read a gh issue list JSON export or query the checkout's GitHub origin."""
    gaps = []
    items = []
    seen = set()
    try:
        rows = _github(root, gaps) if source == "auto" else json.loads(Path(source).read_bytes())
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
            ):
                raise ValueError("Expected issue number, title and OPEN or CLOSED state.")
            seen.add(number)
            prs = row.get("closedByPullRequestsReferences", [])
            if isinstance(prs, dict):
                if prs["pageInfo"]["hasNextPage"]:
                    gaps.append(f"Issue #{number} has more than ten linked pull requests.")
                prs = prs["nodes"]
            if not isinstance(prs, list):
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
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        gaps.append(f"Issue evidence unavailable. {exc}")
        return {"status": "unavailable", "items": [], "gaps": gaps}
    return {"status": "partial" if gaps else "complete", "items": items, "gaps": gaps}


def _run(argv: list[str], name: str) -> tuple[int | None, str]:
    """Keep a bounded tail while draining the test process, including during teardown."""
    tail = bytearray()
    limit = 16_384
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:

        def drain():
            for chunk in iter(lambda: proc.stdout.read(8192), b""):
                tail.extend(chunk)
                del tail[:-limit]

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
    return code, tail.decode("utf-8", errors="replace")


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
            code, output = _run(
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
        result.update(exit_code=code, output=output)
        if code is None:
            return dict(result, status="timeout", gaps=["Project tests exceeded 600 seconds."])
        if code == 125 and "bind source path does not exist" in output:
            raise ValueError("Set TMPDIR to a directory shared with Docker.")
        if code and any(
            message in output.lower()
            for message in (
                "connect to the docker api",
                "connect to the docker daemon",
                "no space left on device",
            )
        ):
            raise ValueError("Runner access or storage failure. See the recorded test output.")
        if code in (125, 126, 127):
            raise ValueError(f"Docker or the test executable failed to start (exit {code}).")
        return dict(result, status="passed" if code == 0 else "failed", gaps=[])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return dict(result, status="unavailable", gaps=[f"Isolated tests unavailable. {exc}"])
