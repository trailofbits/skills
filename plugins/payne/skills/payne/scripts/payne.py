"""Checkpoint the shared evidence workflow for the skill and the Calcifier recipe."""

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from checks import issues, project_tests
from review import ROLES, gaps, next_role, packet, render, require, validate
from spot_checks import BATCHES, assignments, draw
from structure import EXCLUDED, inventory, structure


def timestamp():
    return datetime.now(UTC).isoformat(timespec="seconds")


def run_key(inv):
    return f"payne-{inv['revision'][:12]}-{inv['fingerprint'][:12]}"


def check_revision(root, inv, revision):
    if not revision:
        return
    result = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "rev-parse",
            "--verify",
            "--end-of-options",
            revision + "^{commit}",
        ],
        text=True,
        capture_output=True,
        timeout=10,
    )
    require(
        result.returncode == 0 and inv["revision"] == result.stdout.strip(),
        "Expected revision does not match HEAD. Select the correct checkout.",
    )


def collect(args, root, inv):
    state = {"schema": 1, "started": timestamp(), "inventory": inv, "draw": draw(args.draw)}
    if args.context:
        dossier = args.context.read_text(encoding="utf-8")
        require(
            len(dossier.strip()) > 0 and len(dossier) <= 32000,
            "Supply a nonempty context dossier of at most 32,000 characters",
        )
        state["context"] = dossier
    try:
        state["structure"] = structure(root, inv)
    except (ValueError, RuntimeError, OSError) as error:
        state["blocked"] = str(error)
        return state
    cmd = json.loads(args.command)
    require(
        isinstance(cmd, list) and all(isinstance(s, str) for s in cmd),
        "Test command must be a JSON list of arguments",
    )
    state["issues"] = issues(root, args.issues)
    state["tests"] = project_tests(root, inv["files"], args.image, cmd)
    require(inventory(root, inv["scope"]) == inv, "Source changed during collection")
    return state


def restore(path, root, inv):
    state = json.loads(path.read_text(encoding="utf-8"))
    require(
        state["schema"] == 1 and state["inventory"] == inv,
        "Revision, scope or files changed. Start a fresh assessment.",
    )
    require(not state.get("blocked"), "Blocked collection must run again in a fresh directory")
    require(state["structure"]["parsed"], "Checkpoint lacks Trailmark evidence")
    require(len(state.get("draw", [])) == 12, "Missing draw. Start a fresh assessment.")
    answers = {role: state.pop(role) for role in ROLES if role in state}
    for role, answer in answers.items():
        validate(root, state, role, answer)
        state[role] = answer
    return state


def encode(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()


def save(run, state):
    inv = state["inventory"]
    limits = gaps(state)
    status = "blocked" if state.get("blocked") else "partial" if limits else "complete"
    manifest = {
        "schema": 1,
        "status": status,
        "started": state["started"],
        "updated": timestamp(),
        "revision": inv["revision"],
        "scope": inv["scope"],
        "fingerprint": inv["fingerprint"],
        "spot_checks": [
            job
            for stage in BATCHES
            if stage in state or next_role(state) == stage
            for job in assignments(state, stage)
        ],
        "excluded_directories": sorted(EXCLUDED),
        "tools": {
            "python": platform.python_version(),
            "payne": "0.1.0",
            "trailmark": state.get("structure", {}).get("version"),
        },
        "completed": [
            key
            for key in ("inventory", "structure", "issues", "tests", *ROLES)
            if key in state and state[key].get("status") not in {"unavailable", "timeout"}
        ],
        "gaps": limits,
        "next": next_role(state),
    }
    files = {
        "assessment.json": encode(state),
        "report.md": render(state, manifest).encode(),
        "manifest.json": encode(manifest),
    }
    hashes = {}
    for name, content in files.items():
        with tempfile.NamedTemporaryFile(dir=run, delete=False) as stream:
            stream.write(content)
        os.replace(stream.name, run / name)
        hashes[name] = hashlib.sha256(content).hexdigest()
    return {"next": next_role(state), "packet": packet(state), "status": status, "hashes": hashes}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    for action in ("key", "prepare", *ROLES):
        parser = sub.add_parser(action)
        parser.add_argument("root", type=Path)
        if action != "key":
            parser.add_argument("run", type=Path)
        if action in ROLES:
            mode = parser.add_mutually_exclusive_group()
            mode.add_argument("--from-file", action="store_true", help="Read the run's ROLE.json")
            mode.add_argument("--answer", help="JSON object (defaults to stdin)")
        else:
            parser.add_argument("--scope", default=".")
        if action == "prepare":
            parser.add_argument("--revision")
            parser.add_argument("--issues", default="auto")
            parser.add_argument("--image", default="")
            parser.add_argument("--command", default="[]")
            parser.add_argument("--resume", type=Path)
            parser.add_argument("--draw", type=Path)
            parser.add_argument("--context", type=Path)
    args = cli.parse_args()
    root = args.root.resolve(strict=True)
    if args.action == "key":
        print(run_key(inventory(root, args.scope)))
        return
    run = args.run.resolve()
    require(
        not run.is_relative_to(root) and ".git" not in run.parts,
        "Choose an output directory outside the project and Git metadata",
    )
    if args.action == "prepare":
        require(
            not (args.resume and (args.draw or args.context)),
            "Resume reuses the original draw and dossier",
        )
        inv = inventory(root, args.scope)
        check_revision(root, inv, args.revision)
        require(run.name == run_key(inv), "Expected a revision-specific directory from key")
        run.mkdir(parents=True, exist_ok=True)
        require(not any(run.iterdir()), "Choose a fresh output directory")
        state = restore(args.resume, root, inv) if args.resume else collect(args, root, inv)
    else:
        checkpoint = run / "assessment.json"
        saved = json.loads(checkpoint.read_text(encoding="utf-8"))
        inv = inventory(root, saved["inventory"]["scope"])
        require(run.name == run_key(inv), "Source changed. Start a fresh assessment.")
        state = restore(checkpoint, root, inv)
        if args.from_file:
            record = run / f"{args.action}.json"
            require(not record.is_symlink(), "Role response must be a regular file")
            answer = json.loads(record.read_bytes())
        else:
            answer = json.loads(args.answer) if args.answer is not None else json.load(sys.stdin)
        validate(root, state, args.action, answer)
        state[args.action] = answer
    print(json.dumps(save(run, state), ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as exc:
        sys.exit(f"Payne: {exc}")
