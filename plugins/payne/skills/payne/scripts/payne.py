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

import survey
from behaviors import read_priorities
from checks import issues, project_tests, validate_collection
from evidence import require
from review import ROLES, gaps, next_role, packet, render, validate
from spot_checks import BATCHES, assignments, draw, validate_draw
from structure import EXCLUDED, inventory, structure, validate_structure

SCHEMA = 3
READERS = ("survey", *ROLES)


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
    priorities = read_priorities(args.priorities)
    state = {"schema": SCHEMA, "started": timestamp(), "inventory": inv, "draw": draw(args.draw)}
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
    survey.initialize(state, priorities)
    return state


def restore(path, root, inv, *, reuse_collection=False, priorities=None):
    state = json.loads(path.read_text(encoding="utf-8"))
    require(
        type(state["schema"]) is int
        and (state["schema"] == SCHEMA or (reuse_collection and state["schema"] == 2)),
        "Start a fresh review or use --reuse-collection for schema 2 evidence.",
    )
    require(
        state["inventory"] == inv, "Revision, scope or files changed. Start a fresh assessment."
    )
    require(not state.get("blocked"), "Blocked collection must run again in a fresh directory")
    validate_structure(inv, state.get("structure", {}))
    validate_draw(state.get("draw"))
    validate_collection(state)
    if "context" in state:
        dossier = state["context"]
        require(
            isinstance(dossier, str) and dossier.strip() and len(dossier) <= 32000,
            "Invalid saved dossier. Start a fresh assessment.",
        )
    if reuse_collection:
        # Rebuild the plan. No saved reader output or scheduling decision can
        # answer a question for the new review.
        fields = ("inventory", "structure", "issues", "tests", "draw", "context")
        fresh = {key: state[key] for key in fields if key in state}
        fresh.update(schema=SCHEMA, started=timestamp(), collection_schema=state["schema"])
        survey.initialize(fresh, read_priorities(priorities))
        return fresh
    survey.restore(root, state)
    answers = {role: state.pop(role) for role in ROLES if role in state}
    for role, answer in answers.items():
        validate(root, state, role, answer)
        state[role] = answer
    return state


def encode(value):
    # os.fsdecode can preserve Unix filename bytes as lone surrogates. Escape
    # those in JSON so they round-trip without changing ordinary Unicode.
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode(
        errors="backslashreplace"
    )


def save(run, state):
    inv = state["inventory"]
    limits = gaps(state)
    status = "blocked" if state.get("blocked") else "partial" if limits else "complete"
    manifest = {
        "schema": SCHEMA,
        "status": status,
        "started": state["started"],
        "updated": timestamp(),
        "revision": inv["revision"],
        "scope": inv["scope"],
        "fingerprint": inv["fingerprint"],
        "coverage": survey.progress(state) if "survey" in state else None,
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
            for key in ("inventory", "structure", "issues", "tests", *READERS)
            if key in state
            and (
                not survey.pending(state)
                if key == "survey"
                else state[key].get("status") not in {"unavailable", "timeout", "inconclusive"}
            )
        ],
        "gaps": limits,
        "next": next_role(state),
    }
    files = {
        "assessment.json": encode(state),
        "report.md": render(state, manifest).encode(errors="backslashreplace"),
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
    for action in ("key", "prepare", *READERS):
        parser = sub.add_parser(action)
        parser.add_argument("root", type=Path)
        if action != "key":
            parser.add_argument("run", type=Path)
        if action in READERS:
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
            source = parser.add_mutually_exclusive_group()
            source.add_argument("--resume", type=Path)
            source.add_argument("--reuse-collection", type=Path)
            parser.add_argument("--priorities", type=Path)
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
        require(not (args.resume and args.priorities), "Resume uses the original priorities")
        require(
            not (args.resume or args.reuse_collection)
            or not (args.draw or args.context or args.image or args.issues != "auto")
            and json.loads(args.command) == [],
            "Saved collection includes the original tests, issues, draw and dossier",
        )
        inv = inventory(root, args.scope)
        check_revision(root, inv, args.revision)
        require(run.name == run_key(inv), "Expected a revision-specific directory from key")
        run.mkdir(parents=True, exist_ok=True)
        require(not any(run.iterdir()), "Choose a fresh output directory")
        if args.resume:
            state = restore(args.resume, root, inv)
            survey.resume(state)
        elif args.reuse_collection:
            state = restore(
                args.reuse_collection, root, inv, reuse_collection=True, priorities=args.priorities
            )
        else:
            state = collect(args, root, inv)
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
        if args.action == "survey":
            survey.submit(root, state, answer)
        else:
            validate(root, state, args.action, answer)
            state[args.action] = answer
    print(json.dumps(save(run, state)))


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
