"""Contrarian records, independent reader packets, and the human view of the evidence."""

import json
import re
from pathlib import Path

from spot_checks import BATCHES, assignments, observations

ROLES = {
    "writer": "claims",
    "sample": "checks",
    "challenger": "challenges",
    "recheck": "checks",
    "adjudicator": "decisions",
}


def next_role(state: dict) -> str:
    if state.get("blocked"):
        return "done"
    return next((role for role in ROLES if role not in state), "done")


def packet(state: dict) -> str:
    """Give the challenger statements and anchors without the writer's argument."""
    role = next_role(state)
    if role == "done":
        return ""
    if role in BATCHES:
        return json.dumps(assignments(state, role), ensure_ascii=False)
    data = {key: state[key] for key in ("inventory", "structure", "issues", "tests")}
    if role == "writer" and "context" in state:
        data["context"] = state["context"]
    if role == "challenger":
        data["claims"] = [
            {k: v for k, v in claim.items() if k != "evidence"}
            for claim in state["writer"]["claims"]
        ]
    if role == "adjudicator":
        data.update(writer=state["writer"], challenger=state["challenger"])
        data["spot_checks"] = [
            {"assignment": job, "response": row} for job, row in observations(state)
        ]
    return json.dumps(data, ensure_ascii=False)


def require(ok, message: str) -> None:
    if not ok:
        raise ValueError(message)


def text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate(root: Path, state: dict, role: str, answer: dict) -> None:
    """Reject empty reviews, silent omissions, and citations outside the selected source."""
    require(role == next_role(state), f"Expected {next_role(state)}, received {role}")
    field = ROLES[role]
    expected = {"writer": {"gaps"}, "adjudicator": {"summary"}}
    require(
        isinstance(answer, dict) and set(answer) == {field} | expected.get(role, set()),
        f"Unexpected fields in {role} response",
    )
    rows = answer[field]
    require(isinstance(rows, list) and rows, f"Expected nonempty {field}")
    if role == "writer":
        require(
            isinstance(answer["gaps"], list) and all(map(text, answer["gaps"])),
            "Expected a list of gap descriptions",
        )
    if role == "adjudicator":
        require(text(answer["summary"]), "Missing executive summary")

    files = set(state["inventory"]["files"])
    lengths = {}
    original = {r["id"]: r for r in state.get("writer", {}).get("claims", [])}
    if role in BATCHES:
        original = {job["id"]: job for job in assignments(state, role)}
    seen = set()
    fields = {
        "writer": {"claim", "kind", "evidence", "issue"},
        "challenger": {"position", "reason"},
        "adjudicator": {"conclusion", "verdict", "issue_status", "fix", "test"},
        **{stage: {"observation", "result"} for stage in BATCHES},
    }
    for row in rows:
        require(
            isinstance(row, dict) and set(row) == fields[role] | {"id", "sources"},
            f"Invalid fields in {field}",
        )
        key = row["id"]
        require(text(key) and key not in seen, f"Missing or duplicate ID {key}")
        seen.add(key)
        require(role == "writer" or key in original, f"Unknown claim {key}")
        require(
            all(text(row[k]) for k in fields[role] - {"issue", "fix", "test"}),
            f"Missing explanation for {key}",
        )
        sources = row["sources"]
        require(isinstance(sources, list), "Expected a list of sources")
        for ref in sources:
            require(text(ref), "Expected a path:line citation")
            path, _, number = ref.rpartition(":")
            require(path in files and number.isdecimal(), f"Invalid citation {ref}")
            if role in BATCHES:
                require(path in original[key]["files"], f"Outside assigned files: {ref}")
            if path not in lengths:
                with (root / path).open("rb") as stream:
                    lengths[path] = sum(1 for _ in stream)
            require(0 < int(number) <= lengths[path], f"Citation out of range: {ref}")
        if role == "writer":
            kind, issue = row["kind"], row["issue"]
            require(kind in {"issue", "strength", "maintenance"}, f"Unknown kind for {key}")
            require(
                type(issue) is int and (issue > 0 if kind == "issue" else issue == 0),
                f"Invalid issue number for {key}",
            )
            require(sources or issue, f"Uncited claim {key}")
        elif role in BATCHES:
            require(row["result"] in {"clear", "gap", "unknown"}, "Invalid spot check result")
            require(sources or row["result"] == "unknown", f"Uncited spot check {key}")
            require(len(row["observation"]) <= 600, "Keep observations to 600 characters")
        elif role == "challenger":
            require(
                row["position"] in {"agree", "narrow", "disagree", "uncertain"},
                f"Invalid challenge for {key}",
            )
            require(sources or row["position"] == "uncertain", f"Uncited challenge {key}")
        else:
            _decision(original[key], row)
            for job, check in observations(state):
                if job["claim_id"] == key and check["result"] == "gap":
                    tag = f"[{job['id']}]"
                    require(tag in row["conclusion"], f"Address {tag} in the conclusion for {key}")
    if role == "writer":
        numbers = sorted(r["issue"] for r in rows if r["issue"])
        require(len(numbers) < len(rows), "Include at least one design or test observation")
        require(
            numbers == sorted(i["number"] for i in state["issues"]["items"]),
            "Account for each supplied issue exactly once",
        )
    else:
        require(
            seen == set(original),
            f"Missing {field}: {sorted(original.keys() - seen)}",
        )


def _decision(claim: dict, row: dict) -> None:
    verdict, status = row["verdict"], row["issue_status"]
    require(verdict in {"accepted", "corrected", "rejected", "unresolved"}, "Invalid verdict")
    allowed = {"current", "resolved", "unclear", "outside"} if claim["issue"] else {"none"}
    require(status in allowed, "Invalid issue status")
    require(
        isinstance(row["fix"], str) and isinstance(row["test"], str),
        "Expected fix and test strings",
    )
    supported = verdict in {"accepted", "corrected"}
    if status in {"current", "resolved"}:
        require(supported, "A current or resolved issue needs an accepted or corrected conclusion")
    if status == "unclear":
        require(verdict == "unresolved", "An unclear issue needs an unresolved decision")
    if supported and status != "outside":
        require(row["sources"], f"Uncited conclusion for {claim['id']}")
        if claim["kind"] == "maintenance" or status == "current":
            require(text(row["fix"]) and text(row["test"]), "Provide a fix and a regression check")


def gaps(state: dict) -> list[str]:
    limits = [state["blocked"]] if state.get("blocked") else []
    for group in ("structure", "issues", "tests", "writer"):
        limits.extend(state.get(group, {}).get("gaps", []))
    for job, row in observations(state):
        if row["result"] == "unknown":
            limits.append(f"{job['id']} ({job['claim_id']}) remains open. {row['observation']}")
    for row in state.get("adjudicator", {}).get("decisions", []):
        if row["verdict"] == "unresolved":
            limits.append(f"Unresolved claim {row['id']}.")
    pending = next_role(state)
    if pending != "done":
        limits.append(f"Awaiting {pending} review.")
    return list(dict.fromkeys(limits))


def plain(s: str) -> str:
    return re.sub(r"([\\`*_[\]<>#|])", r"\\\1", " ".join(s.split()))


def render(state: dict, manifest: dict) -> str:
    inv = state["inventory"]
    file_count = len(inv["files"])
    lines = [
        "# Payne assurance review",
        "",
        f"**{manifest['status'].upper()}** · {plain(inv['revision'])} · "
        f"Scope {plain(inv['scope'])} · {file_count} {'file' if file_count == 1 else 'files'}",
        "",
    ]
    final = state.get("adjudicator", {})
    if final:
        lines.extend([plain(final["summary"]), ""])
    if manifest["gaps"]:
        lines.extend(["## Evidence gaps", "", *[f"- {plain(g)}" for g in manifest["gaps"]], ""])
    if "structure" in state:
        graph, tests, issues = (state[k] for k in ("structure", "tests", "issues"))
        lines += [
            "## Coverage",
            "",
            f"Trailmark {plain(graph['version'])} inspected {len(graph['parsed'])} "
            f"of {file_count} inventoried files. "
            f"The graph contains {graph['nodes']} nodes and {graph['edges']} edges. "
            f"{graph['unresolved_calls']} of {graph['calls']} calls remain unresolved.",
            "",
            f"Project tests **{tests['status']}**. "
            f"Issue records available — {len(issues['items'])} ({issues['status']}).",
            "",
        ]
        if graph["diagnostics"]:
            lines.extend(
                f"- {plain(d['file'])}:{d['line']} — {plain(d['message'])}"
                for d in graph["diagnostics"]
            )
            lines.append("")
        if tests["command"]:
            lines += [f"Test command — {plain(' '.join(tests['command']))}", ""]
        links = graph["module_links"]
        if links:
            lines += [
                "### Calls across files",
                "",
                "| Caller | Callee | Calls |",
                "| --- | --- | ---: |",
            ]
            lines.extend(
                f"| {plain(link['source'])} | {plain(link['target'])} | {link['calls']} |"
                for link in links[:10]
            )
            lines.append("")
            omitted = max(0, len(links) - 10) + graph["other_links"]
            if omitted:
                lines += [f"This table omits {omitted} additional file pairs.", ""]
    claims = {r["id"]: r for r in state.get("writer", {}).get("claims", [])}
    checks = list(observations(state))
    if checks:
        lines += ["## Independent spot checks", ""]
        for job, row in checks:
            lines.append(
                f"- {job['id']} · {plain(job['claim_id'])} · {row['result']} — {job['question']}"
            )
            if row["result"] != "clear":
                lines.append("  " + plain(row["observation"]))
                if row["sources"]:
                    lines.append("  Evidence — " + ", ".join(map(plain, row["sources"])))
        lines.append("")
    decisions = final.get("decisions", [])
    tickets = {item["number"]: item for item in state.get("issues", {}).get("items", [])}
    if not final and claims:
        lines += [f"{len(claims)} claims await adjudication. No final conclusions yet.", ""]
    for title, group in (
        ("Recommended changes", "maintenance"),
        ("Existing issues", "issue"),
        ("Strengths", "strength"),
        ("Open questions", "unresolved"),
        ("Rejected claims", "rejected"),
    ):
        records = [
            d
            for d in decisions
            if (
                d["verdict"]
                if d["verdict"] in {"unresolved", "rejected"}
                else claims[d["id"]]["kind"]
            )
            == group
        ]
        if not records:
            continue
        lines += [f"## {title}", ""]
        for d in records:
            claim = claims[d["id"]]
            issue = f" · Issue #{claim['issue']} ({d['issue_status']})" if claim["issue"] else ""
            lines += [
                f"### {plain(d['id'])} · {d['verdict']}{issue}",
                "",
                plain(d["conclusion"]),
                "",
            ]
            if d["sources"]:
                lines += ["Evidence — " + ", ".join(map(plain, d["sources"])), ""]
            if d["fix"]:
                lines += ["Proposed change — " + plain(d["fix"]), ""]
            if d["test"]:
                lines += ["Regression check — " + plain(d["test"]), ""]
            if d["issue_status"] in {"current", "unclear"}:
                ticket = tickets[claim["issue"]]
                changes = [
                    f"#{pr['number']}"
                    for pr in ticket["closedByPullRequestsReferences"]
                    if isinstance(pr, dict) and type(pr.get("number")) is int and pr["number"] > 0
                ]
                if changes:
                    lines += [
                        "Historical comparison — Use regression-hunt on linked changes "
                        + ", ".join(changes)
                        + " if you need to establish when the behavior changed.",
                        "",
                    ]
                if d["issue_status"] == "current":
                    lines += [
                        "Repair — If you authorize a patch for this bug, give patching-bugs "
                        "this issue, revision, evidence and regression check.",
                        "",
                    ]
    return "\n".join(lines)
