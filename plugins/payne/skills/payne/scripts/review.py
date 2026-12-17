"""Contrarian records, independent reader packets, and the human view of the evidence."""

import json
import re
import shlex
from pathlib import Path

import behaviors
import survey
from evidence import check_sources, require, text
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
    if survey.pending(state):
        return "resume" if survey.at_limit(state) else "survey"
    return next((role for role in ROLES if role not in state), "done")


def packet(state: dict) -> str:
    """Give the challenger statements and anchors without the writer's argument."""
    role = next_role(state)
    if role in ("done", "resume"):
        return ""
    if role == "survey":
        return json.dumps(survey.assignments(state))
    if role in BATCHES:
        return json.dumps(assignments(state, role))
    data = {key: state[key] for key in ("inventory", "issues", "tests")}
    # The survey has already assigned the full graph. Keep the principal readers'
    # overview small while preserving every pair in the saved assessment.
    links = state["structure"]["module_links"]
    data["structure"] = dict(
        state["structure"], module_links=links[:100], other_links=max(0, len(links) - 100)
    )
    data["structure"].pop("node_counts", None)
    if role in ("writer", "adjudicator"):
        data["coverage"] = state["survey"]
        data["concerns"] = survey.concerns(state)
        data["behaviors"] = behaviors.bundles(state)
    if role == "writer" and "context" in state:
        data["context"] = state["context"]
    if role == "challenger":
        data["claims"] = [
            {k: v for k, v in claim.items() if k not in {"evidence", "concerns"}}
            for claim in state["writer"]["claims"]
        ]
    if role == "adjudicator":
        data.update(writer=state["writer"], challenger=state["challenger"])
        data["spot_checks"] = [
            {"assignment": job, "response": row} for job, row in observations(state)
        ]
    return json.dumps(data)


def validate(root: Path, state: dict, role: str, answer: dict) -> None:
    """Reject empty reviews, silent omissions, and citations outside the selected source."""
    require(role == next_role(state), f"Expected {next_role(state)}, received {role}")
    field = ROLES[role]
    expected = {"writer": {"gaps", "comparisons"}, "adjudicator": {"summary", "comparisons"}}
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
        "writer": {"claim", "kind", "evidence", "issue", "concerns"},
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
            all(text(row[k]) for k in fields[role] - {"issue", "fix", "test", "concerns"}),
            f"Missing explanation for {key}",
        )
        sources = row["sources"]
        scope = set(original[key]["files"]) if role in BATCHES else files
        check_sources(root, sources, scope, lengths)
        if role == "writer":
            kind, issue = row["kind"], row["issue"]
            require(kind in {"issue", "strength", "maintenance"}, f"Unknown kind for {key}")
            require(
                type(issue) is int and (issue > 0 if kind == "issue" else issue == 0),
                f"Invalid issue number for {key}. Only supplied tickets use kind issue. "
                "Use maintenance and number 0 for a new concern.",
            )
            require(sources or issue, f"Uncited claim {key}")
            require(
                isinstance(row["concerns"], list) and all(map(text, row["concerns"])),
                f"Expected a list of coverage concern IDs for {key}",
            )
            require(
                not row["concerns"] or kind == "maintenance", "Use maintenance claims for concerns"
            )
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
        require(
            sorted(key for row in rows for key in row["concerns"])
            == sorted(survey.concerns(state)),
            "Account for every coverage concern exactly once",
        )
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
    if role in ("writer", "adjudicator"):
        behaviors.validate_comparisons(root, state, role, answer, lengths)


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
            require(
                text(row["fix"]) and text(row["test"]),
                f"Provide a fix and a regression check for {claim['id']}. Fill both fix and "
                "test for every accepted or corrected maintenance claim and every current issue.",
            )


def gaps(state: dict, coverage: dict | None) -> list[str]:
    limits = [state["blocked"]] if state.get("blocked") else []
    if state.get("unverified_project"):
        limits.append(
            "Cannot verify the original project for this older checkpoint. Collect again."
        )
    if "structure" in state and "node_counts" not in state["structure"]:
        limits.append(
            "This older checkpoint lacks node counts by file. Collect again to verify them."
        )
    if "survey" in state:
        limits.extend(survey.gaps(state))
    for group in ("inventory", "structure", "issues", "tests", "writer"):
        limits.extend(state.get(group, {}).get("gaps", []))
    for job, row in observations(state):
        if row["result"] == "unknown":
            limits.append(f"{job['id']} ({job['claim_id']}) remains open. {row['observation']}")
    for row in state.get("adjudicator", {}).get("decisions", []):
        if row["verdict"] == "unresolved":
            limits.append(f"Unresolved claim {row['id']}.")
    rows = state.get("adjudicator", {}).get("comparisons", [])
    tests = coverage["behavior_tests"] if coverage else []
    for row, test in zip(rows, tests, strict=True):
        if row["result"] == "unresolved":
            limits.append(f"Unresolved behavior {row['id']}. {row['observed']}")
        if test["execution"] == "failed" and row["test_current"] == "pass":
            limits.append(
                f"{row['id']} predicted a pass at {test['source']}, but the assertion failed."
            )
    pending = next_role(state)
    if pending == "resume":
        limits.append("Survey reader limit reached. Resume from assessment.json to continue.")
    elif pending != "done":
        limits.append(f"Awaiting {pending} review.")
    return list(dict.fromkeys(limits))


def plain(s: str, *, code: bool = False) -> str:
    if not s.isprintable() or s.startswith(" ") or s.endswith(" ") or "  " in s:
        # A single-line JSON string makes tabs and boundary spaces explicit.
        s = json.dumps(s, ensure_ascii=False)
        code = True
    if code:
        # Escape Markdown delimiters and line breaks JSON leaves unescaped.
        literal = re.sub(
            r"[`|\x85\u2028\u2029]",
            lambda m: f"\\u{ord(m[0]):04x}",
            s,
        )
        return f"`{literal}`"
    return re.sub(r"([\\`*_[\]<>#|&~])", r"\\\1", s)


def _behavior_report(state: dict, coverage: dict) -> list[str]:
    items = behaviors.examples(state)
    if not items:
        return []
    lines = [
        "## Behavior comparisons",
        "",
        f"{coverage['behaviors_supported']} supported, {coverage['behaviors_contradicted']} "
        f"contradicted, {coverage['behaviors_unresolved']} unresolved and "
        f"{coverage['behaviors_pending']} pending.",
        "",
    ]
    final = state.get("adjudicator", {}).get("comparisons", [])
    for i, item in enumerate(items):
        result = final[i]["result"] if final else "pending"
        lines += [f"### {item['id']} · {result}", ""]
        if item["priority"]:
            lines.append(f"- Priority — {plain(item['priority'])}")
        lines += [
            f"- Input — {plain(item['input']) or 'Unknown'}",
            f"- Expected — {plain(item['expected']) or 'Unknown'}",
        ]
        if item["sources"]:
            lines.append("- Contract — " + ", ".join(map(plain, item["sources"])))
        if final:
            row = final[i]
            test = coverage["behavior_tests"][i]
            lines += [
                f"- Source assessment — {plain(row['observed'])}",
                f"- Alternative — {plain(row['alternative'])}",
                f"- Distinguishing check — {plain(row['distinguishes'])}",
                f"- Test effect ({test['effect']}) — {plain(row['test_reason'])}",
            ]
            if row["sources"]:
                lines.append("- Evidence — " + ", ".join(map(plain, row["sources"])))
            if ref := test["source"]:
                lines.append(
                    f"- Predicted assertion results — current code {row['test_current']}, "
                    f"alternative {row['test_alternative']}."
                )
                status = (
                    "failed in the recorded run"
                    if test["execution"] == "failed"
                    else "execution unconfirmed"
                )
                lines.append(f"- Cited line {plain(ref)} — {status}.")
                if test["failed_cases"] and test["execution"] == "unconfirmed":
                    cases = ", ".join(plain(name, code=True) for name in test["failed_cases"])
                    lines.append(
                        f"- This line failed in {cases}. The line alone cannot identify the input."
                    )
            else:
                lines.append("- Assertion execution unconfirmed. No assertion cited.")
            if row["claim_id"]:
                lines.append(f"- Related claim — {plain(row['claim_id'])}")
        lines.append("")
    return lines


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
        coverage = manifest["coverage"]
        lines += [
            "## Coverage",
            "",
            f"Component readers cited {coverage['files_reviewed']} of {file_count} files. "
            f"Readers completed {coverage['reviews_completed']} of {coverage['reviews_total']} "
            "architecture, component and integration reviews.",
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
        if coverage["integrations_total"]:
            done = coverage["integrations_completed"]
            total = coverage["integrations_total"]
            lines += [
                f"Integration readers finished {done} of {total} reviews. {total - done} pending.",
                "",
            ]
        if graph["diagnostics"]:
            lines.extend(
                f"- {plain(d['file'])}:{d['line']} — {plain(d['message'])}"
                for d in graph["diagnostics"]
            )
            lines.append("")
        if coverage["pairs_total"]:
            lines += [
                f"Readers cited both files in {coverage['pairs_with_both_ends_cited']} "
                f"of {coverage['pairs_total']} cross-file call pairs in their assigned reviews.",
                "",
            ]
        if tests["command"]:
            # An indented code block preserves shell quoting and repeated spaces.
            # Keep control characters on one line in the CLI's JSON format.
            command = tests["command"]
            if all(arg.isprintable() for arg in command):
                lines += ["Test command", "", "    " + shlex.join(command), ""]
            else:
                lines += ["Test arguments (JSON)", "", "    " + json.dumps(command), ""]
        if state["survey"] and not final:
            lines += ["### Preliminary observations", ""]
            by_id = survey.jobs(state)
            for row in state["survey"]:
                job = by_id[row["id"]]
                subject = ", ".join(job["children"]) or job["kind"]
                if job["kind"] == "component":
                    subject = ", ".join(map(plain, job["files"]))
                lines.append(f"- **{job['id']}** ({subject}) — {plain(row['summary'])}")
                for i, concern in enumerate(row["concerns"], 1):
                    lines.append(f"  - {job['id']}.{i} — {plain(concern)}")
            lines.append("")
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
                noun = "pair" if omitted == 1 else "pairs"
                lines += [f"This table omits {omitted} additional file {noun}.", ""]
        lines += _behavior_report(state, coverage)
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
    corrections = {
        row["claim_id"] for row in final.get("comparisons", []) if row["result"] == "contradicted"
    }
    tickets = {item["number"]: item for item in state.get("issues", {}).get("items", [])}
    if not final and claims:
        lines += [f"{len(claims)} claims await adjudication. No final conclusions yet.", ""]

    def section(decision):
        if decision["verdict"] in {"unresolved", "rejected"}:
            return decision["verdict"]
        key = decision["id"]
        return "maintenance" if key in corrections else claims[key]["kind"]

    for title, group in (
        ("Recommended changes", "maintenance"),
        ("Existing issues", "issue"),
        ("Strengths", "strength"),
        ("Open questions", "unresolved"),
        ("Rejected claims", "rejected"),
    ):
        records = [d for d in decisions if section(d) == group]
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
            if claim["concerns"]:
                lines += ["Coverage concerns — " + ", ".join(claim["concerns"]), ""]
            if d["fix"]:
                lines += ["Proposed change — " + plain(d["fix"]), ""]
            if d["test"]:
                lines += ["Regression check — " + plain(d["test"]), ""]
            if d["issue_status"] in {"current", "unclear"}:
                ticket = tickets[claim["issue"]]
                # PR numbers are local to a repository. Keep the supplied URL
                # as literal text, even when the export contains Markdown.
                changes = [
                    f"PR {pr['number']} at {plain(pr['url'], code=True)}"
                    if text(pr.get("url"))
                    else f"#{pr['number']}"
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
