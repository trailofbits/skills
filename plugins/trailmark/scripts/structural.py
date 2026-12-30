# /// script
# requires-python = ">=3.12"
# dependencies = ["trailmark"]
# ///
"""Build a structural report with an optional full evidence file."""

from __future__ import annotations

import argparse
import json
from importlib.metadata import version
from pathlib import Path

from trailmark.query.api import QueryEngine

from trailmark_evidence import collect_evidence, inline_evidence

try:
    from trailmark.parse import detect_languages
except ModuleNotFoundError:
    from trailmark.query.api import detect_languages


def summarize_subgraph(engine: QueryEngine, name: str) -> dict:
    nodes = engine.subgraph(name)
    summary = {"count": len(nodes), "sample_ids": [node["id"] for node in nodes[:25]]}
    if callable(getattr(engine, "subgraph_edges", None)):
        summary["edge_count"] = len(engine.subgraph_edges(name))
    return summary


def build_report(target: Path) -> dict:
    languages = detect_languages(str(target))
    if not languages:
        raise ValueError("Trailmark found no supported languages under target")
    engine = QueryEngine.from_directory(str(target), language="auto")
    preanalysis = engine.preanalysis()
    summary = engine.summary()
    if summary.get("source_files") == 0:
        raise ValueError("Trailmark inspected zero source files")
    nodes = json.loads(engine.to_json())["nodes"]
    proxies = [
        node_id
        for node_id, node in nodes.items()
        if node.get("kind") == "proxy" or node.get("origin") == "proxy"
    ]
    report = {
        "trailmark_version": version("trailmark"),
        "languages": languages,
        "summary": summary,
        "preanalysis": preanalysis,
        "attack_surface": engine.attack_surface()[:25],
        "hotspots": engine.complexity_hotspots(10)[:25],
        "proxy_nodes": proxies[:25],
        "subgraphs": {name: summarize_subgraph(engine, name) for name in engine.subgraph_names()},
        **collect_evidence(engine, include_candidates=True),
    }
    if callable(getattr(engine, "type_references", None)):
        report["type_reference_samples"] = {
            node_id: engine.type_references(node_id)[:10] for node_id in list(nodes)[:25]
        }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--out", type=Path, help="write unsampled evidence inventories here")
    args = parser.parse_args()
    try:
        report = build_report(args.target.resolve())
        if args.out:
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(inline_evidence(report), indent=2))
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
