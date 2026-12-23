"""Keep shipped Trailmark requirements and compatibility guidance forward-looking."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

PLUGIN = Path(__file__).resolve().parents[1]
INLINE_REQUIREMENT = re.compile(
    r"""--(?:with|from)(?:["']\s*,\s*|[=\s]+)(?:["'](?P<quoted>trailmark\b[^"'\n]*)["']"""
    r"""|(?P<bare>trailmark\b[^\s`"'\\]*))""",
    re.IGNORECASE,
)


def inline_requirements(text: str) -> list[str]:
    return [match["quoted"] or match["bare"] for match in INLINE_REQUIREMENT.finditer(text)]


def trailmark_requirements() -> list[tuple[Path, Requirement]]:
    found = []
    for path in PLUGIN.rglob("*"):
        relative_parts = path.relative_to(PLUGIN).parts
        if not path.is_file() or any(part.startswith(".") for part in relative_parts):
            continue
        dependencies = []
        if path.suffix == ".py":
            match = re.search(
                r"^# /// script\n(.*?)^# ///\s*$", path.read_text(), flags=re.M | re.S
            )
            if match:
                metadata = tomllib.loads(
                    "\n".join(line.removeprefix("# ") for line in match.group(1).splitlines())
                )
                dependencies = metadata.get("dependencies", [])
        elif path.name == "pyproject.toml":
            metadata = tomllib.loads(path.read_text())
            dependencies = metadata.get("project", {}).get("dependencies", [])
        elif path.name == "requirements-test.txt":
            dependencies = [
                line for line in path.read_text().splitlines() if line and not line.startswith("#")
            ]
        if path.suffix in {".md", ".py", ".sh", ".js", ".mjs"}:
            dependencies.extend(inline_requirements(path.read_text()))
        for dependency in dependencies:
            requirement = Requirement(dependency)
            if requirement.name.lower() == "trailmark":
                found.append((path.relative_to(PLUGIN), requirement))
    return found


def test_requirements_accept_newer_releases() -> None:
    requirements = trailmark_requirements()
    assert len(requirements) >= 10, "Trailmark dependency discovery missed shipped helpers"
    for path, requirement in requirements:
        assert requirement.url is None, (path, requirement)
        assert all(item.operator in {">=", ">"} for item in requirement.specifier), path
        for release in ("0.10.0", "0.11.0", "0.123.4", "1.0", "1.0.0"):
            assert release in requirement.specifier, (path, requirement, release)


@pytest.mark.parametrize(
    "text",
    [
        '["uv", "run", "--with",\n "{package}>=0.5,<0.6", "python"]',
        "uv run --with '{package}[binary]>=0.8, <0.9' python -",
        "uv run --with={package}==0.5.0 python -",
        "uvx --from {package}~=0.5.0 trailmark",
    ],
)
def test_inline_ceiling_is_detected(text: str) -> None:
    (spec,) = inline_requirements(text.format(package="trailmark"))
    assert "1.0" not in Requirement(spec).specifier


def test_every_skill_uses_shared_compatibility_guidance() -> None:
    skills = sorted(PLUGIN.glob("skills/*/SKILL.md"))
    assert len(skills) >= 15, "Skill discovery missed Trailmark entry points"
    for path in skills:
        assert "(../../references/compatibility.md)" in path.read_text(), path
        assert (path.parent / "../../references/compatibility.md").is_file(), path


def test_slicer_lock_matches_its_open_requirement() -> None:
    scripts = PLUGIN / "skills/slicing-code-context/scripts"
    project = tomllib.loads((scripts / "pyproject.toml").read_text())
    lock = tomllib.loads((scripts / "uv.lock").read_text())
    assert "exclude-newer-span" not in lock.get("options", {})
    requirement = next(
        Requirement(value)
        for value in project["project"]["dependencies"]
        if Requirement(value).name == "trailmark"
    )
    package = next(package for package in lock["package"] if package["name"] == "trailmark")
    assert package["version"] in requirement.specifier
    assert Version(package["version"]) >= Version("0.10.0")
