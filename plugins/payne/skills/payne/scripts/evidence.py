"""Validate citations against paths selected from the current inventory."""

from pathlib import Path


def require(ok, message: str) -> None:
    if not ok:
        raise ValueError(message)


def text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def check_line(root: Path, path: str, number: int, lengths: dict) -> None:
    """Call only after checking path membership in the reader's assignment."""
    if path not in lengths:
        with (root / path).open("rb") as stream:
            lengths[path] = sum(1 for _ in stream)
    require(0 < number <= lengths[path], f"Citation out of range: {path}:{number}")


def check_sources(root: Path, sources: list, files: set, lengths: dict) -> set[str]:
    """Validate repository-relative path:line citations and return the files they name."""
    require(isinstance(sources, list), "Expected a list of sources")
    cited = set()
    for ref in sources:
        require(text(ref), "Expected a path:line citation")
        path, _, number = ref.rpartition(":")
        require(
            path in files,
            f"Invalid citation {ref}. Copy the full inventory path from the assignment, "
            "including its extension, and append :line. Check all citations.",
        )
        require(
            number.isdecimal(),
            f"Invalid citation {ref}. Use one positive line number per citation. "
            "Cite additional lines as separate path:line strings.",
        )
        check_line(root, path, int(number), lengths)
        cited.add(path)
    return cited
