"""Keep disposable projects independent of the checkout running pytest."""

import os
import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def tmp_path(tmp_path, monkeypatch):
    # Only the disposable repository should supply Git settings and exclusions.
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))

    # An in-tree --basetemp turns unversioned projects into subdirectories
    # of the real repository. Even their output directories become in-tree.
    if not any((p / ".git").exists() for p in tmp_path.parents):
        yield tmp_path
        return

    parent = Path(tempfile.gettempdir()).resolve()
    for path in (parent, *parent.parents):
        if (path / ".git").exists():
            parent = path.parent
    with tempfile.TemporaryDirectory(prefix="payne-", dir=parent) as external:
        yield Path(external)
