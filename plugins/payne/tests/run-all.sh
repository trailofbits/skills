#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
uv run --no-project --python='>=3.13' --with pytest --with-requirements requirements-test.txt \
  python3 -B -m pytest -q -p no:cacheprovider --import-mode=importlib "$@"
