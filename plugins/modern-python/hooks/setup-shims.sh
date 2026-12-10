#!/usr/bin/env bash
set -euo pipefail

# SessionStart hook: prepend shims directory to PATH so that bare
# python/pip/pipx/uv-pip invocations are intercepted with uv suggestions.
#
# The suggested `uv run python ...` commands are unaffected by the shims;
# see the header comment in shims/python for why.

# Guard: only activate when uv is available
command -v uv &>/dev/null || exit 0

# Guard: CLAUDE_ENV_FILE must be set by the runtime
if [[ -z "${CLAUDE_ENV_FILE:-}" ]]; then
  echo "modern-python: CLAUDE_ENV_FILE not set; shims will not be installed" >&2
  exit 0
fi

shims_dir="$(cd "$(dirname "$0")/shims" && pwd)" || {
  echo "modern-python: shims directory not found" >&2
  exit 1
}

# SessionStart fires on startup, resume and compact, so this hook can run many
# times in one session. Appending unconditionally puts the shims directory on
# PATH once per fire, and the uv shim then forks once per PATH entry on every
# call. Write the line only if this session does not have it yet, checked
# across the session's env files as gh-cli's setup-shims.sh does.
env_line="export PATH=\"${shims_dir}:\${PATH}\""
if ! grep -qxF -- "$env_line" "$(dirname "$CLAUDE_ENV_FILE")"/*.sh 2>/dev/null; then
  echo "$env_line" >>"$CLAUDE_ENV_FILE"
fi
