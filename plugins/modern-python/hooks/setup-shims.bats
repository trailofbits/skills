#!/usr/bin/env bats
# Tests for setup-shims.sh SessionStart hook

SETUP_SCRIPT="${BATS_TEST_DIRNAME}/setup-shims.sh"

setup() {
  export CLAUDE_ENV_FILE
  CLAUDE_ENV_FILE="$(mktemp)"
  # Create a fake uv so the guard passes
  FAKE_BIN="$(mktemp -d)"
  echo '#!/usr/bin/env bash' >"$FAKE_BIN/uv"
  chmod +x "$FAKE_BIN/uv"
  export FAKE_BIN
  # Save original PATH
  export ORIG_PATH="$PATH"
}

teardown() {
  rm -f "$CLAUDE_ENV_FILE"
  rm -rf "$FAKE_BIN"
}

@test "exits silently when CLAUDE_ENV_FILE is not set" {
  run env -u CLAUDE_ENV_FILE PATH="${FAKE_BIN}:${ORIG_PATH}" \
    bash "$SETUP_SCRIPT"
  [[ $status -eq 0 ]]
}

@test "exits silently when uv is not available" {
  # Remove fake uv dir from PATH; keep rest so bash/coreutils work
  local path_without_uv=""
  local IFS=:
  for dir in $ORIG_PATH; do
    [[ "$dir" == "$FAKE_BIN" ]] && continue
    # Also skip dirs with real uv
    [[ -x "$dir/uv" ]] && continue
    path_without_uv="${path_without_uv:+${path_without_uv}:}$dir"
  done
  run env PATH="$path_without_uv" CLAUDE_ENV_FILE="$CLAUDE_ENV_FILE" \
    bash "$SETUP_SCRIPT"
  [[ $status -eq 0 ]]
  [[ ! -s "$CLAUDE_ENV_FILE" ]]
}

@test "writes PATH export to CLAUDE_ENV_FILE" {
  run env PATH="${FAKE_BIN}:${ORIG_PATH}" bash "$SETUP_SCRIPT"
  [[ $status -eq 0 ]]
  grep -q 'export PATH=' "$CLAUDE_ENV_FILE"
}

@test "shims dir appears in PATH export" {
  env PATH="${FAKE_BIN}:${ORIG_PATH}" bash "$SETUP_SCRIPT"
  local shims_dir
  shims_dir="$(cd "${BATS_TEST_DIRNAME}/shims" && pwd)"
  grep -q "$shims_dir" "$CLAUDE_ENV_FILE"
}

@test "shims dir is an absolute path" {
  env PATH="${FAKE_BIN}:${ORIG_PATH}" bash "$SETUP_SCRIPT"
  local line
  line="$(cat "$CLAUDE_ENV_FILE")"
  [[ "$line" =~ export\ PATH=\"/ ]]
}

@test "appends to existing CLAUDE_ENV_FILE content" {
  echo 'export FOO=bar' >"$CLAUDE_ENV_FILE"
  env PATH="${FAKE_BIN}:${ORIG_PATH}" bash "$SETUP_SCRIPT"
  grep -q 'export FOO=bar' "$CLAUDE_ENV_FILE"
  grep -q 'export PATH=' "$CLAUDE_ENV_FILE"
}

@test "does not duplicate the PATH export across repeated SessionStart fires" {
  # SessionStart fires on startup, resume and compact. Appending unconditionally
  # puts the shims directory on PATH once per fire, and the uv shim then forks
  # once per PATH entry on every call. See #515.
  local session_env
  session_env="$(mktemp -d)"
  local env_file="${session_env}/sessionstart-hook-1.sh"
  : >"$env_file"

  for _ in 1 2 3; do
    run env PATH="${FAKE_BIN}:${ORIG_PATH}" CLAUDE_ENV_FILE="$env_file" \
      bash "$SETUP_SCRIPT"
    [[ $status -eq 0 ]]
  done

  [[ "$(grep -c 'export PATH=' "$env_file")" -eq 1 ]]
  rm -rf "$session_env"
}

@test "does not duplicate the PATH export across the session's env files" {
  # Resume and compact give the hook a new env file in the same session
  # directory, and the runtime sources all of them.
  local session_env
  session_env="$(mktemp -d)"
  : >"${session_env}/sessionstart-hook-1.sh"
  : >"${session_env}/sessionstart-hook-2.sh"

  for n in 1 2 1; do
    run env PATH="${FAKE_BIN}:${ORIG_PATH}" \
      CLAUDE_ENV_FILE="${session_env}/sessionstart-hook-${n}.sh" \
      bash "$SETUP_SCRIPT"
    [[ $status -eq 0 ]]
  done

  [[ "$(cat "${session_env}"/*.sh | grep -c 'export PATH=')" -eq 1 ]]
  rm -rf "$session_env"
}
