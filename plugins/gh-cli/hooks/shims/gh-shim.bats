#!/usr/bin/env bats
# shellcheck disable=SC2030,SC2031,SC2016
# SC2030/SC2031: bats @test functions run in subshells by design
# SC2016: single-quoted '$0'/'$@' in bash -c is intentional
# Tests for gh PATH shim

bats_require_minimum_version 1.5.0

SHIM="${BATS_TEST_DIRNAME}/gh"

setup() {
  # Create a fake gh binary that echoes its args
  FAKE_GH_DIR="$(mktemp -d)"
  printf '#!/usr/bin/env bash\necho "REAL_GH_CALLED $*"\n' >"$FAKE_GH_DIR/gh"
  chmod +x "$FAKE_GH_DIR/gh"

  SHIM_DIR="$(cd "$(dirname "$SHIM")" && pwd)"
  export ORIG_PATH="$PATH"
  export PATH="${SHIM_DIR}:${FAKE_GH_DIR}:${PATH}"

  unset CLAUDE_SESSION_ID 2>/dev/null || true
}

teardown() {
  export PATH="$ORIG_PATH"
  rm -rf "$FAKE_GH_DIR"
}

# Helper to run the shim and capture both stdout and stderr
run_shim() {
  run bash -c '"$0" "$@" 2>&1' "$SHIM" "$@"
}

assert_passthrough() {
  if [[ $status -ne 0 ]]; then
    echo "Expected exit 0 (passthrough), got exit $status"
    echo "Output: $output"
    return 1
  fi
  if [[ "$output" != *"REAL_GH_CALLED"* ]]; then
    echo "Expected passthrough to real gh"
    echo "Output: $output"
    return 1
  fi
}

assert_blocked() {
  if [[ $status -ne 1 ]]; then
    echo "Expected exit 1 (blocked), got exit $status"
    echo "Output: $output"
    return 1
  fi
  if [[ "$output" != *"ERROR"* ]]; then
    echo "Expected ERROR in output"
    echo "Output: $output"
    return 1
  fi
}

# =============================================================================
# Passthrough tests
# =============================================================================

@test "shim: passes through bare gh (no arguments)" {
  run_shim
  assert_passthrough
}

@test "shim: passes through gh pr list" {
  run_shim pr list
  assert_passthrough
}

@test "shim: passes through gh issue view" {
  run_shim issue view 123
  assert_passthrough
}

@test "shim: passes through gh api repos/.../releases" {
  run_shim api repos/owner/repo/releases/latest
  assert_passthrough
}

@test "shim: passes through gh repo view" {
  run_shim repo view owner/repo
  assert_passthrough
}

@test "shim: passes through gh api repos/.../pulls" {
  run_shim api repos/owner/repo/pulls
  assert_passthrough
}

@test "shim: passes through gh api repos/.../commits" {
  run_shim api repos/owner/repo/commits
  assert_passthrough
}

@test "shim: passes through gh api repos/.../issues" {
  run_shim api repos/owner/repo/issues
  assert_passthrough
}

# =============================================================================
# API contents deny tests
# =============================================================================

@test "shim: blocks gh api repos/.../contents/file.txt" {
  run_shim api repos/owner/repo/contents/file.txt --jq '.content'
  assert_blocked
}

@test "shim: blocks gh api repos/.../contents/ with jq name filter" {
  run_shim api repos/owner/repo/contents/src --jq '.[].name'
  assert_blocked
}

@test "shim: blocks gh api repos/.../contents/ with raw accept header" {
  run_shim api repos/owner/repo/contents/file.md -H "Accept: application/vnd.github.raw+json"
  assert_blocked
}

@test "shim: blocks gh api repos/.../contents/ when flags precede the endpoint" {
  run_shim api --jq '.content' repos/owner/repo/contents/file.txt
  assert_blocked
}

@test "shim: blocks gh api contents with --paginate" {
  run_shim api repos/owner/repo/contents/src --paginate --jq '.[].name'
  assert_blocked
}

@test "shim: blocks gh api contents for deep paths" {
  run_shim api repos/apple/container/contents/Sources/Services/main.swift
  assert_blocked
}

@test "shim: blocks gh api contents with query parameters" {
  run_shim api "repos/owner/repo/contents/file.py?ref=develop"
  assert_blocked
}

@test "shim: blocks gh api /repos/.../contents/ with leading slash" {
  run_shim api /repos/owner/repo/contents/file.txt
  assert_blocked
}

@test "shim: blocks gh api /repos/.../contents/ with leading slash and flags" {
  run_shim api --jq '.content' /repos/owner/repo/contents/file.txt
  assert_blocked
}

# =============================================================================
# API contents allow tests (non-contents endpoints pass through)
# =============================================================================

@test "shim: allows gh api repos/.../releases" {
  run_shim api repos/owner/repo/releases
  assert_passthrough
}

@test "shim: allows gh api repos/.../pulls with jq" {
  run_shim api repos/owner/repo/pulls --jq '.[].title'
  assert_passthrough
}

@test "shim: allows gh api rate_limit" {
  run_shim api rate_limit
  assert_passthrough
}

@test "shim: allows gh api graphql" {
  run_shim api graphql -f query='{ viewer { login } }'
  assert_passthrough
}

@test "shim: allows gh api with jq filter containing 'contents' string" {
  run_shim api repos/owner/repo/commits --jq '.[] | select(.message | contains("repos/x/y/contents"))'
  assert_passthrough
}

# =============================================================================
# Clone path deny tests
# =============================================================================

@test "shim: blocks clone to /tmp/repos/r" {
  run_shim repo clone owner/repo /tmp/repos/repo
  assert_blocked
}

@test "shim: blocks clone to /tmp/claude/gh-clones/r" {
  run_shim repo clone owner/repo /tmp/claude/gh-clones/repo
  assert_blocked
}

@test "shim: blocks clone to /var/folders/.../r" {
  run_shim repo clone owner/repo /var/folders/xx/yy/T/gh-clones/repo
  assert_blocked
}

@test "shim: blocks clone to /private/tmp/r" {
  run_shim repo clone owner/repo /private/tmp/repos/repo
  assert_blocked
}

@test "shim: blocks clone to /tmp/ without CLAUDE_SESSION_ID" {
  unset CLAUDE_SESSION_ID 2>/dev/null || true
  run_shim repo clone owner/repo /tmp/gh-clones-someid/repo
  assert_blocked
  [[ "$output" == *"CLAUDE_SESSION_ID is not set"* ]]
}

@test "shim: blocks clone with wrong session ID in path" {
  export CLAUDE_SESSION_ID="correct-session"
  run_shim repo clone owner/repo /tmp/gh-clones-wrong-session/repo
  assert_blocked
}

@test "shim: blocks clone to /tmp/ even when short flags precede the target path" {
  run_shim repo clone -u upstream owner/repo /tmp/repos/repo
  assert_blocked
}

@test "shim: blocks clone to /tmp/ even when long flags precede the target path" {
  run_shim repo clone --upstream-remote-name upstream owner/repo /tmp/repos/repo
  assert_blocked
}

# =============================================================================
# Clone path allow tests
# =============================================================================

@test "shim: allows clone without target dir" {
  run_shim repo clone owner/repo
  assert_passthrough
}

@test "shim: allows clone to relative path" {
  run_shim repo clone owner/repo ./local-clone
  assert_passthrough
}

@test "shim: allows clone to home directory" {
  run_shim repo clone owner/repo ~/projects/repo
  assert_passthrough
}

@test "shim: allows clone with only git flags" {
  run_shim repo clone owner/repo -- --depth 1
  assert_passthrough
}

@test "shim: allows clone to session-scoped temp path" {
  export CLAUDE_SESSION_ID="test-session-abc"
  run_shim repo clone owner/repo /tmp/gh-clones-test-session-abc/repo
  assert_passthrough
}

@test "shim: allows canonical clone pattern from docs (session path + -- --depth 1)" {
  export CLAUDE_SESSION_ID="test-session-abc"
  run_shim repo clone owner/repo /tmp/gh-clones-test-session-abc/repo -- --depth 1
  assert_passthrough
}

@test "shim: allows clone to absolute non-temp path" {
  run_shim repo clone owner/repo /home/user/repos/repo
  assert_passthrough
}

@test "shim: allows clone to path containing tmp but not starting with /tmp/" {
  run_shim repo clone owner/repo /home/user/tmp/repo
  assert_passthrough
}

@test "shim: allows clone to session-scoped /var/folders/ path" {
  export CLAUDE_SESSION_ID="test-session-abc"
  run_shim repo clone owner/repo /var/folders/xx/yy/T/gh-clones-test-session-abc/repo
  assert_passthrough
}

@test "shim: allows clone to session-scoped /private/tmp/ path" {
  export CLAUDE_SESSION_ID="test-session-abc"
  run_shim repo clone owner/repo /private/tmp/gh-clones-test-session-abc/repo
  assert_passthrough
}

# =============================================================================
# Suggestion quality
# =============================================================================

@test "shim: api contents deny suggests clone" {
  run_shim api repos/owner/repo/contents/file.txt
  assert_blocked
  [[ "$output" == *"gh repo clone owner/repo"* ]]
}

@test "shim: api contents deny suggests session-scoped path" {
  run_shim api repos/owner/repo/contents/file.txt
  assert_blocked
  [[ "$output" == *"CLAUDE_SESSION_ID"* ]]
}

@test "shim: api contents deny suggests --depth 1" {
  run_shim api repos/owner/repo/contents/file.txt
  assert_blocked
  [[ "$output" == *"--depth 1"* ]]
}

@test "shim: api contents deny extracts correct owner/repo" {
  run_shim api repos/apple/container/contents/Sources/main.swift
  assert_blocked
  [[ "$output" == *"gh repo clone apple/container"* ]]
}

@test "shim: clone deny with unset CLAUDE_SESSION_ID suggests workaround" {
  unset CLAUDE_SESSION_ID 2>/dev/null || true
  run_shim repo clone owner/repo /tmp/gh-clones/repo
  assert_blocked
  [[ "$output" == *"CLAUDE_SESSION_ID is not set"* ]]
  [[ "$output" == *"uuidgen"* ]]
}

@test "shim: clone deny with wrong session ID suggests session-scoped path" {
  export CLAUDE_SESSION_ID="correct-session"
  run_shim repo clone owner/repo /tmp/gh-clones-wrong/repo
  assert_blocked
  [[ "$output" == *"CLAUDE_SESSION_ID"* ]]
  [[ "$output" == *"Do NOT invent paths"* ]]
}

# =============================================================================
# Real gh not found
# =============================================================================

@test "shim: exits 127 when real gh not found" {
  # Build PATH without any gh binary (skip fake gh dir and dirs with real gh)
  local path_without_gh=""
  local IFS=:
  for dir in $ORIG_PATH; do
    [[ "$dir" == "$FAKE_GH_DIR" ]] && continue
    [[ -x "$dir/gh" ]] && continue
    path_without_gh="${path_without_gh:+${path_without_gh}:}$dir"
  done
  export PATH="${SHIM_DIR}:${path_without_gh}"
  run -127 bash -c '"$0" "$@" 2>&1' "$SHIM" pr list
}

# =============================================================================
# Reentry: other gh shims or wrappers on PATH
# =============================================================================
# Each case runs gh under a 5 s perl alarm (macOS has no timeout). perl
# puts gh in its own process group and kills the whole group on the alarm
# (a loop exits 137): an alarm left pending across the shim's exec chain
# can be lost, and a surviving loop would keep `run` waiting on its output.
# `run` captures stdout and stderr together.

# A second copy of this shim, in its own directory ($COPY_DIR)
copy_shim() {
  COPY_DIR="${BATS_TEST_TMPDIR}/copy"
  mkdir -p "$COPY_DIR"
  cp "$SHIM" "$COPY_DIR/gh"
}

@test "shim reentry: copy of the shim before it on PATH runs the real gh" {
  copy_shim
  export PATH="${COPY_DIR}:${SHIM_DIR}:${FAKE_GH_DIR}:${ORIG_PATH}"
  run perl -e 'alarm shift; setpgrp; $SIG{ALRM} = sub { kill KILL => 0 }; system @ARGV; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' 5 gh pr list
  assert_passthrough
}

@test "shim reentry: copy of the shim after it on PATH runs the real gh" {
  copy_shim
  export PATH="${SHIM_DIR}:${COPY_DIR}:${FAKE_GH_DIR}:${ORIG_PATH}"
  run perl -e 'alarm shift; setpgrp; $SIG{ALRM} = sub { kill KILL => 0 }; system @ARGV; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' 5 gh pr list
  assert_passthrough
}

@test "shim reentry: older shim without the fix on PATH runs the real gh" {
  local old_dir="${BATS_TEST_TMPDIR}/old"
  mkdir -p "$old_dir"
  # Path scan of the shim before the fix: skips only its own directory
  cat >"$old_dir/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
shim_dir="$(cd "$(dirname "$0")" && pwd)"
IFS=: read -ra path_entries <<<"${PATH:-}"
for dir in "${path_entries[@]}"; do
  resolved="$(cd "$dir" 2>/dev/null && pwd)" || continue
  [[ "$resolved" == "$shim_dir" ]] && continue
  if [[ -x "$resolved/gh" ]]; then
    set +e
    exec "$resolved/gh" "$@"
    echo "ERROR: gh-cli shim: failed to exec $resolved/gh (exit $?)" >&2
    exit 126
  fi
done
echo "ERROR: real gh binary not found on PATH" >&2
exit 127
EOF
  chmod +x "$old_dir/gh"

  export PATH="${old_dir}:${SHIM_DIR}:${FAKE_GH_DIR}:${ORIG_PATH}"
  run perl -e 'alarm shift; setpgrp; $SIG{ALRM} = sub { kill KILL => 0 }; system @ARGV; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' 5 gh pr list
  assert_passthrough

  export PATH="${SHIM_DIR}:${old_dir}:${FAKE_GH_DIR}:${ORIG_PATH}"
  run perl -e 'alarm shift; setpgrp; $SIG{ALRM} = sub { kill KILL => 0 }; system @ARGV; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' 5 gh pr list
  assert_passthrough
}

@test "shim reentry: two shims and no real gh fail fast with an error" {
  copy_shim
  # A PATH with no real gh at all. Dropping every directory that holds a gh
  # would also drop perl, rm and bash on Linux (gh ships in /usr/bin there),
  # so the tools the shim and this test need are linked into one directory.
  local tools_dir="${BATS_TEST_TMPDIR}/tools"
  mkdir -p "$tools_dir"
  local tool
  for tool in bash perl grep dirname rm; do
    ln -s "$(command -v "$tool")" "$tools_dir/$tool"
  done
  export PATH="${COPY_DIR}:${SHIM_DIR}:${tools_dir}"
  run -127 perl -e 'alarm shift; setpgrp; $SIG{ALRM} = sub { kill KILL => 0 }; system @ARGV; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' 5 gh pr list
  [[ "$output" == *"ERROR"* ]]
}

@test "shim reentry: wrapper that calls gh again stops with a loop error" {
  local wrapper_dir="${BATS_TEST_TMPDIR}/wrapper"
  mkdir -p "$wrapper_dir"
  printf '#!/usr/bin/env bash\nexec gh "$@"\n' >"$wrapper_dir/gh"
  chmod +x "$wrapper_dir/gh"
  export PATH="${SHIM_DIR}:${wrapper_dir}:${FAKE_GH_DIR}:${ORIG_PATH}"
  run perl -e 'alarm shift; setpgrp; $SIG{ALRM} = sub { kill KILL => 0 }; system @ARGV; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' 5 gh pr list
  [[ $status -ne 0 ]]
  [[ $status -ne 137 ]]
  [[ "$output" == *"loop"* ]]
}

@test "shim reentry: real gh that calls gh once still works" {
  local nested_dir="${BATS_TEST_TMPDIR}/nested"
  mkdir -p "$nested_dir"
  # Like a gh extension: the real gh runs gh again before answering
  printf '#!/usr/bin/env bash\nif [[ -z "${NESTED:-}" ]]; then NESTED=1 gh inner; fi\necho "REAL_GH_CALLED $*"\n' >"$nested_dir/gh"
  chmod +x "$nested_dir/gh"
  export PATH="${SHIM_DIR}:${nested_dir}:${ORIG_PATH}"
  run perl -e 'alarm shift; setpgrp; $SIG{ALRM} = sub { kill KILL => 0 }; system @ARGV; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' 5 gh pr list
  [[ $status -eq 0 ]]
  [[ "$output" == *"REAL_GH_CALLED inner"* ]]
  [[ "$output" == *"REAL_GH_CALLED pr list"* ]]
}
