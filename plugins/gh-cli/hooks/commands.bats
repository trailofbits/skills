#!/usr/bin/env bats
# Tests for how hooks.json launches the hook scripts.
#
# The scripts have their own suites; nothing exercised the command string that
# starts them. Codex on Windows runs hook commands through PowerShell, where
# `${CLAUDE_PLUGIN_ROOT:-.}` is not expansion syntax: PowerShell reads it as an
# undefined variable and passes "/hooks/<script>.sh" to bash, so every hook
# failed with "No such file or directory". The plugin root therefore has to be
# expanded inside bash (`bash -c 'exec …'`), not by the shell that launches bash.
#
# Verified outside this suite on PowerShell 7.7.1: the command form this file
# asserts fails for all five hooks, and the new form reaches every script.

setup() {
  HOOKS_JSON="${BATS_TEST_DIRNAME}/hooks.json"
  COMMANDS=$(jq -r '.. | objects | select(.type? == "command") | .command' "$HOOKS_JSON")
  # A hooks.json without commands would make every assertion below pass vacuously.
  if [[ -z "$COMMANDS" ]]; then
    echo "No hook commands found in $HOOKS_JSON"
    return 1
  fi
}

@test "commands: the plugin root is expanded by bash, not by the launching shell" {
  local cmd
  while IFS= read -r cmd; do
    [[ "$cmd" =~ ^bash\ -c\ \'exec\ \"\$\{CLAUDE_PLUGIN_ROOT:-\.\}/hooks/[a-z-]+\.sh\"\'$ ]] || {
      echo "command expands the plugin root outside bash: $cmd"
      return 1
    }
  done <<<"$COMMANDS"
}

@test "commands: each hook script exists and is executable" {
  local cmd script
  while IFS= read -r cmd; do
    script=$(printf '%s\n' "$cmd" | sed -E 's|.*/hooks/([a-z-]+\.sh).*|\1|')
    [[ -f "${BATS_TEST_DIRNAME}/${script}" ]] || {
      echo "missing hook script: ${script}"
      return 1
    }
    [[ -x "${BATS_TEST_DIRNAME}/${script}" ]] || {
      echo "hook script is not executable: ${script}"
      return 1
    }
  done <<<"$COMMANDS"
}

@test "commands: each command reaches its script through a POSIX shell" {
  # The scripts exit quietly on an empty payload, so a lost plugin root shows
  # up here as the bash "No such file or directory" exit, not as output.
  local cmd output
  while IFS= read -r cmd; do
    output=$(printf '{}' | CLAUDE_PLUGIN_ROOT="${BATS_TEST_DIRNAME}/.." sh -c "$cmd" 2>&1) || {
      echo "command failed: $cmd"
      echo "output: ${output}"
      return 1
    }
  done <<<"$COMMANDS"
}
