# Check Landlock

The [check-landlock skill](skills/check-landlock/SKILL.md) checks Linux sandboxes for common Landlock mistakes, such as granting write access too broadly or starting a worker after enforcement fails.

## Installation

In a terminal for Codex, run

```sh
codex plugin marketplace add trailofbits/skills
codex plugin add check-landlock@trailofbits
```

In Claude Code, run

```text
/plugin marketplace add trailofbits/skills
/plugin install check-landlock@trailofbits
```

## Example

> Review our Landlock isolation layer. Workers may write to `/job/output`, but templates in `/job/templates` must stay read-only. Can the default or a user-supplied profile give workers more access than that?

If a single ruleset grants write access to `/job`, a read-only rule on `/job/templates` still leaves templates writable. A review should point to both grants, identify the affected profile, and recommend narrowing the write grant to `/job/output`. A write grant already limited to that sibling directory is consistent with the policy.

## Invocation

In Codex, ask `$check-landlock` to review your launcher or profile. In Claude Code, use `/check-landlock:check-landlock`. Include the policy the worker must satisfy and the deployment profile if these are defined outside the repository.
