---
name: check-landlock
description: Reviews Linux Landlock sandboxes for gaps between promised and effective restrictions. Use when auditing a Landlock policy, launcher, or library integration.
allowed-tools: Read Grep Glob WebFetch(domain:docs.kernel.org)
---

# Check a Landlock sandbox

Start at the production entry point that launches the workload. Identify what the project promises to protect, which restrictions are required, and which are explicitly best effort. If the codebase is a library, identify which Landlock-related decisions it delegates to its caller.

Then, find which Landlock rulesets are added by default, including which grants are added to user-supplied directories.

## What does the ruleset cover?

- Compare the intended restrictions with the rights the ruleset **handles**, then with the rights individual rules **allow**. Most rights omitted from the handled set remain outside that ruleset. For example, a policy that promises read-only files needs to account for truncation separately from writing.
- Follow the runtime ABI probe (`LANDLOCK_CREATE_RULESET_VERSION` or its wrapper). Trace what reaches the workload with full support, partial support, and Landlock disabled or unavailable. Check build-time feature detection and fallback stubs too. If a required restriction drops out, identify the control that still enforces it or the branch that must stop the launch. For an intentional downgrade, check how the caller learns which protections remain.

## What access do the rules grant together?

Within one ruleset, filesystem allowances accumulate. If `/workspace` grants writes, a read-only rule for `/workspace/reference` leaves those write grants in place. Compare ancestor and descendant grants in the defaults and in combinations users can configure, including rights to create, remove, or rename entries. Report any overlaps that may be granting more permissions than intended.

## Does enforcement reach the workload?

- Follow the results of `landlock_create_ruleset()`, `landlock_add_rule()`, and `landlock_restrict_self()` through their callers to the workload handoff. Check the unprivileged launcher's `no_new_privs` setup and enforcement errors, including the 16-layer limit.
- Read the wrapper's success contract. Rust's `landlock` can return `Ok` with `PartiallyEnforced` or `NotEnforced`. Go's `BestEffort` can return `nil` with Landlock unavailable. Make sure syscall failures are detected by validating they return `-1` instead of relying on a potentially stale `errno`.
- Identify which thread installs the policy, when workers start, and which descendants inherit it across exec. Check how the launcher covers existing threads. Existing child processes keep their own restrictions. Inventory sensitive descriptors opened or inherited before enforcement, including any deliberately passed through exec. An already-open writable file can remain writable.

## Where does the workload need another control?

Compare the workload's actual capabilities and other isolation layers with its promises. For example, check whether a workload that promises host isolation retains effective host `CAP_SYS_MODULE`. Use the deployment's namespace and privilege configuration to assess that claim.

For version-sensitive gaps, consult the [kernel Landlock documentation](https://docs.kernel.org/userspace-api/landlock.html). Check the operations the policy depends on, such as file ownership changes, network destination addresses, or System V IPC. If the project relies on seccomp, namespaces, or another layer for one of them, verify the specific rule and where it takes effect.

## Rationalizations to Reject

- "The worker got a permission error, so Landlock is active." Check what denied the operation. Ordinary filesystem permissions can produce the same error with Landlock disabled.
- "Partial enforcement means the sandbox is broken." Identify which restriction was lost, whether the workload requires it, and whether another active control enforces it.

## Report

Lead with findings ordered by impact. For each, cite the file and line, the affected configuration, the promised and effective behavior, and the smallest correction. Suggest a focused regression check, such as asserting that a required-mode launcher never starts its worker when enforcement fails. Close with the paths and configurations reviewed and any deployment assumptions or test gaps. One special patch recommendation case to consider is when you find overlapping rules in the same ruleset: in this case, do not suggest using multiple rulesets (even though Landlock intersects their respective grants) because that usually will break access to files that the ancestor rule was granting access to; instead, investigate whether it is feasible in this codebase to move the child directory to another place in the filesystem so that the rules no longer overlap, or alternatively suggest combining different isolation layers to ensure that the child directory is not granted more access than it should. If the evidence supports no findings, say so and identify what you could verify.
