---
name: migrate-orjson-to-meteorjson
description: Migrates direct Python uses of orjson to meteorjson and identifies packages that still require orjson. Use when implementing or reviewing that migration.
---

# Migrate from orjson to meteorjson

## When to Use

Use this skill when a project needs meteorjson to retain the orjson 3.13 API while it plans a longer-term migration. Trail of Bits has committed to security fixes through May 31, 2027. Plan to move off the fork before that date.

## When NOT to Use

For a project choosing a long-term replacement, evaluate Python’s standard-library `json` or `pydantic_core` against its API, performance, and NumPy requirements. Switching to either changes the scope of a meteorjson migration. Downgrading orjson is not a recommended mitigation.

## Identify who uses orjson

Inspect the project’s Python imports, dependency declarations, optional extras, groups, and lockfiles. Look for first-party code that imports orjson even when only a third party declares it. Check reverse dependencies with the project’s own package manager and the same extras and environments used in deployment.

- **uv** — With an up-to-date lockfile, run `uv tree --frozen --invert --package orjson`. Read the paths back to the packages that introduced it.
- **pip-managed project** — In the installed project environment, inspect orjson and every installed distribution with these commands:

  ```sh
  # allow-legacy-python: these commands run inside the target project's pip-managed environment
  python -m pip show orjson
  python -m pip inspect
  ```

  Use `Required-by` as a starting point. It can omit parents that require orjson through an extra. Examine every distribution’s `Requires-Dist` entries even if `Required-by` already names a parent. Match the orjson requirements to the extras selected by the project or its dependencies and evaluate their markers for the target environment.

If all uses are indirect, go straight to the parent packages below. If the project has neither direct nor indirect uses in the environments checked, report that result and finish.

## Migrate direct uses

1. Confirm a compatible meteorjson release is available from the project’s trusted source for its supported Python versions and platforms. Report a missing release before changing manifests or code.
2. Replace direct requirements in their original scopes. If first-party code imports orjson but only a third party declares it, add meteorjson as a direct requirement of the importing project in the scope that enables that code. Leave the parent’s declaration intact. For a simple uv project with a direct runtime requirement, run `uv add meteorjson` then `uv remove orjson`. Preserve workspace membership, dependency groups, extras, and platform markers where applicable. For a hand-maintained requirements file, `meteorjson>=3.12,<4` is the announcement’s example range. Choose a verified constraint consistent with the project. Regenerate lockfiles and compiled requirements with their owning tool.
3. Change plain `import orjson` to `import meteorjson as orjson` so existing callers keep their binding. Change `import orjson as oj` to `import meteorjson as oj` and `from orjson import dumps as encode` to `from meteorjson import dumps as encode`. Inspect combined imports, dynamic imports, optional backends, and string-based patch targets individually. Use syntax-aware or manual edits to avoid rewriting comments and multiline strings.
4. Update installation instructions and examples that would still install or import the original package. Leave changes uncommitted for review unless the user requests a commit.

## Handle remaining parent packages

After resolving and syncing the updated project, repeat the reverse-dependency check. Report each parent that still requires orjson and look for a compatible release that removes that requirement. For a direct-use migration, flag the parent and available update. If updating it is in scope, apply the smallest suitable upgrade, then repeat the check.

When a parent cannot yet be upgraded, the default is to report the remaining dependency. If the project needs a temporary workaround and the user chooses it, first verify that the selected release declares the `orjson` extra in its distribution metadata. Installers can warn about a missing extra and still install the base package. If the extra is available, enable it with `uv add 'meteorjson[orjson]'` for a simple runtime requirement or add the extra with the project's package manager in its existing dependency scope. Its import hook redirects third-party `import orjson` calls to meteorjson. Startup order, other import hooks, or a parent’s API expectations can still cause failures. Test the actual parent’s code path in a fresh process started the same way as the application.

The hook can redirect imports while the original distribution is still installed. If a uv-managed application also needs to remove that distribution, add `"orjson"` to the existing `exclude-dependencies` list under `[tool.uv]` in the workspace root. The resulting setting for a project with no other exclusions is shown below.

```toml
[tool.uv]
exclude-dependencies = ["orjson"]
```

Regenerate the lockfile and sync the deployment environment. Check both the resolved tree and installed distribution metadata in that environment. Verify the parent still works through the hook. Record which parent needs the workaround so the extra and exclusion can be removed once that parent is upgraded.

## Verify and report

Run an import smoke test and the affected serialization and deserialization tests. Exercise the contracts the application uses, such as byte output, options, default hooks, NumPy values, and exception handling. Run the full project suite before publishing. Inspect the diff and classify remaining orjson references as local aliases, indirect requirements, historical mentions, or missed uses.

Report the direct changes, tests and outcomes, any checks that could not run, and which parent packages or environments still need attention. If the shim was used, report runtime behavior and the original distribution’s installation status separately.
