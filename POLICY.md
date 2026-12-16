# Engineering Policy (Non-Negotiable)

These rules are mandatory for every coding change.
A task is incomplete if any mandatory rule is not satisfied.

## Must Rules

- MUST: Use focused reproducer tests first when debugging bugs.
- MUST: For Lua issues, create a Lua reproducer test first (prefer JSON fixtures in `testdata/` when applicable).
- MUST: For Go issues, create a focused Go reproducer test first.
- MUST: Keep good reproducer tests in the repository when they add coverage or prevent regressions.
- MUST: Apply DRY strictly; avoid duplicated logic and copy-paste implementations.
- MUST: Follow OOP-oriented design with small responsibilities, clear boundaries, and composition-first structure.
- MUST: Write code comments and technical docs in English.
- MUST (CRITICAL, Go 1.27): Always run Go tests with `GOEXPERIMENT=runtimesecret` as prefix.
    - Required command pattern: `GOEXPERIMENT=runtimesecret go test ...`
- MUST: Keep `.golangci.yml` aligned with the repository guardrail policy and
  run golangci-lint 2.16.0 through `make lint` or `make guardrails`.
- MUST: Keep numbered rollout-stage terminology out of source code, tests,
  docs, filenames, branch names, tags, commit subjects, and commit bodies. Use
  domain-specific names such as `baseline`, `authority`, `identity`, or the
  concrete feature name instead.
- MUST: Perform all development and editing work on the `features` branch.
  Never implement changes directly on another branch unless the user explicitly
  names an exception. Use `main` only for release integration after the intended
  changes have been committed and validated on `features`; do not edit code
  there.
    - Named exception: a project branch below `feature/` that the user has
      named for one project. `feature/dynconfig` carries the
      dynamic-configuration project (managed resources, secret references);
      work for that project happens there and reaches `features` only through a
      merge the user asks for.
- MUST: Write commit messages as `Prefix: Concise headline`, using only the
  approved prefixes `Add`, `Change`, `Fix`, `Remove`, `Refactor`, `Test`,
  `Docs`, `Build`, `Ci`, `Vendor`, `Security`, and `Chore`.
- MUST: Use the commit subject as a headline for what was fundamentally done,
  then use the body as a short bullet list of the essential implementation,
  validation, operator-facing, packaging, or dependency details.
- MUST: Split unrelated work into separate commits when no single approved
  prefix and headline describes the change cleanly.
- MUST: Before pushing `main` or any `v*` version tag, run
  `make release-guardrails` or use the pre-push hook installed by
  `make install-hooks`.
- MUST: Push release-sensitive refs only from a clean checkout whose `HEAD`
  is the pushed `main` or version-tag commit.
- MUST: Treat `govulncheck` findings as publish blockers for `main` and
  version tags unless a documented maintainer exception is made.

## Definition Of Done (Required)

- [ ] Reproducer test added first for bugfixes (or explicit reason documented in PR).
- [ ] DRY check completed; duplicate logic removed or intentionally shared.
- [ ] OOP structure verified; responsibilities are small and cohesive.
- [ ] Comments/docs introduced in this change are English-only.
- [ ] Development and editing were performed on `features`, or on the project
      branch the user named; `main` was used only for release integration, if
      applicable.
- [ ] `make guardrails` passes locally and in CI.
- [ ] `golangci-lint` findings are fixed or intentionally documented.
- [ ] Commit messages use the approved prefix, headline, and bullet-list body
      format.
- [ ] Release-sensitive pushes to `main` or `v*` tags are covered by
      `make release-guardrails` or the installed pre-push hook.
