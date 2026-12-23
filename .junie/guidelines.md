Nauthilus development guidelines (project-specific)

This document captures practical, project-specific details to build, configure, test, and extend Nauthilus efficiently. It assumes familiarity with Go, Make, Docker, Redis, OIDC, and typical testing patterns.

0. Non-negotiable rules (must always be enforced)

- These rules are mandatory for every coding change. A task is incomplete if any mandatory rule is missed.
- MUST: Use focused reproducer tests first when debugging bugs.
- MUST: For Lua issues, create a Lua reproducer test first (prefer JSON fixtures in testdata when applicable).
- MUST: For Go issues, create a focused Go reproducer test first.
- MUST: Keep good reproducer tests in the repository when they add coverage or prevent regressions.
- MUST: Apply DRY strictly; avoid duplicated logic and copy-paste implementations.
- MUST: Follow OOP-oriented design with small responsibilities, clear boundaries, and composition-first structure.
- MUST: Write code comments and technical docs in English.
- MUST: Document newly added or changed non-exported functions and methods with concise English comments that explain responsibility or non-obvious behavior.
- MUST: Keep numbered rollout-stage terminology out of source code, tests, docs, filenames, branch names, tags, commit subjects, and commit bodies. Use domain-specific names such as `baseline`, `authority`, `identity`, or the concrete feature name instead.
- MUST: Perform all development and editing work on the `features` branch. Never implement changes directly on another branch unless the user explicitly names an exception. Use `main` only for release integration after the intended changes have been committed and validated on `features`; do not edit code there.
    - Named exception: a project branch below `feature/` that the user has named for one project. `feature/dynconfig` carries the dynamic-configuration project (managed resources, secret references); work for that project happens there and reaches `features` only through a merge the user asks for. Pushes to `feature/<name>` run the guardrail, unit-test, Lua-plugin, CodeQL, reputation-journal, and managed-store-etcd workflows that `features` runs; development packages are still built from `features` only. They publish the debug image as `ghcr.io/<owner>/nauthilus:<name>` and `:<name>-dbg`, and the server in it reports the version `<name>-dbg`. `<name>` must be a lower-case image tag without a further `/`; a release tag shape, `dev`, `latest`, `stable`, or a name ending in `-dbg` fails the image build (`scripts/branch_image_tag.py`). Bringing `features` into the project branch, for example the PGO refresh commit, needs no extra approval.
- MUST (CRITICAL, GO 1.27): ALWAYS prefix Go test commands with `GOEXPERIMENT=runtimesecret`.
    - Required form: `GOEXPERIMENT=runtimesecret go test ...`
    - This is mandatory for every Go 1.27 test run and must never be skipped.
- Definition Of Done (required for every coding task):
    - [ ] Reproducer test added first for bugfixes (or explicit reason documented in PR).
    - [ ] DRY check completed; duplicate logic removed or intentionally shared.
    - [ ] OOP structure verified; responsibilities are small and cohesive.
    - [ ] Comments/docs introduced in this change are English-only.
    - [ ] Newly added or changed non-exported functions/methods have concise English comments.
    - [ ] Development and editing were performed on `features`, or on the project branch the user named; `main` was used only for release integration, if applicable.
    - [ ] make guardrails passes locally and in CI.

1. Build and configuration

- Toolchain and modules
  - Go version: the module sets go 1.27 (see go.mod). Use exactly Go 1.27.5; changing the toolchain requires an explicit contract update.
  - Lint version: local and CI guardrails require golangci-lint 2.16.0.
  - Protobuf generation: use protoc 36.1 and the Go generator versions pinned in scripts/protobuf-toolchain.env. Local generation and CI enforce these versions.
  - Vendor mode: the Makefile builds with -mod=vendor. Keep vendor/ in sync (go mod vendor) when updating deps.
- Makefile targets (preferred workflow)
  - make build: builds server binary to nauthilus/bin/nauthilus with trimpath and ldflags that set main.version and main.buildTime.
  - make build-client: builds client binary to nauthilus/bin/nauthilus-client with trimpath.
  - make test: runs unit tests in short mode across all packages (excludes vendor).
  - make race: runs tests with -race in short mode.
  - make msan: runs tests with -msan in short mode (requires platform support).
  - make lint: runs the pinned golangci-lint on Go code changed since `GOLANGCI_NEW_FROM_REV` (default `HEAD`, so only uncommitted changes); pass the pushed base, for example `GOLANGCI_NEW_FROM_REV=origin/features`, to include local commits. `make guardrails` runs it, and CI runs it for pull requests and pushes.
  - make govulncheck: runs Go vulnerability analysis across all packages except the documented maintainer exceptions in `GOVULNCHECK_EXCLUDED_PACKAGES` (requires `govulncheck` in PATH; `make print-govulncheck-version` prints the pinned version). Exceptions are limited to non-server tools whose findings have no upstream fix, and CI runs the same target.
  - make release-guardrails: runs the normal guardrails, `govulncheck`, and the complete identity-proxy Compose/Playwright E2E gate; use this before publishing `main` or version tags. The release E2E wrapper always removes its Compose stack on exit.
  - make install|uninstall: manages /usr/local/sbin/nauthilus and systemd unit.
  - make install-hooks: installs the repository Git hooks; the pre-push hook runs `make govulncheck` before pushing `main` or `v*` tags.
- Direct build (without Make)
  - go build -mod=vendor -trimpath -v -ldflags "-X main.buildTime=$(date -u +'%Y-%m-%dT%H:%M:%SZ') -X main.version=$(git describe --tags --abbrev=0)-$(git rev-parse --short HEAD)" -o nauthilus/bin/nauthilus ./server
- Runtime configuration
  - Server entrypoint: ./server is a main package (server/main.go).
  - Client entrypoint: ./client is a main package (client/main.go).
  - Flags (parsed in server.go):
    - -version: print version and exit.
    - -config <path>: path to the configuration file. If set, server validates file existence.
    - -config-format <yaml|json|toml|...>: viper config type, default yaml.
  - The config package exposes config.ConfigFilePath and getters to read the loaded configuration. Viper is used under the hood; you can use YAML (default), JSON, TOML, etc.
  - Insights and profiles: block profiling can be toggled via configuration (see config.GetFile().GetServer().GetInsights()).
  - Redis: client initialization is centralized in server/rediscli; for unit tests we rely on redismock, see Testing section.

2. Testing

- Running tests
    - CRITICAL (Go 1.27): Always run tests with `GOEXPERIMENT=runtimesecret`.
  - Repository-wide unit tests (short):
      - `GOEXPERIMENT=runtimesecret make test` or `GOEXPERIMENT=runtimesecret go test -short ./...`
  - With the race detector:
      - `GOEXPERIMENT=runtimesecret make race` or `GOEXPERIMENT=runtimesecret go test -race -short ./...`
  - With MSAN (platform-dependent):
      - `GOEXPERIMENT=runtimesecret make msan` or `GOEXPERIMENT=runtimesecret go test -msan -short ./...`
  - Package-scoped runs (useful while iterating):
      - `GOEXPERIMENT=runtimesecret go test -v ./server/util`
      - `GOEXPERIMENT=runtimesecret go test -run <Regex> ./server/lualib/redislib`
  - If the default Go build cache is not writable in a sandbox, use a local cache path, for example:
      - `GOEXPERIMENT=runtimesecret GOCACHE=/tmp/nauthilus-go-cache go test ./server/config`
- External dependencies and isolation
  - Redis is mocked using github.com/go-redis/redismock/v9 in unit tests. Avoid hitting real Redis in unit tests; prefer rediscli.NewTestClient(...) with a redismock client when the code path touches Redis.
  - Lua: Lua-related tests use github.com/croessner/gopher-lua-jit and preload modules via lualib.LoaderModX. Keep tests hermetic by constructing an L state and PreloadModule calls. Example: L.PreloadModule(definitions.LuaModRedis, LoaderModRedis(ctx)).
  - HTTP and Gin: tests use httptest/httptest.ResponseRecorder where applicable. Prefer JSON-iter used in the project if encoding/decoding is under test.
  - Debugging rule for Lua issues: first create a Lua-focused reproducer test (preferably JSON-driven using fixtures
    from testdata when applicable) that reproduces the problem. Good tests that improve coverage may be kept in the
    repository.
  - Debugging rule for Go issues: apply the same approach and first create a focused Go test that reproduces the
    problem. Good tests that improve coverage may be kept in the repository.
  - Browser E2E (Playwright/MCP) with WebAuthn:
      - Do not rely on platform authenticators (e.g., Touch ID) for automated flows.
      - Always create a CDP VirtualAuthenticator (`WebAuthn.enable` + `WebAuthn.addVirtualAuthenticator`) at test start
        and use it for both registration and login.
      - Keep E2E deterministic: clear cookies between flows, register a dedicated virtual key name, and assert the
        virtual credential/sign counter via `WebAuthn.getCredentials` when validating usage.
      - This is the default strategy for automating `/mfa/webauthn/register` and `/login/webauthn` without manual OTP
        assistance.
- Golden and table-driven tests
  - The codebase uses table-driven tests extensively and a few golden comparisons (e.g., response JSON). Keep JSON iteration deterministic; when tests fail due to ordering, use maps with stable encoding or compare unmarshaled structures.
- Adding a new test
  - Place _test.go alongside the code under test, using the same package unless you deliberately want black-box tests (package <pkg>_test).
  - Use testify (github.com/stretchr/testify) as imported in go.mod if you prefer its assertions; the repository also uses the standard library testing package widely.
  - For code touching Redis:
    - db, mock := redismock.NewClientMock()
    - rediscli.NewTestClient(db) // inject mock client used by redislib/handlers
    - Define mock.Expect... calls; ensure mock.ExpectationsWereMet() passes (often implicitly verified by test termination; explicitly check if needed).
  - For Lua-facing code:
    - L := lua.NewState(); defer L.Close()
    - L.PreloadModule(definitions.LuaModRedis, LoaderModRedis(ctx)) and similar module preloaders
    - L.DoString(...) or load compiled Lua chunks; read results via L.GetGlobal("var").
  - Keep tests short and environment-agnostic. Place long/integration tests behind build tags or separate make targets if needed.
- Example: minimal test (pattern)
  - Create server/util/example_test.go with:
    - package util
    - import "testing"
    - func TestExample(t *testing.T) { if 2+2 != 4 { t.Fatal("broken math") } }
  - Run it with: go test -run TestExample ./server/util -v

We verified this flow by temporarily adding a trivial test under server/util and running it with go test; the file is removed per task policy after verification.

3. Additional development information

- Language for comments and docs
  - Write all code comments and public Go doc comments in English only. This includes inline // ..., block /* ... */, and doc comments above declarations, as well as Lua -- comments and YAML/TOML # comments. User‑facing messages may be localized; internal comments must remain English.
  - Document non-exported functions and methods introduced or touched by a change as well as exported declarations. Keep these comments concise and focused on responsibility, boundaries, or non-obvious behavior.
  - Prefer English for commit messages and PR descriptions as well, to keep the history consistent.
- Linting and whitespace (mandatory)
  - Keep code readable — no “pressed” code. The following whitespace/cuddling rules are mandatory and should be enforced locally (see golangci-lint snippet below):
    - Do not cuddle declarations with control flow: put a blank line between a block of variable/constant declarations and a following if/for/switch/select.
    - After a closing if/for/switch block, insert a blank line before unrelated code. Exception: else/else if belongs directly after the closing brace of the same if.
    - Keep at most one blank line between logical blocks; avoid multiple consecutive empty lines.
    - Example (good):
      
      // local declarations
      v := compute()
      n := len(v)
      
      if n == 0 {
          return nil
      }
      
      doSomething(v)
      
    - Example (bad – declarations cuddled to if, missing blank line after if):
      
      v := compute()
      n := len(v)
      if n == 0 {
          return nil
      }
      doSomething(v)
      
  - Run a linter locally before pushing. Recommended baseline: golangci-lint with wsl (whitespace), funlen (function size), gocyclo (complexity), dupl/goconst (duplication), revive/govet (general quality), errcheck.
  - Optional golangci-lint configuration (add a .golangci.yml at repo root):
    
    linters:
      enable:
        - wsl         # whitespace/cuddling rules
        - funlen      # maximum function length
        - gocyclo     # cyclomatic complexity
        - dupl        # duplicate code blocks
        - goconst     # duplicate literals/consts
        - revive      # general lint rules (successor of golint)
        - govet       # vet checks
        - errcheck    # error handling
        - unused      # unused constants, variables, functions, and types
    linters-settings:
      wsl:
        allow-assign-and-anything: false
        allow-cuddle-declarations: false   # force a blank line before control flow after declarations
        allow-cuddle-return-with-block: false
        allow-trailing-comment: true
      funlen:
        lines: 60         # soft cap; refactor above this
        statements: 40
      gocyclo:
        min-complexity: 12
      dupl:
        threshold: 75
      goconst:
        min-occurrences: 2
        min-lines: 2
- Code style and layout
  - Standard Go formatting via gofmt/goimports; keep imports grouped and minimal. The repo favors standard testing and explicit error checks.
  - Logging: the server uses a custom log package with levels (server/log and server/log/level), plus slog/jsoniter integrations. Prefer level.Debug/Info/Warn/Error wrappers to keep logs structured. For bridging standard log to slog, server uses a custom writer (see server.go).
  - JSON: json-iterator (ConfigFastest) is used for performance-sensitive JSON encoding/decoding.
  - Vendoring: updates to dependencies must be vendored (go mod tidy && go mod vendor) so Makefile builds are reproducible.
- Design preferences (OO, small and DRY) — MANDATORY
    - The DRY (Don't Repeat Yourself) principle is a **hard requirement** for every change in this project. Duplicated
      logic, repeated code blocks, and copy-paste patterns are not acceptable. Every piece of knowledge or logic must
      have a single, authoritative representation in the codebase.
        - Before writing new code, check whether similar logic already exists. If it does, refactor it into a shared
          helper, method, or package and reuse it.
        - Extract common code into private helpers, utility functions, or shared packages rather than duplicating it
          across call sites.
        - Promote repeated string literals and magic numbers into named constants (use `goconst` linter to detect
          violations).
        - In tests, use table-driven test patterns to consolidate similar test flows instead of duplicating test logic.
        - When duplicated or copy-paste code is discovered during any task (even if unrelated to the current issue), *
          *report it to the user** and ask whether it should be cleaned up as a follow-up. Do not silently ignore DRY
          violations.
    - Prefer an object-oriented, clean architecture style:
        - Use small, focused types with methods. Each type should have a single, clear responsibility.
        - Define narrow interfaces at package boundaries (e.g., storage, Redis, HTTP clients) and inject them where
          needed for testability and loose coupling.
        - Apply composition over inheritance — embed smaller types or use interfaces to compose behavior.
        - Encapsulate implementation details; expose only what is needed through exported methods and interfaces.
        - When a function or method grows beyond its responsibility, split it into smaller, well-named helpers or
          refactor it into a dedicated type with methods.
  - Keep functions short and focused. As a guideline, aim for fewer than ~60 lines and low cyclomatic complexity; split into helpers or methods when a function grows, or when multiple responsibilities appear.
  - Favor early returns to keep indentation shallow; prefer explicit error handling over deeply nested branches.
- Memory and Performance optimization (Structs)
  - Optimize structs for padding by ordering fields from largest to smallest to minimize memory overhead.
  - Keep structs GC PtrData-friendly: group pointer-containing fields (pointers, slices, maps, channels, interfaces)
    together (preferably at the beginning) to reduce the PtrData area that the garbage collector needs to scan.
- Profiles and observability
  - Block profiling is toggled via the configuration (insights). When enabled, runtime.SetBlockProfileRate(1) is applied. Ensure pprof endpoints or collection are configured if you need to consume profiles.
  - Prometheus metrics are used; instance info metric is labeled with instance name and version (stats.GetMetrics().GetInstanceInfo()).
- Configuration patterns
  - Viper drives configuration loading. -config and -config-format flags steer source and format. Many features are optional (RBLs, brute force, OAuth2, LDAP). Use config.GetFile().<Feature>() getters rather than accessing raw Viper state.
  - Lua initialization: if configured, init scripts are loaded via hook.RunLuaInit for each path found in the config file.
- Testing tips specific to this repo
  - Delve (`dlv`) is the preferred optional debugger when a focused reproducer needs state, call-stack, goroutine, or
    breakpoint inspection beyond logs and assertions. Start from a focused local test or sanitized local server
    configuration; do not attach to production processes without explicit operator approval.
  - Preserve the Go 1.27 experiment when debugging tests or binaries, for example
    `GOEXPERIMENT=runtimesecret dlv test ./server/package -- -test.run TestName -test.count=1` or
    `GOEXPERIMENT=runtimesecret dlv debug ./server -- -config /path/to/local.yml`.
  - Keep the reproducer test as regression coverage when it adds value. A successful debugger session supplements but
    does not replace the focused test, normal validation, or release guardrails.
  - When adding code that depends on Redis, prefer writing the logic against an interface and redirect rediscli.GetClient() calls to test clients via rediscli.NewTestClient.
  - For Lua bridges, ensure module names match definitions (definitions.LuaModXYZ). Preload all modules you call from Lua in tests; otherwise DoString will fail.
  - Some packages do not have tests (handlers, router); create tests at the boundary with httptest and fake config states.
- CI expectations
  - The repository includes a GitHub Actions workflow for stable builds. Aim for `go test -short ./...` to pass without external services.
  - Before pushing `main` or any `v*` version tag, run `make release-guardrails`. The installed pre-push hook supplements this with `govulncheck` but does not replace the Compose/Playwright E2E gate.
  - Release-sensitive pushes must be made from a clean checkout whose `HEAD` is the pushed `main` or version-tag commit, so local `govulncheck` analyzes the exact content being published.
  - Treat `govulncheck` findings as publish blockers for `main` and version tags unless a documented maintainer exception is made.

4. Quick commands reference

- Build server: make build
- Build client: make build-client
- Test (short): make test or go test -short ./...
- Test (race): make race
- Per-package: go test -v ./server/lualib/redislib
- Single test: go test -run TestName ./server/util -v

If you modify dependencies or add new modules, run go mod tidy && go mod vendor and ensure make build still succeeds.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships. It is the default navigation layer for every agent (Claude Code via `CLAUDE.md` -> `AGENTS.md`, Codex via `AGENTS.md`).

When the user types `/graphify`, use the installed graphify skill or instructions before doing anything else.

Setup (local, per checkout; graphify-out/ is git-ignored and never committed):
- Install the CLI once: `pipx install graphifyy` (provides `graphify`).
- Build the graph: run `/graphify .` in Claude Code, or `graphify update .` for a code-only (AST, no LLM) rebuild.
- Install the auto-rebuild Git hooks once per clone: `graphify hook install` (post-commit, post-checkout, post-merge, post-rewrite; existing `make install-hooks` hooks are left untouched).
- Corpus scope is controlled by `.graphifyignore` (excludes `vendor/`, `.codex/` mirror, and build/scratch output).

Rules:
- When graphify-out/graph.json exists, run `graphify query "<question>"` before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. Read raw files only for lines the graph or an earlier read already located. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- Dirty graphify-out/ files are expected after hooks or incremental updates; dirty graph files are not a reason to skip graphify. Only skip graphify if the task is about stale or incorrect graph output, or the user explicitly says not to use it.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost). The Git hooks also rebuild after each commit.
- After changing Markdown docs, HTML templates, or images, run `/graphify . --update` so only the changed files are re-extracted semantically.
- Treat graph answers as navigation hints, not proof: confirm behavior in the cited source lines before changing code or making claims.
- `AGENTS.md` is generated from `.junie/guidelines.md` (`make sync-prompts`); edit agent rules in `.junie/guidelines.md` only.
