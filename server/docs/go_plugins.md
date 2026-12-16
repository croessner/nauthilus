# Native Go Plugins

Nauthilus can load trusted in-process Go plugins built as `.so` artifacts with Go's standard `plugin` package. Plugins
run inside the Nauthilus process, so operators should treat them like privileged server code: pin artifacts with checksums
where practical, keep artifacts in allowlisted directories, and restart the process for loader or artifact changes.

Generic Policy provider activation, operational limits, correlation,
at-most-once effect handling, and reconciliation are summarized in the
[Policy Decision Service operations guide](policy_operations.md).

## Build

Build plugins as a `main` package with `-buildmode=plugin` and the same Go toolchain, build tags, module sources, and
shared dependency versions used by the Nauthilus binary:

```sh
GOEXPERIMENT=runtimesecret make build
make -C contrib/plugins/geoip build
sh scripts/check-native-artifact-bundle.sh
```

The plugin must export this factory:

```go
func NauthilusPlugin() (pluginapi.Plugin, error)
```

Nauthilus calls the factory once for each configured module instance, then validates `Metadata().APIVersion` against the
host-supported `pluginapi/v1` value.

The Makefiles and container builds embed a shared fingerprint of compiler settings, source files,
dependency locks, and Go-embedded resources. Unmarked host/plugin builds cannot pass native preflight.
A plugin with a different or mixed build identity is rejected before `plugin.Open`; Go subsequently
checks its own package ABI hashes. Detached signatures authenticate artifact provenance separately,
and configured SHA-256 checksums still bind exact bytes. Keep `signature_required` for production.
The disposable bundle check builds a probe plus sample, GeoIP, and reputation fixtures without publishing
or starting plugin services.

Build the server and every plugin from one unchanged source snapshot with the same toolchain and tags.
The fingerprint includes the target OS and architecture, C/C++ compiler commands, CGO flags, and the
server PGO profile `server/default.pgo`.

The server consumes `server/default.pgo` through Go's default `-pgo=auto`, and PGO optimizes every
package of the binary. A plugin compiled without the same profile fails Go's package check
(`plugin was built with a different version of package ...`). The repository builds take the flag from
`sh scripts/native-pgo-flag.sh`; an out-of-tree plugin passes the same flag, for example
`-pgo=/path/to/nauthilus/server/default.pgo`, or `-pgo=off` for a revision without a profile. See
`contrib/identity-proxy-e2e/PGO.md` for the profile lifecycle.
Container builds set the target environment before calculating the identity. The identity is a build
coherence check and supplements Go's own ABI checks; it does not attest external compiler binaries.
Sign the resulting plugins and record checksums only after the build. Publish server, plugins,
signatures, and configuration as one immutable bundle; restart the process to activate it. Retain the
previous complete bundle and configuration for rollback. Never mix old plugin files into a new image
or attempt to replace Go code through SIGHUP/SIGUSR1.

## Configuration

Native plugin loader configuration lives at the root-level `plugins` section:

```yaml
plugins:
  verification_policy: when_present
  allowed_dirs:
    - /usr/local/lib/nauthilus/plugins
  modules:
    - name: geoip
      type: go
      path: /usr/local/lib/nauthilus/plugins/geoip.so
      checksum: sha256:replace-with-artifact-sha256
      optional: false
      config:
        decision_bindings:
          - component: environment
            targets: [authn/authenticate, authn/lookup_identity]
            input: {fact: nauthilus.request.client.ip, category: environment}
            output_schema: geoip.facts.v1
        database_path: /var/lib/nauthilus/geoip.json
```

`name` is the module instance namespace. Registered components become fully qualified names such as
`geoip.environment` or `customer_sql.passdb`. The plugin-owned `config` block is passed to the plugin as a read-only
`ConfigView`; Nauthilus does not interpret or dump it as a shared schema.

`allowed_dirs` must contain absolute directories, and every plugin `path` must be an absolute `.so` path inside one of
those directories after symlink resolution. Module `type` is optional and defaults to `go`; other types are rejected.

Examples for the bundled plugins use the image path `/usr/local/lib/nauthilus/plugins/`. Examples for custom plugins
(`customer_*.so`) use `/usr/lib/nauthilus/plugins/`; any absolute directory works as long as it is listed in
`allowed_dirs`.

## Verification

Verification policy values:

- `off`: no checksum or signature verification.
- `when_present`: verify configured verification metadata, but allow modules without it.
- `checksum_required`: require a valid `sha256:<hex>` checksum on every module.
- `signature_required`: require a valid detached signature and a trusted signer.

SHA-256 checksum verification is implemented and runs before `plugin.Open`.

Detached minisign/signify-style Ed25519 signatures are verified before `plugin.Open`. Nauthilus validates the configured
signature file, signer reference, signer format, signer key ID, and trusted signer public key from either `public_key` or
`public_key_file`. Minisign signatures also verify the trusted-comment signature. Signatures are operational provenance
checks for trusted in-process code; they do not sandbox plugin behavior.

### Signature formats

| Format     | Algorithm                         | Signature file       | Notes                                           |
|------------|-----------------------------------|----------------------|-------------------------------------------------|
| `minisign` | Ed25519 over BLAKE2b-512 (or raw) | `<artifact>.minisig` | Also verifies the trusted-comment signature.    |
| `signify`  | Ed25519                           | any path             | No trusted comment.                             |
| `mldsa`    | ML-DSA-87 (FIPS 204)              | `<artifact>.mldsa`   | Post-quantum; signs digest and trusted comment. |

The `mldsa` format signs `SHA-512(artifact) || trusted comment` with ML-DSA-87 (NIST security category 5, the CNSA 2.0
level) under the context string `nauthilus-plugin-artifact-v1`, so one signature binds the artifact and its trusted
comment. Signing is hedged (randomized) as FIPS 204 recommends. The key ID is the first 8 bytes of SHA-256 over the
public key encoding, the same derivation as for the Ed25519 build keys.

An `mldsa` public key file has one `untrusted comment:` line followed by base64 of `"M8" || key id (8 bytes) ||
ML-DSA-87 public key (2592 bytes)`. An `.mldsa` signature file has an `untrusted comment:` line, base64 of
`"M8" || key id || ML-DSA-87 signature (4627 bytes)`, and a single `trusted comment:` line. The private key is the base64
encoded 32-byte ML-DSA seed.

### Several signatures per module

A module may carry more than one detached signature. The `signature`/`signer` pair stays the primary signature;
`signatures` lists further signatures, each with its own trusted signer:

```yaml
plugins:
  verification_policy: signature_required
  required_signature_formats: [minisign, mldsa]
  allowed_dirs:
    - /usr/local/lib/nauthilus/plugins
  trust:
    signers:
      - {id: build-2026, format: minisign, public_key_file: /usr/share/nauthilus/plugin-keys/build-2026.pub}
      - {id: build-2026-pq, format: mldsa, public_key_file: /usr/share/nauthilus/plugin-keys/build-2026-mldsa.pub}
  modules:
    - name: geoip
      path: /usr/local/lib/nauthilus/plugins/geoip.so
      signature: minisign:/usr/local/lib/nauthilus/plugins/geoip.so.minisig
      signer: build-2026
      signatures:
        - signature: mldsa:/usr/local/lib/nauthilus/plugins/geoip.so.mldsa
          signer: build-2026-pq
```

Every configured signature must verify; one failing signature rejects the module (fail closed). Each entry must reference
a trusted signer of the same format, and no signature file may be listed twice.

`required_signature_formats` names the formats every module must carry a signature of. It requires
`verification_policy: signature_required`, and each format may be listed once. Without it any one supported format is
enough.

### Migrating to ML-DSA signatures

Move from Ed25519 to ML-DSA in three steps, each a configuration change followed by a restart:

1. Accept either: publish `.mldsa` signatures next to the `.minisig` files, add the `mldsa` trusted signer, and add the
   `mldsa` entry under each module's `signatures`. Leave `required_signature_formats` unset. Ed25519-only modules keep
   loading.
2. Require both: set `required_signature_formats: [minisign, mldsa]` once every module carries both signatures. A module
   with only one of them is rejected at configuration validation.
3. Require ML-DSA only: set `required_signature_formats: [mldsa]`. The Ed25519 signature may then be dropped; make the
   `mldsa` entry the primary `signature`/`signer` pair or keep it in `signatures`.

Step 2 keeps the Ed25519 signature as a second, independent check during the transition: a module loads only when both
signatures verify.

## Artifact Staging Directory

Nauthilus does not open a plugin from its configured `path`. At startup the loader creates a private directory
`nauthilus-plugin-artifacts-*` (mode `0700`) in the process temporary directory, copies each verified artifact into it as
`verified-*.so` (mode `0400`), checks that the copy still matches the verified digest, and calls `plugin.Open` on the
copy. The directory is removed when the loader run ends.

The temporary directory is `$TMPDIR`, or `/tmp` when `TMPDIR` is unset. It must be

- writable by the Nauthilus user,
- mounted without `noexec`, because the dynamic loader maps the staged file as executable code, and
- large enough to hold one copy of every configured artifact at the same time.

If the mount carries `noexec`, `plugin.Open` fails with `Operation not permitted`, an optional module is skipped, and a
required module aborts startup.

This matters for hardened containers with a read-only root file system. Docker and Compose mount a `tmpfs` with
`noexec` by default, so request `exec` explicitly:

```yaml
services:
  nauthilus:
    read_only: true
    tmpfs:
      - /tmp:exec
```

With `docker run`, use `--read-only --tmpfs /tmp:exec`. In Kubernetes with `readOnlyRootFilesystem: true`, mount an
`emptyDir` at `/tmp`:

```yaml
spec:
  containers:
    - name: nauthilus
      securityContext:
        readOnlyRootFilesystem: true
      volumeMounts:
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: tmp
      emptyDir:
        medium: Memory
        sizeLimit: 256Mi
```

An `emptyDir` carries no `noexec` option of its own; if node hardening mounts the kubelet directory with `noexec`,
point `TMPDIR` at a volume that allows exec. To keep `/tmp` itself `noexec`, mount a separate exec-capable volume, for
example at `/var/lib/nauthilus/tmp`, and set `TMPDIR` to that path. Size `sizeLimit` for the sum of all configured
artifacts. Mandatory access control policies that deny executable mappings from the temporary directory, such as
SELinux or fapolicyd rules, cause the same failure.

## Bundled Plugins And Release Image Signing

Stable and debug Docker images build these native plugins with the same Go toolchain, module source tree, and build tags
as the server binary:

- `geoip.so`
- `clickhouse.so`
- `haveibeenpwnd.so`
- `reputation.so`

The debug image contains the server, these plugins and the fake SMTP/IMAP test servers only. The `reputation-worker`
executable and the client tools are intentionally shipped in the stable image alone.

Other native plugins are maintained outside this repository and are not part of the images. The DKIM2 intelligence
plugin (module `dkim2_intelligence`) is such an external plugin since v4.0.2; it also provides the DKIM2 Policy
integration. Build every external plugin against the exact Nauthilus release source tree, toolchain, and build tags of
the host, then deploy its artifact with checksum and detached signature into the immutable plugin directory. An
artifact built for a different release is rejected by the native artifact identity check.

The "debug Docker image" wording describes the image build track. Runtime plugin debug output is controlled separately
through `server.log.level` and `server.log.debug_modules`.

The artifacts are copied into `/usr/local/lib/nauthilus/plugins/` and are world-readable by the unprivileged runtime
user. When `REQUIRE_PLUGIN_SIGNATURE=true`, every bundled plugin is signed during the image build and the detached
`.minisig` files are copied beside the `.so` artifacts with the same runtime-readable mode. When the ML-DSA build key is
available as well, each plugin also gets an `.mldsa` signature beside it.

The stable and debug Docker builds can sign bundled native plugins during the image build. The build uses the repo-owned
`nauthilus-plugin-sign` helper and a BuildKit secret so the Ed25519 signing seed is not written into image layers. Stable
release and features/debug image builds set `REQUIRE_PLUGIN_SIGNATURE=true`; when that flag is enabled, the Docker build
fails unless the `NAUTHILUS_PLUGIN_SIGNING_KEY_B64` GitHub Actions secret is available.

Generate the CI signing material once:

```sh
GOEXPERIMENT=runtimesecret go run ./server/pluginloader/cmd/nauthilus-plugin-sign keygen --comment "nauthilus plugin build key 2026"
```

Store the printed `NAUTHILUS_PLUGIN_SIGNING_KEY_B64` value as a GitHub Actions repository secret. The printed public key
is not secret; configure it as a trusted signer and point the module at the bundled detached signature.

For post-quantum signatures, generate an ML-DSA-87 key the same way and store the printed
`NAUTHILUS_PLUGIN_MLDSA_SIGNING_KEY_B64` value as a second repository secret:

```sh
GOEXPERIMENT=runtimesecret go run ./server/pluginloader/cmd/nauthilus-plugin-sign keygen --format mldsa --comment "nauthilus plugin build key 2026 ml-dsa"
```

The ML-DSA secret is optional: without it the images carry Ed25519 signatures only. With it, the build signs every
bundled plugin with both keys and fails if either signing step fails. The BuildKit secret ids are
`plugin_signing_private_key` and `plugin_mldsa_signing_private_key`. `public-key` and `sign` take the same
`--format minisign|mldsa` flag (default `minisign`); `sign --format mldsa` writes `<artifact>.mldsa` unless `--signature`
names another path.

Trusted signer and module configuration for the Ed25519 build key:

```yaml
plugins:
  verification_policy: signature_required
  allowed_dirs:
    - /usr/local/lib/nauthilus/plugins
  trust:
    signers:
      - id: nauthilus-plugin-build-key-2026
        format: minisign
        public_key: |
          untrusted comment: nauthilus plugin build key 2026
          replace-with-generated-public-key-payload
  modules:
    - name: geoip
      type: go
      path: /usr/local/lib/nauthilus/plugins/geoip.so
      signature: minisign:/usr/local/lib/nauthilus/plugins/geoip.so.minisig
      signer: nauthilus-plugin-build-key-2026
```

Repeat the same module signature shape for bundled action plugins, replacing the module name and artifact path with
`clickhouse` or `haveibeenpwnd`.

For multi-architecture images, prefer signature verification for bundled plugins instead of one static SHA-256 checksum:
Go plugin artifacts are architecture-specific, so their checksums differ by platform while the trusted signer stays the
same.

## Capabilities

Plugins declare possible capabilities in metadata and request instance-required capabilities during `Register`.
`credentials` is sensitive and must be explicitly allowed:

```yaml
plugins:
  modules:
    - name: customer_sql
      path: /usr/lib/nauthilus/plugins/customer_sql.so
      allow_capabilities:
        - credentials
```

Request passwords are available only through the request-scoped `CredentialProvider`. One `credentials` grant covers every
credential-bearing request of that module: backends, environment and subject sources, synchronous obligations, and
post-actions. Modules without the grant receive a provider that reports the password as unavailable. Long-lived plugin credentials, such
as SQL DSNs, should be referenced through files or another plugin-owned secret source rather than inline config values.
Top-level Policy provider/effect `secrets` maps are therefore not passed to a Go
plugin; a non-empty map is rejected during candidate validation until a typed,
capability-gated contract exists.

Host-managed mail is also capability-gated. When a module configuration enables SMTP/LMTP sends through `Host.Mail`, the
module must allow `mail` as well as any other required capability:

```yaml
plugins:
  modules:
    - name: haveibeenpwnd
      path: /usr/local/lib/nauthilus/plugins/haveibeenpwnd.so
      allow_capabilities:
        - credentials
        - mail
```

## Hook Authorization

Plugins declare a hook's coarse `Scope` and `Auth`, while operators may assign exact OAuth bearer scopes by hook name:

```yaml
plugins:
  modules:
    - name: customer_status
      path: /usr/lib/nauthilus/plugins/customer_status.so
      hooks:
        - name: health
          required_scopes:
            - nauthilus:admin
            - nauthilus:custom:health
```

`required_scopes` uses any-of semantics: a bearer token containing either listed scope is accepted. Values are trimmed,
validated as RFC 6749 scope tokens, de-duplicated in declaration order, and limited to 32 entries per hook. Empty entries,
invalid tokens, duplicate hook names, unmatched hook names, public hooks, and hook auth modes other than `token` are
rejected. An omitted or empty list preserves the hook descriptor's existing `Scope` and `Auth` behavior.

Exact hook scopes are host-owned configuration. A plugin must not hard-code `RequiredScopes` in its descriptor. Nauthilus
authorizes the request before reading the body, constructing `HookRequest`, or calling `Hook.Serve`. Effective scopes are
visible in the non-secret configuration dump and plugin discovery output; bearer tokens and plugin-owned `config` values
remain omitted. A standalone example is available in
`server/docs/examples/go_plugin_hook_scopes.yml`.

### Signed Observability Compatibility

`plugins.modules[].compatibility` is a narrow restart-only allowlist for plugins that must preserve exact legacy metric
contracts or tracing instrumentation scopes. The module must configure a detached signature and trusted signer. At
runtime the grant becomes effective only when that signer actually verified the artifact. Discovery reports
`verified_signer`, `signature_verified`, and defensive copies of effective compatibility definitions; it exposes no keys,
tokens, or plugin-owned `config` values.

Compatibility configuration is rejected when `plugins.verification_policy` is `off`, because that mode cannot establish
the verified signer provenance required for the grant.

Each metric entry declares `type`, exact `name`, exact `help`, ordered `labels`, and histogram `buckets`. Exact names are
globally unique across configured modules. Registration rejects type/help/label/bucket conflicts. An accepted observation
updates both the exact collector and the normal namespaced native collector once.

`trace_scopes` contains exact instrumentation scopes for plugin-owned domain spans. Plugins select one through
`Host.CompatibilityTracer`; span kind and status are value-only API enums. These scopes must not duplicate host-owned
client instrumentation. `Host.HTTP` retains one `plugin.http` client span, and the same ownership rule applies to LDAP,
Redis, and mail facades.

Changing compatibility metrics or trace scopes requires a process restart. The config dump retains these non-secret
operator values, while discovery publishes them only for a registered module after signer verification. See
`server/docs/examples/go_plugin_compatibility_observability.yml`.

## Discovery

The loader state exposes machine-readable discovery through `pluginloader.State.Discovery()`. The discovery document is
derived from safe module metadata and registered component descriptors. It includes module status, plugin metadata such as
`Metadata.Description` and `Metadata.DocsURL`, required capabilities, and component descriptors while omitting
plugin-owned `config` values. Hook descriptors include normalized operator-configured `required_scopes` without request
tokens. Registered plugin debug selectors are exposed as `debug_modules` entries with the qualified selector, module
name, optional local name, description, and origin.

## Runtime Debug Modules

Native plugin debug logs use the normal Nauthilus log level plus `server.log.debug_modules`. Set `server.log.level` to
`debug` first, then enable the desired plugin selector:

```yaml
server:
  log:
    level: debug
    debug_modules:
      - plugin
      - plugin.clickhouse
      - plugin.clickhouse.batch
      - plugin.haveibeenpwnd.lookup
      - plugin.haveibeenpwnd.mail
```

Selector behavior:

- `all`: enables all built-in and plugin debug modules.
- `plugin`: enables debug logs for all registered native plugin modules.
- `plugin.<module>`: enables all debug logs for one configured module instance.
- `plugin.<module>.<name>`: enables one plugin-local debug module registered by that module.

The `<module>` portion is the configured `plugins.modules[].name`; it is not the plugin product name from
`Metadata().Name`. This keeps selectors distinct when the same `.so` is configured more than once. `Info`, `Warn`, and
`Error` plugin logs remain controlled by the normal log level and are not hidden by debug-module selection.

Bundled runtime selectors:

- `plugin.geoip`: automatic module-level selector; GeoIP currently has no extra local debug selector.
- `plugin.clickhouse.batch`: ClickHouse queue, flush, and insert diagnostics, including host-managed HTTP success logs.
- `plugin.haveibeenpwnd.lookup`: HIBP k-anonymity lookup diagnostics.
- `plugin.haveibeenpwnd.mail`: HIBP notification mail diagnostics, including host-managed mail success logs.

## Runtime Services And Boundaries

Nauthilus supplies host-owned facades to loaded plugins after registration and before request-time execution is enabled:
logging, tracing, bounded metrics, Redis command handles with key/script helpers, LDAP queues, host-managed outbound
HTTP, host-managed SMTP/LMTP mail, backend-candidate discovery, connection-target observability, deterministic helper
functions, and a module-scoped process cache. These services do not require additional loader config beyond the normal
Nauthilus service config and the module's `plugins.modules[]` entry.

Runtime values that are meant for cross-plugin analytics or post-action handoff use the standard `plugin.exchange.*`
keyspace. Bundled native producers write separate top-level keys such as `plugin.exchange.geoip` and
`plugin.exchange.haveibeenpwnd`; ClickHouse consumes those exchange values plus policy facts when building analytics
rows and `decision_sources`. The older `rt` table is historical Lua runtime state. Lua scripts may still write it for
Lua-only compatibility, but `rt` is not the native Go plugin exchange standard and bundled native plugins do not depend
on it.

Host-managed HTTP keeps explicitly configured direct HTTP endpoints available for internal integrations. Redirects are
fail-closed: they are limited to ten hops, must use credential-free HTTPS, and must remain on the original HTTPS origin.
Operators should configure the final endpoint directly when an upstream redirects across hosts, ports, or schemes.

## Generic Policy Providers

Native plugins may register additive target-aware fact and effect capabilities through
`pluginapi.DecisionRegistrar`. Registration is discovery, not activation: it cannot add an active target, schedule a
provider, select a decision or effect, mutate a catalog, or authorize a caller. Static operator policy configuration
remains the sole activation authority.

The production top-level configuration uses `kind: native`, the required configured module name, and a provider-local
key. The resulting internal provider identity is `<namespace>/plugin.<module>.<local>`. Facts are qualified as
`plugin.<module>.<local-output>`. An effect names the authored local provider key in the same namespace; candidate
normalization resolves that reference to the same canonical native provider identity.

The following shape is a production activation example. It becomes callable only when the same atomic generation also
activates a compatible target, domain plan, schema, and policy set:

```yaml
policy:
  namespaces:
    mail.security:
      schema_contributions:
        static:
          evaluate:
            versions:
              v1:
                facts:
                  - attribute: plugin.mailguard.risk.score
                    category: environment
                    type: integer
                    allowed_sources: [plugin]
      providers:
        risk:
          kind: native
          module: mailguard
          targets:
            - action: evaluate
          produced_facts:
            - plugin.mailguard.risk.score
          failure: indeterminate
          timeout: 500ms
        notifier:
          kind: native
          module: mailguard
          targets:
            - action: evaluate
          executions: [host_sync]
          failure: indeterminate
          timeout: 500ms
      effects:
        notify:
          kind: obligation
          provider: mail.security/plugin.mailguard.notifier
          targets:
            - action: evaluate
          execution: host_sync
          parameters:
            recipient:
              type: string
              max_length: 128
              non_empty: true
              required: true
      domain_plans:
        default:
          checkpoints:
            final_decision:
              providers:
                - name: risk
                  use: mail.security/plugin.mailguard.risk
                  actions: [evaluate]
      policy_sets:
        default:
          visibility: private
          rules:
            - name: notify_high_risk
              checkpoint: final_decision
              actions: [evaluate]
              require_providers: [risk]
              if:
                attribute: plugin.mailguard.risk.score
                gte: 50
              then:
                decision: permit
                obligations:
                  - id: mail.security/notify
                    parameters:
                      recipient: security@example.test
  targets:
    - namespace: mail.security
      action: evaluate
      schema: mail.security/evaluate/v1
      domain_plan: mail.security/default
      default_policy: mail.security/default
      no_match: deny
      timeouts: {evaluation: 2s, provider_default: 500ms}
      plans:
        final_decision:
          policy_sets: [mail.security/default]
```

Candidate preparation resolves every configured native provider against the capabilities registered by the named loaded
module. The configured targets, outputs, executions, effects, and parameter schema must be an exact supported subset of
the registered descriptors. Missing modules or components, duplicate identities, foreign namespaces, unsupported target
selectors, incompatible schemas, and extra authority are candidate errors. A failed candidate leaves the previously
active generation unchanged.

Successful preparation freezes provider references and the selected capability subset into an immutable runtime generation.
Fact calls use bounded redacted values and host-owned context deadlines. Returned facts must match the active target
schema, declared type and bounds, source `plugin`, namespace, module authority, and collision rules. Contract violations
fail closed. Ordinary provider failure follows the configured `indeterminate|continue` scheduler behavior; unsafe
continuation is rejected during compilation, and required dependencies are skipped when their prerequisites fail.
The runtime contains provider errors and panics, maps timeout and cancellation through bounded result classes, and keeps
raw errors, callers, facts, parameters, and secrets out of automatic logs, metric labels, and trace attributes.

The configured provider timeout is a fact-collection budget. Synchronous effects instead inherit the Decision evaluation
context, and accepted post-actions use the supervisor plan deadline. Effect-only provider definitions do not become
scheduled fact providers merely because the uniform configuration shape contains failure or timeout values.

Only policy-selected, target-valid, typed `host_sync` and `host_post_action` effects call a native provider. Unselected
effects, `return_only` obligations, and advice do not. Post-actions must be accepted synchronously by the internal effect
supervisor before application-response finalization and execute only after its gate opens. Acceptance failure is
synchronous; failures after finalization are recorded without changing the response.

### Terminal post-actions

An authn target can declare post-actions that run exactly once for every answered request, whichever rule answered
it:

```yaml
policy:
  targets:
    - namespace: authn
      action: authenticate
      schema: authn/authenticate/v1
      default_policy: authn/standard_auth
      terminal_post_actions:
        - id: authn/plugin.clickhouse.post_action
```

Rule-selected obligations depend on the selected rule. A request answered by a builtin `authn/standard_auth` rule,
for example a brute-force reject after a ban hit closed the remaining pre-auth providers, carries only the builtin
effects, so an analytics post-action listed on a configured rule never runs for it. Terminal post-actions close that
gap without touching the decision:

- They run after the request's terminal outcome is sealed, with the facts of the last evaluated checkpoint, so the
  post-action sees the enforced decision, stage, markers, and rule of the answer.
- A rule obligation naming the same effect is folded into the terminal completion. It is neither executed per
  checkpoint nor decision-relevant, so a neutral pre-auth rule and a final rule that both list it produce one
  completion instead of two.
- They are best-effort. Preparation or supervisor-acceptance failures are recorded and never turn the answered
  decision into a temporary failure.
- Only `host_post_action` effects allowed for the target are accepted; decision-relevant or counting effects such as
  `authn/brute_force_update` are rejected when the candidate compiles. Duplicates and non-authn targets are rejected.
- Observe mode withholds them like every other effect.
- `policy_terminal_post_actions_total{operation,post_action,result}` counts every outcome: `accepted`, `failed`,
  `disabled` (observe mode), `no_outcome` (the request ended without a sealed outcome), and `unavailable`. A request
  answered before a Policy session exists, such as an admission-capacity rejection, cannot be completed; it is counted
  as `admission_rejected` with an empty `post_action` label for every authn request, whether or not its target declares
  terminal post-actions.
- The guarantee is at most one completion attempt per request. Delivery and storage stay with the post-action, for
  example the ClickHouse plugin's best-effort buffer.
- Completions are best-effort supervisor plans. They are accepted only while fewer than half of the post-action
  queue capacity (rounded up) is in flight, so a flood of completions, such as ban hits during an attack, cannot
  saturate the queue that mandatory rule post-actions of other requests rely on. The threshold counts every
  in-flight plan, so completions are dropped once the queue is half busy, whatever the source of that load; they are
  then counted as `failed`, and the supervisor records the rejection with error class `best_effort_saturated` at
  debug level.

Each selected effect ordinal has at most one host attempt per Decision invocation. Nauthilus does not automatically
retry on error, cancellation, timeout, panic, or an ambiguous external dispatch. `outcome_unknown` means the provider
may have dispatched externally but cannot establish the remote result; the internal attempt identity is correlation
data, not a public idempotency key. Providers may implement domain-specific idempotency voluntarily, but it is outside
the generic Policy API/provider contract and the runtime does not rely on it.

Existing native environment, subject, backend, obligation, and post-action extensions keep their `authn` binding.
Generic registration does not make those auth extensions callable for another target. The configured generic subset is
resolved, validated, and published with the same active generation as the catalog and routes; a failed candidate leaves
the previous complete generation active.

## Declarative Policy Initialization

Policy response translations and per-account network exceptions are authoritative operator configuration. Native
plugins do not receive mutation APIs for either surface.

The following block is an excerpt: top-level `policy` owns localization, while the existing `auth.controls` paths
supply the builtin soft allowlists. Use the linked complete example when checking the file independently.

```yaml
policy:
  namespaces:
    authn:
      localization:
        catalogs:
          - namespace: rns-auth
            language: de
            entries:
              rns.account_disabled: "Das Konto ist deaktiviert."
          - namespace: rns-auth
            language: en
            entries:
              rns.account_disabled: "The account is disabled."

auth:
  controls:
    brute_force:
      allowlist:
        monitoring-account:
          - 192.0.2.0/24
    relay_domains:
      allowlist:
        monitoring-account:
          - 192.0.2.0/24
```

Catalog languages must be valid BCP 47 tags. Namespace/language pairs must be unique, keys and messages must be
non-empty, and configured catalogs are visible in the non-default config dump. Operator catalogs have higher
precedence than the system catalog and startup Lua overlays. Reload builds the complete candidate first and activates
it atomically; an invalid reload leaves the previously active catalog unchanged and does not discard Lua overlays.

Soft allowlist values must be CIDR networks. They are canonicalized and deduplicated during config load. New HTTP and
gRPC authentication requests use the allowlists captured by the active Policy generation, so successful reloads apply
additions and removals without allowing Lua or plugins to mutate the declarations. Existing Lua initialization scripts
remain process-lifecycle extensions; they do not own the authn provider schedule and are not rewritten or removed by
this configuration surface.

See the [complete non-secret production config-check example](examples/policy_localization_and_allowlists.yml).

## Mixed Lua And Native Subject Ordering

Subject analysis keeps the established whole-Lua-then-native order unless a domain plan declares a Lua subject provider
instance after a native plugin subject provider instance. The `after` edge uses checkpoint-local instance names:

```yaml
policy:
  namespaces:
    authn:
      schema_contributions:
        lua:
          registry_scripts:
            - /etc/nauthilus/lua-plugins.d/policy/registry.lua
      providers:
        plugin.example_auth.subject.directory:
          kind: plugin
          module: example_auth
          targets: [{action: authenticate}]
          executions: [host_sync]
        lua_subject_idp_policy:
          kind: lua_subject
          script_path: /etc/nauthilus/lua-plugins.d/subject/idp_policy.lua
          targets: [{action: authenticate}]
          executions: [host_sync]
      domain_plans:
        mixed_subjects:
          checkpoints:
            pre_auth:
              providers:
                - name: brute_force
                  use: authn/builtin/brute_force
                  actions: [authenticate]
            auth_backend:
              providers:
                - name: ldap_backend
                  use: authn/builtin/ldap_backend
                  actions: [authenticate]
            subject_analysis:
              providers:
                - name: plugin_subject_example_auth_directory
                  use: authn/plugin.example_auth.subject.directory
                  actions: [authenticate]
                  run_if: {auth_state: authenticated}
                - name: idp_policy
                  use: authn/lua_subject_idp_policy
                  actions: [authenticate]
                  run_if: {auth_state: authenticated}
                  after: [plugin_subject_example_auth_directory]
            auth_decision:
              providers: []
  targets:
    - namespace: authn
      action: authenticate
      schema: authn/authenticate/v1
      domain_plan: authn/mixed_subjects
      default_policy: authn/standard_auth
```

For this topology the host executes non-deferred Lua subject checks first, then the native subject bridge, and finally
the deferred Lua subject checks. Lua-only dependencies inside either side retain their deterministic policy order.
`SourceDescriptor.Requires` and `SourceDescriptor.After` still address native plugin components only; they must not name
Lua checks. The compiler rejects a graph that would require native execution again after deferred Lua execution. Reload
uses the same compiler validation and leaves the previous complete Policy generation active when the candidate graph is
invalid. The Lua provider uses the checked-in `subject/idp_policy.lua` callback, which is preparation-tested; it reads
request-local IdP facts and emits registered Policy attributes.

Some Lua helper families intentionally remain plugin-owned in the native contract:

- extra or named Redis pools;
- raw TCP sockets, dialers, and HAProxy map update clients;
- SQL drivers, Telegram clients, template libraries, and other integration-specific packages.

Plugins that own these dependencies must keep their settings in the module `config` subtree, prefer secret references
such as files over inline credentials, close resources in `Stop`, support `Reconfigure` only when they can swap state
safely, and redact DSNs, passwords, bearer tokens, message bodies, request credentials, raw SQL, and raw transport errors
from logs, metrics, traces, policy facts, and status messages.

`Host.ConnectionTargets(scope)` is observability-only. It lets a plugin register named `host:port` targets for generic
connection visibility, but it does not open sockets or manage plugin-owned network clients.

`Host.Mail(scope)` adapts value-only `pluginapi.MailMessage` requests to the host SMTP/LMTP transport. Plugins still own
message selection, rendering, and plugin-specific config validation; the host owns transport wiring and redacted
operational logs.

## Observability

The runtime emits structured logs for artifact verification, module load and registration, lifecycle start/stop, reload,
request-time calls, errors, and panics. Runtime log and metric labels identify only bounded plugin scope:

- `plugin_module`
- `plugin_component`
- `plugin_extension_point`
- `plugin_method`
- `plugin_result`

Automatic metrics:

- `plugin_calls_total{module,component,extension_point,method,result}`
- `plugin_call_duration_seconds{module,component,extension_point,method,result}`
- `plugin_reconfigure_total{module,result}`, one increment per module and config reload

Automatic spans use the `nauthilus/plugin/runtime` instrumentation scope and attach the same low-cardinality module,
component, extension point, method, and result attributes. The host does not put usernames, client IPs, account names,
tokens, passwords, SQL statements, or raw plugin errors into metric labels or host-created span attributes.

## Reload And Restart

A SIGHUP reload applies changes inside `plugins.modules[].config` of a module whose plugin implements
`pluginapi.ReloadablePlugin`. Every other field of the `plugins` section is restart-bound, and so is the `config` of a
module whose plugin does not support reload.

A reload runs in two phases around the policy generation swap:

1. Preparation compares the candidate `plugins` section with the running one. A restart-bound change rejects the whole
   reload with `plugin restart required` and names the module. Every module whose `config` changed then validates its
   candidate through the optional `pluginapi.ReconfigureValidator`; a plugin can also report one of its own keys as
   restart-bound. Any failure rejects the whole reload: no module is reconfigured and the active generation stays in
   place.
2. After the new policy generation is committed, Nauthilus calls `Reconfigure` for each changed module in declaration
   order. A module that is unchanged is not called.

If a `Reconfigure` call fails in the second phase, the new generation and the other modules stay active. The failing
module keeps serving its previous configuration, the host keeps its previous config view, and the next reload retries
the change. The reload is reported as failed with the module name.

`Host.Config()` stays the boot snapshot. A reloadable module reads its current settings from the `ConfigView` passed to
`Reconfigure`, not from `Host.Config()`.

Each reload logs one record per module (`plugin_module`, `plugin_reload_result`) and counts it in
`plugin_reconfigure_total{module,result}`. The result is one of `reloaded`, `unchanged`, `restart_required`,
`rejected` (the plugin refused the candidate), `failed` (`Reconfigure` failed after commit), or `aborted` (the change
was valid but the reload was rejected elsewhere). A change outside the modules, such as `plugins.trust`, is recorded once
with an empty module label. Neither log nor metric contains config values or error text.

A configuration validation (`POST /api/v1/config/validate`) calls `ValidateReconfigure` of every changed reloadable
module, exactly as a reload does, but it is no reload: it calls no `Reconfigure`, logs no reload record, and counts
nothing in `plugin_reconfigure_total`. A plugin must therefore keep `ValidateReconfigure` free of side effects.

Bundled plugins that reload their config: `clickhouse`, `geoip`, and `haveibeenpwnd`. Their
READMEs list the keys that stay restart-bound.

Generic policy deactivation is generation-bound. A successfully prepared reload can omit a previously configured native
provider or effect from the new generation, while requests and accepted post-actions holding the old generation continue
through their immutable bindings until they drain. This is config deactivation, not module unloading.

These changes require a process restart:

- any `config` change of a module whose plugin does not implement `ReloadablePlugin`
- keys that a plugin reports as restart-bound, such as `decision_bindings` in `geoip`
- adding or removing modules
- replacing a `.so` artifact
- changing module `name`, `type`, `path`, `checksum`, `signature`, `signer`, `signatures`, `optional`,
  `stop_timeout`, `allow_capabilities`, `hooks`, or `compatibility`
- changing `plugins.verification_policy` or `plugins.required_signature_formats`
- changing `plugins.allowed_dirs`
- changing `plugins.trust.signers`
- changing API version or loader contract fields

Go plugin code cannot be unloaded or replaced after `plugin.Open`; SIGUSR1 does not attempt restartless code replacement.
If candidate artifact validation detects that a loaded `.so` was replaced or removed, preparation reports restart
required and retains the current generation. Restore the exact loaded artifact if appropriate or perform a controlled
process restart; do not expect reload to adopt the changed binary.

## Reference Plugin

The GeoIP/ASN reference plugin in `contrib/plugins/geoip` demonstrates an environment source, init-time database loading,
MaxMind `.mmdb` lookup support, optional secondary MaxMind ASN database lookup, local ASN routing snapshot lookups,
optional delegated ASN registry metadata refresh, runtime facts, bounded metrics/traces, and config-only reload. Its
example config is available in
`server/docs/examples/go_plugin_geoip.yml`.

The plugin eagerly reads primary and ASN MMDB files and constructs readers with `maxminddb.FromBytes`; request-time
lookups do not depend on mmap-backed database pages. Each process retains approximately the combined MMDB file sizes,
and a config reload briefly retains both the old and replacement buffers during the atomic swap.

GeoIP plugin config highlights:

- `database_path`: absolute path to a JSON fixture or MaxMind `.mmdb` database.
- `database_format`: optional `auto`, `json`, or `mmdb`; `auto` selects `mmdb` for `.mmdb` paths.
- `asn_database_path`: optional absolute path to a JSON fixture or MaxMind ASN `.mmdb` database. When set, ASN and
  autonomous-system organization facts are filled from this secondary database while primary location data still comes
  from `database_path`.
- `asn_database_format`: optional `auto`, `json`, or `mmdb`; `auto` selects `mmdb` for `.mmdb` paths.
- `refresh_interval`: optional local database reload interval.
- `lookup_timeout`: optional request lookup timeout, default `50ms`.
- `asn_lookup.enabled`: opt-in local ASN routing snapshot lookup.
- `asn_lookup.refresh_interval`: optional routing snapshot refresh interval, default `720h` (30 days).
- `asn_lookup.timeout`: optional per-source fetch timeout, default `30s`.
- `asn_lookup.source_urls`: optional HTTP(S) routing snapshot sources. Direct `.pfx2as`/`.pfx2as.gz` files and CAIDA
  RouteViews `pfx2as-creation.log` files are supported; when omitted with lookup enabled, the plugin uses the CAIDA IPv4
  and IPv6 RouteViews creation logs.
- `asn_registry.enabled`: opt-in delegated RIR stats refresh for ASN allocation metadata.
- `asn_registry.refresh_interval`: optional registry refresh interval, default `720h` (30 days).
- `asn_registry.timeout`: optional per-feed fetch timeout, default `30s`.
- `asn_registry.source_urls`: optional HTTP(S) delegated stats feeds; when omitted with registry refresh enabled, the
  plugin uses AfriNIC, APNIC, ARIN, LACNIC, and RIPE NCC extended delegated stats feeds.
- `privacy_intelligence.enabled`: opt-in local network privacy evidence; disabled by default.
- `privacy_intelligence.sources`: complete Tor exit snapshots, versioned normalized JSON, line-oriented CIDR lists, or
  CIDR-bearing CSV feeds. Generic CIDR sources configure their provider, classes, and optional CSV column/header
  contract without vendor-specific plugin code. URL sources use one host-managed background refresh path with
  conditional requests, bounded concurrency, jitter, retry backoff, and optional persistent cache. Authentication
  requests perform only local immutable lookups.
- `privacy_intelligence.refresh.cache_dir`: optional absolute directory for validated last-known-good snapshots. The
  complete example uses this for the official Onionoo Tor exit source.
- `privacy_intelligence.hosting`: separate derived hosting/cloud evidence from configured CIDRs, ASNs, or explicit
  organization patterns. Hosting never implies VPN use.
- The `shared_egress` class is reserved for operator-approved public carrier or corporate NAT prefixes.
  Never infer it from a complete ASN or organization pattern; RFC 6598 shared space normally identifies the internal
  provider side rather than the public egress address.
- `privacy_intelligence.public_log_fields`: opt-in bounded request-log fields for evaluated or stale results. Policy
  facts and `plugin.exchange.geoip` remain available when this is disabled.

Tempo can split request-time GeoIP work by the child spans `geoip.database.primary.lookup`,
`geoip.asn.routing.lookup`, `geoip.database.asn.lookup`, `geoip.asn.registry.lookup`, and
`geoip.privacy.lookup`. Each executed span carries the low-cardinality `geoip.lookup.result` attribute with
`matched`, `miss`, or `error`.

Community and provider data is not bundled. Sources can use the versioned normalized schema or the bounded generic CIDR
formats documented in `contrib/plugins/geoip/README.md`. Operators must verify license, attribution, automated-access,
and redistribution terms before enabling them. VPN detection is incomplete: neither a negative lookup nor a
hosting-network match proves whether a client is using a VPN or abusing the service. No commercial anonymous-IP
database is required.

The GeoIP plugin emits availability, freshness, classification, confidence, and evidence-authority facts under
`plugin.environment.geoip.*` while keeping `Triggered` and `Abort` false. Policy can therefore combine a current Tor
fact with `privacy_data_stale: false` without making the plugin a decision authority. If the native ClickHouse plugin
will persist these values, apply and verify the additive `geoip_privacy_*` and `geoip_is_*` schema columns before
deploying the new plugin artifacts; plugin-first rollout can fail JSONEachRow inserts.

## Native Action Plugins

Bundled native action plugins register policy effect IDs through the normal native plugin registry. Use these IDs in
policy obligations after the module is configured and loaded:

| Lua action | Native module | Native effect ID | Example |
| --- | --- | --- | --- |
| `actions/clickhouse.lua` | `clickhouse` | `authn/plugin.clickhouse.post_action` | `server/docs/examples/go_plugin_clickhouse.yml` |
| `actions/haveibeenpwnd.lua` | `haveibeenpwnd` | `authn/plugin.haveibeenpwnd.post_action` | `server/docs/examples/go_plugin_haveibeenpwnd.yml` |

Config highlights:

- ClickHouse uses `insert_url`, optional `user` and `password`, `batch_size`, `flush_interval`, `cache_key`, `timeout`,
  `max_response_bytes`, and `auth_dedup_ttl`. Batches are per process; see `contrib/plugins/clickhouse/README.md`.
- Have I Been Pwned uses `api_base_url`, HTTP/cache/Redis TTL settings, `redis_pool` for Lua config parity, and a `mail`
  block with `enabled`, `use_lmtp`, `server`, `port`, `helo_name`, `tls`, `starttls`, `username`, `password`,
  `mail_from`, `website`, `template_path`, and `subject_template`.
- HIBP requires `allow_capabilities: [credentials]` so it can read the request password through the request-scoped
  credential provider. When `mail.enabled: true`, add `mail` to `allow_capabilities` before restart.
- Empty `mail.template_path` uses the builtin Lua-compatible body template. A custom path is parsed as Go
  `text/template` during registration and `Reconfigure`, is limited to 64 KiB, and rejects the new config on read or
  parse failure. Empty `mail.subject_template` falls back to
  `Password leak detected for your account <{{ .Account }}>`.

Observability:

- Both action plugins use `Host.HTTP(scope)` for outbound HTTP and `Host.ConnectionTargets(scope)` to register redacted
  remote endpoints.
- HIBP mail uses `Host.Mail("haveibeenpwnd")` for SMTP/LMTP sends and records bounded
  `haveibeenpwnd_mail_attempts_total{result}` values such as `disabled`, `gate_skipped`, `template_error`, `send_error`,
  and `sent`.
- Metrics and spans use bounded result labels only; they do not expose usernames, client IPs, account names, passwords,
  SQL query text, raw response bodies, recipients, rendered subjects, rendered bodies, bearer tokens, or raw transport
  errors.

Migration notes:

- Replace policy effects that enqueue `actions/clickhouse.lua` with the native
  `authn/plugin.clickhouse.post_action` effect after the `clickhouse` module is configured.
- Replace policy effects that enqueue `actions/haveibeenpwnd.lua` with
  `authn/plugin.haveibeenpwnd.post_action` after the
  `haveibeenpwnd` module is configured and the required capabilities are allowed.
- Adding or removing either module, changing the module name, or replacing the `.so` artifact requires a process restart.
  Changing `allow_capabilities` also requires restart. Changes inside `plugins.modules[].config` apply on SIGHUP.
  Enabling HIBP mail for a module that was registered with `mail.enabled: false` requires restart so the plugin can
  acquire `CapabilityMail`; disabling it, and enabling it again while the capability is active, reload.
- Native and Lua post-actions run inside one detached plan in final-obligation order. A step's
  `PostActionEnqueueResult.RuntimeDelta` is host-validated and visible only to later post-action steps in that same
  plan. Post-action deltas do not mutate the already-selected policy decision, client response, response mutation state,
  or live request runtime after the plan finishes; invalid deltas are rejected with bounded diagnostics.
- Order `authn/plugin.haveibeenpwnd.post_action` before `authn/plugin.clickhouse.post_action` when ClickHouse rows should include
  `plugin.exchange.haveibeenpwnd.hash_info` as `pwnd_info`. If ClickHouse is ordered first, the row is written without
  that value. The ClickHouse plugin does not read or write `rt`, does not write the Lua `rt.post_clickhouse = true`
  marker back to live request runtime, and the HIBP plugin intentionally does not set the legacy
  `rt.action_haveibeenpwnd = true` marker.
- HIBP SMTP/LMTP notification is supported through the host mail facade. Mail is attempted only after a fresh positive
  HIBP HTTP lookup, after the positive Redis count is written. The native plugin deliberately does not run the Lua
  `nauthilus_send_mail_hash` script because that script returns `send_email` while `haveibeenpwnd.lua` checks
  `send_mail`; native duplicate suppression uses a direct Redis `HSETNX` on the `send_mail` hash field instead.


## Host-owned opaque identifier keys

Configure the required service outside module-owned YAML. Each generic scope has an active key and,
only during rotation, an explicit previous key. Files contain exactly 32 raw random bytes; inline key
material, empty files, and invalid references fail configuration validation. No generated defaults exist.

```yaml
plugins:
  opaque_identifier_tagger:
    scopes:
      - scope: workflow
        active:
          version: current
          secret_ref:
            file: /run/secrets/workflow-current
        previous:
          version: previous
          secret_ref:
            file: /run/secrets/workflow-previous
```

Use separate scopes and key files for independently managed identifier purposes. Configuration dumps
contain references rather than key bytes. Keys are captured in the sealed artifact snapshot, and
same-path key replacement also requires restart. New writes use the active key only; consumers must
explicitly request previous-version candidates. During rotation, retain both keys until all consumer
retention and replay windows have elapsed and any operator overrides have been migrated and verified.
Rollback must retain the complete matching key references and bundle; removing a still-needed previous
key can make existing state unavailable.

## Redis positive password cache for backend modules

`plugins.modules[].positive_password_cache` is an optional boolean, default `false`, outside the plugin-owned `config`
block. Both this operator setting and the backend's `PositivePasswordCacheable() bool` declaration must approve caching.
Changing the setting requires restart, like the other loader-owned module settings. All backend components registered by
an enabled module must declare cache safety. An enabled module with an undeclared/declining backend fails registration.

```yaml
auth:
  backends:
    order: [cache, plugin(mailde_auth.passdb)]
plugins:
  allowed_dirs: [/usr/local/lib/nauthilus/plugins]
  modules:
    - name: mailde_auth
      type: go
      path: /usr/local/lib/nauthilus/plugins/mailde_auth.so
      allow_capabilities: [credentials]
      positive_password_cache: true
      config: {} # Preserve the plugin's actual database configuration here.
storage:
  redis:
    positive_cache_ttl: 30s
```

A `cache` preceding a plugin without operator opt-in emits a configuration warning, preserving compatibility with existing
configurations. Explicit operator opt-in without plugin support is rejected at registration, when the native declaration
is available. This separates backward-compatible defaults from invalid explicit requests.

Plugin Redis entries use the existing positive-cache prefix and an isolated `\x00plugin.<module>.<backend>:<account>` suffix. Here `\x00` denotes an internal NUL byte,
not printable text: Redis keys are binary-safe, and LDAP/Lua `cache_name` requires printable ASCII. The internal
namespace therefore cannot collide with an operator-configured cache name.
The password is represented by the existing full prepared password digest (including `password_nonce`), never its raw
value. As with LDAP/Lua, the Redis key identifies the account/cache namespace; the password digest is in the hash value,
not literally in the key. Payload fields use the existing Redis encryption manager. Configure Redis encryption for
confidentiality of cached identity data. `positive_cache_ttl` controls expiry; cache hits do not refresh that TTL.

The payload also binds username, protocol and OIDC client ID; a different scope misses and falls back to the plugin.
Scopes for one account share a key and can replace each other, which can reduce hit rate but cannot grant cross-scope
access. Wrong passwords miss the plugin positive cache and follow normal backend verification, brute-force accounting
and password-history/RWP handling. The negative cache service remains a no-op; this opt-in adds no negative caching.

Password changes require the same explicit cache invalidation as other authoritative backends. The host purge path and
user-cache flush API include plugin namespaces, including plugin-only configurations and disabled opt-ins. An external
MariaDB password change is not detected automatically: flush affected accounts or wait for TTL expiry. Flush before
changing backend identity semantics or removing/renaming a module. Subject/post-action work and policy checks remain
per-request. See [the backend API contract](go_plugin_developer_api.md#opt-in-redis-positive-password-caching) for result
completeness and values deliberately excluded from Redis caching.

The typed Policy provider `authn/builtin/plugin_backend_order` admits configured `cache` entries only for opted-in plugin
instances and restricts lookups to those namespaces. It never imports LDAP/Lua cache authority. Without plugin opt-in,
the existing typed-provider behavior remains unchanged.

Plugin backends whose short-login resolution depends on a domain or tenant header must also implement
`PositivePasswordCacheScopeBackend`. See [additional plugin identity scope](go_plugin_developer_api.md#additional-plugin-identity-scope)
for the shared Redis/in-memory contract and the mail.de domain-resolution requirements.
