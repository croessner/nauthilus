# Split Identity Proxy E2E

This directory contains an operator-facing smoke profile for a split Nauthilus deployment. It proves that public IdP traffic can terminate on edge instances while persistent identity, MFA, WebAuthn, backend references, caller tokens, idempotency outcomes, and backend cache state remain authority-owned.

The profile is intentionally local and repeatable. It uses Docker Compose, generated local certificates, generated local signing keys, a local `test` backend on the authority, two edge instances, and two separate Redis instances.

## What This Stack Proves

- The authority instance owns local identity backend access and exposes gRPC authority services.
- The edge instances are IdP frontends with `auth.backends.order: [remote]`.
- The edge instances contain no LDAP or Lua backend credentials.
- Authority Redis and edge Redis are separate services on separate Docker networks.
- Edge services cannot address authority Redis directly.
- The authority service cannot address edge Redis directly.
- Edge-to-authority gRPC uses mTLS, caller bearer tokens, operation scopes, backend references, and idempotency.
- OIDC authorization-code and device-code logins work through the edge with remote identity data.
- Negative IdP checks reject redirect smuggling, OAuth parameter pollution, bad client auth, PKCE misuse, refresh-token misuse, CSRF/session attacks, and device-code abuse.
- Required TOTP, recovery-code, and WebAuthn flows work through the edge and persist on the authority, including rejection of wrong-password delayed responses before enrollment and normal delayed-response checks for existing factors.
- Negative WebAuthn checks reject missing credentials, tampered assertions, wrong challenges/origins, unknown credentials, replayed assertions, and sign-count rollback.
- WebAuthn browser automation uses a CDP virtual authenticator.
- Both edges record every second-factor verification of the browser smoke as secret-free `nauthilus.auth_events`
  rows in a disposable ClickHouse (`clickhouse-events` check): verified, invalid, rate-limited, and fail-latched
  outcomes per method, unique event IDs, and a `flow_ref` for every protocol flow.
- WebAuthn sign-count updates are visible through authority-side state.
- A flow can start on `edge-a` and complete on `edge-b` through shared edge Redis.
- The read-only operational diagnostics answer through the support API (`diagnostics` check): edge-a reports its
  instance-local runtime view, and its Prometheus source asks a disposable Prometheus that scrapes the authority and
  both edges, so the cluster-wide, window-bound view covers every instance as a separate source.
- SAML SSO and SP-initiated SLO work through a local test SP by default.
- SAML live negative checks reject malformed SSO input and bad SLO payload shape.
- `edge-a` runs named HTTP listeners with route-group roles, and `edge-b` keeps the legacy single listener in the
  same run against the same edge Redis (see [Listeners And Tenants](#listeners-and-tenants)).
- One `edge-a` listener serves a second, named tenant by host name: its issuer, signing key, clients and tokens stay
  isolated from the default tenant, and its auth requests reach the authority with the tenant name.

## Topology

```mermaid
flowchart LR
  Browser["Browser / Playwright"]
  Smoke["Go smoke client"]
  SAMLSP["saml-sp\nSAML test SP"]

  subgraph EdgeSide["Edge side"]
    EdgeA["edge-a\nHTTPS IdP\nremote backend only"]
    EdgeB["edge-b\nHTTPS IdP\nremote backend only"]
    EdgeRedis["edge-redis\nIdP flow state\nedge sessions\nauthority-token cache"]
  end

  subgraph AuthoritySide["Authority side"]
    Authority["authority\nlocal test backend\ngRPC authority services\ninternal OIDC token endpoint"]
    AuthorityRedis["authority-redis\ncaller tokens\nbackend refs\nidempotency\nbackend cache"]
    TestBackend["local test backend"]
  end

  Browser -->|"HTTPS OIDC / MFA / WebAuthn"| EdgeA
  Browser -->|"HTTPS SAML SP login / logout"| SAMLSP
  Browser -->|"HTTPS continuity checks"| EdgeB
  Smoke -->|"mTLS gRPC + bearer"| Authority
  SAMLSP -->|"IdP metadata fetch"| EdgeA
  Smoke -->|"private_key_jwt token request"| Authority
  EdgeA -->|"shared edge state"| EdgeRedis
  EdgeB -->|"shared edge state"| EdgeRedis
  EdgeA -->|"mTLS gRPC + bearer"| Authority
  EdgeB -->|"mTLS gRPC + bearer"| Authority
  EdgeA -->|"private_key_jwt token request"| Authority
  EdgeB -->|"private_key_jwt token request"| Authority
  Authority -->|"authority-owned state"| AuthorityRedis
  Authority -->|"local backend lookup / mutation"| TestBackend
```

The Compose networks enforce the trust boundary:

```mermaid
flowchart TB
  subgraph authority_data["authority-data network"]
    AuthorityRedis["authority-redis"]
    Authority["authority"]
  end

  subgraph edge_data["edge-data network"]
    EdgeRedis["edge-redis"]
    EdgeA["edge-a"]
    EdgeB["edge-b"]
    SAMLSP["saml-sp"]
  end

  subgraph authority_grpc["authority-grpc network"]
    AuthorityGRPC["authority"]
    EdgeAGRPC["edge-a"]
    EdgeBGRPC["edge-b"]
  end

  subgraph edge_config["edge-config network"]
    EdgeEtcd["edge-etcd"]
    EdgeAConfig["edge-a"]
    EdgeBConfig["edge-b"]
  end

  EdgeA -. "no route" .-> AuthorityRedis
  EdgeB -. "no route" .-> AuthorityRedis
  Authority -. "no route" .-> EdgeRedis
  Authority -. "no route" .-> EdgeEtcd
  EdgeRedis -. "no route" .-> EdgeEtcd
```

Both edges follow the managed resource store in `edge-etcd` (`storage.etcd`, see
[`server/docs/managed_resource_store.md`](../../server/docs/managed_resource_store.md)). The authority and the plugin
reload instance carry no such section, so every run also proves that an instance without it needs no etcd.

Both edges have managed OIDC clients on (`identity.oidc.managed_clients`) with the same bounds, because they read
one store: a client that one edge accepts has to be valid on the other. The synthetic operator `split-e2e-config`
is a file client of both edges, so that either can issue its token, and the only client here with JWT access
tokens. Its token of one edge opens the client API of the other: a service token names a resource and no client,
and the rule that ends the tokens of a deleted managed client leaves it alone. The file client
`split-e2e-managed-rs` of both edges is a resource server with `token_introspection.managed_clients: true`: it
may introspect the user tokens of every managed client, which no `clients` list can express.
The named tenant `tenant-b` of edge-a inherits the switch and the bounds. The checks create clients in the default
tenant only: edge-b has no tenant `tenant-b` and would report a record of it as refused.

## Communication Paths

### Authority Caller Token And gRPC

```mermaid
sequenceDiagram
  participant Edge as Edge instance
  participant EdgeRedis as Edge Redis
  participant AuthorityHTTP as Authority OIDC token endpoint
  participant AuthorityGRPC as Authority gRPC service
  participant AuthorityRedis as Authority Redis

  Edge->>EdgeRedis: Read cached authority bearer token
  alt no valid cached token
    Edge->>AuthorityHTTP: client_credentials with private_key_jwt
    AuthorityHTTP->>AuthorityRedis: Store opaque caller access token
    AuthorityHTTP-->>Edge: Bearer token
    Edge->>EdgeRedis: Cache token before expiry
  end
  Edge->>AuthorityGRPC: mTLS request with bearer token and scopes
  AuthorityGRPC->>AuthorityRedis: Validate bearer token and backend refs
  AuthorityGRPC-->>Edge: Auth or identity response
```

### OIDC Authorization Code Login

```mermaid
sequenceDiagram
  participant Browser
  participant Edge as edge-a
  participant EdgeRedis as Edge Redis
  participant Authority as Authority gRPC
  participant AuthorityRedis as Authority Redis
  participant Callback as Local callback server

  Browser->>Edge: GET /oidc/authorize
  Edge->>EdgeRedis: Store OIDC flow state
  Browser->>Edge: Submit username and password
  Edge->>Authority: Authenticate over mTLS gRPC
  Authority->>AuthorityRedis: Store backend reference
  Authority-->>Edge: Auth OK with backend_ref
  Edge->>Authority: ResolveUser using backend_ref
  Authority-->>Edge: Remote identity data
  Edge->>EdgeRedis: Store edge-owned IdP session and code
  Edge-->>Browser: Redirect to callback
  Browser->>Callback: Deliver authorization code
  Callback->>Edge: Token exchange by browser smoke
  Edge-->>Callback: Access token and ID token
```

### Required MFA And WebAuthn

```mermaid
sequenceDiagram
  participant Browser
  participant EdgeA as edge-a
  participant EdgeB as edge-b
  participant EdgeRedis as Edge Redis
  participant Authority as Authority gRPC
  participant VirtualKey as CDP VirtualAuthenticator

  Browser->>EdgeA: Start OIDC login for MFA-required user
  EdgeA->>EdgeRedis: Store required-MFA flow context
  EdgeA->>Authority: Begin and finish TOTP registration
  Authority-->>EdgeA: TOTP registration committed
  Browser->>VirtualKey: Create WebAuthn credential
  EdgeA->>Authority: Save WebAuthn credential
  Authority-->>EdgeA: Credential stored
  EdgeA->>Authority: Generate recovery codes
  Authority-->>EdgeA: Plaintext recovery codes once
  Browser->>EdgeA: Start WebAuthn login
  EdgeA->>EdgeRedis: Store MFA challenge flow state
  Browser->>EdgeB: Continue MFA URL on second edge
  EdgeB->>EdgeRedis: Restore shared flow state
  Browser->>VirtualKey: Sign WebAuthn challenge
  EdgeB->>Authority: Update credential sign count
  Authority-->>EdgeB: Sign count persisted
```

## Services And Ports

| Service           | Role                                                     | Host port                            | Networks                           |
|-------------------|----------------------------------------------------------|--------------------------------------|------------------------------------|
| `authority`       | local backend owner, gRPC authority, caller-token issuer | `127.0.0.1:38081`, `127.0.0.1:39444` | `authority-data`, `authority-grpc` |
| `authority-redis` | authority-owned state                                    | none                                 | `authority-data`                   |
| `edge-a`          | public edge IdP instance; internal metrics listener      | `127.0.0.1:38080`, `127.0.0.1:38084` | `edge-data`, `edge-config`, `authority-grpc` |
| `edge-b`          | second edge for continuity checks                        | `127.0.0.1:38082`                    | `edge-data`, `edge-config`, `authority-grpc` |
| `edge-redis`      | edge-owned flow/session/token-cache state                | none                                 | `edge-data`                        |
| `edge-etcd`       | managed resource store of the edges; data in memory      | none                                 | `edge-config`                      |
| `prometheus`      | disposable metrics store scraping all three instances    | `127.0.0.1:39090`                    | `edge-data`, `authority-grpc`      |
| `openbao`         | OpenBao dev server of the Vault secret check; data in memory | none                             | `plugin-reload-data`               |

The browser smoke maps `split.example.test`, `tenant-b.example.test` and `authority.example.test` to `127.0.0.1` with Chromium host resolver rules; its Node-side requests to these names connect to `127.0.0.1` and keep the public `Host` header. The WebAuthn RP ID of the default tenant is `split.example.test`, and the checked origins are `https://split.example.test:38080` and `https://split.example.test:38082`.

The stack uses the 38080-38084 and 39094-39444 block so it does not collide with local development stacks that commonly publish 18080-style ports. Host and container ports are identical because the issuer, origins, and SAML URLs carry the port. Before `up` starts any container, `run.sh` checks every published Compose port and the browser callback port and stops with the port and the owning container when anything other than this stack already listens there.

## Listeners And Tenants

`config/edge-a.yml` replaces the top-level `runtime.servers.http.address` and `tls` with named listeners:

| Listener   | Address         | TLS            | Roles                            |
|------------|-----------------|----------------|----------------------------------|
| `public`   | `0.0.0.0:38080` | edge HTTP cert | `idp`, `auth`, `health`, `pprof` |
| `internal` | `0.0.0.0:38084` | none           | `metrics`, `health`              |

The public listener keeps every browser, auth API, support API and PGO capture path on port 38080; `/metrics` answers
there with 404. Prometheus scrapes `edge-a:38084` on the Compose network, and `run.sh up` waits for
`http://127.0.0.1:38084/ping`. `config/edge-b.yml` keeps the legacy form (top-level address and TLS, implicit
`default` listener with every role) and proves backward compatibility in the same run.

`edge-a` also configures the named tenant `tenant-b`:

- domain `tenant-b.example.test`, which the edge HTTP certificate carries as a SAN;
- OIDC issuer `https://tenant-b.example.test:38080` with its own signing key
  (`.work/keys/edge-tenant-b-oidc-signing.key`) and the only tenant client `tenant-b-browser`;
- its own WebAuthn relying party (`rp_id: tenant-b.example.test`) and TOTP issuer;
- backend order `[remote]`; its IdP state lives below the edge Redis prefix `edge:tenant:tenant-b:`.

Hosts that no tenant owns, such as `127.0.0.1` of the host API calls and `split.example.test`, keep reaching the
default tenant (`tenancy.strict_hosts: false`). The edge forwards the tenant of each remote auth request to the
authority, which refuses unknown tenants; `config/authority.yml` therefore carries `tenant-b` as well, with backend
order `[test]` and the `tenant-b-browser` client. The authority serves no browser IdP for the tenant, so tenant OIDC
stays disabled there and the WebAuthn relying party is set explicitly.

The profile check loads `authority.yml`, `edge-a.yml` and `edge-b.yml` through the server's config preparation with
generated throwaway material, so listener, tenant and identity validation errors fail before a Compose run.

## Files

| Path                           | Purpose                                                                                                              |
|--------------------------------|----------------------------------------------------------------------------------------------------------------------|
| `docker-compose.yml`           | Defines the authority, two edges, two Redis instances, and Docker networks.                                          |
| `config/authority.yml`         | Authority profile with local `test` backend, gRPC authority listener, OIDC caller-token client, authority Redis.     |
| `config/edge-a.yml`            | First edge profile with remote-only backend, shared edge Redis, named listeners and the named tenant `tenant-b`.     |
| `config/edge-b.yml`            | Second edge profile for continuity checks; keeps the legacy single listener without tenants.                         |
| `config/prometheus.yml`        | Disposable Prometheus scrape profile: one job `nauthilus` over the authority, the edge-a internal listener and edge-b. |
| `scripts/check-diagnostics.py` | Asserts the shape of the operational diagnostics answer: separate runtime and Prometheus sources, per-instance findings. |
| `cmd/smoke/main.go`            | Go smoke client for direct gRPC checks, negative checks, idempotency, and post-browser WebAuthn sign-count readback. |
| `scripts/browser-e2e.js`       | Playwright browser smoke for OIDC, device code, TOTP, recovery codes, WebAuthn, multi-edge continuity, tenants and listener roles. |
| `scripts/e2e-guards.js`        | Suite-wide guards of the browser smoke: page answers must be HTML pages, downloads fail, every IdP route is reached.  |
| `scripts/e2e-guards-test.js`   | Offline checks of the suite-wide guards, run before the browser smoke starts.                                        |
| `route-inventory.json`         | Every IdP route the smoke must reach, or the reason it cannot; `server/router` keeps it equal to the router.         |
| `profile_test.go`              | Static profile assertions, including the listener and tenant topology.                                               |
| `config_load_test.go`          | Loads the three Nauthilus profiles through the server config preparation with generated throwaway material.          |
| `scripts/prepare-materials.sh` | Generates local CA, certificates, and signing keys into `.work/`.                                                    |
| `scripts/run.sh`               | Operator command wrapper for preparing, starting, checking, smoking, and tearing down the stack.                     |
| `profile_test.go`              | Fast structural tests for profile invariants.                                                                        |
| `smoke-plan.yml`               | Machine-readable list of positive, negative, topology, and continuity scenarios.                                     |
| `package.json`                 | Local Playwright dependency and browser script entrypoint.                                                           |

## Prerequisites

- Docker with Compose support.
- Go toolchain compatible with the repository.
- Node.js and npm for the browser smoke.
- Chromium installed by Playwright for this local package.

Every Go validation command in this repository must use `GOEXPERIMENT=runtimesecret`.

## Quick Start

Install browser dependencies once:

```sh
npm --prefix contrib/identity-proxy-e2e install
npx --prefix contrib/identity-proxy-e2e playwright install chromium
```

Run the complete smoke:

```sh
GOEXPERIMENT=runtimesecret make identity-proxy-e2e
```

Run all release-sensitive quality, vulnerability, and Compose/Playwright E2E gates with guaranteed stack cleanup:

```sh
GOEXPERIMENT=runtimesecret make release-guardrails
```

Clean up afterward:

```sh
contrib/identity-proxy-e2e/scripts/run.sh down
```

When the image has already been built and only the smoke should be repeated:

```sh
NAUTHILUS_E2E_SKIP_BUILD=1 contrib/identity-proxy-e2e/scripts/run.sh smoke
```

## Command Reference

| Command                                                   | Description                                                                                |
|-----------------------------------------------------------|--------------------------------------------------------------------------------------------|
| `contrib/identity-proxy-e2e/scripts/run.sh prepare`       | Generate local certificates and signing keys under `.work/`.                               |
| `contrib/identity-proxy-e2e/scripts/run.sh profile-check` | Run fast structural Go checks against the checked-in configs and scripts.                  |
| `contrib/identity-proxy-e2e/scripts/run.sh build-image`   | Build the current workspace image as `nauthilus:identity-proxy-e2e` unless overridden.     |
| `contrib/identity-proxy-e2e/scripts/run.sh up`            | Prepare material, build the image unless skipped, start the stack, and wait for readiness. |
| `contrib/identity-proxy-e2e/scripts/run.sh rpc`           | Run pre-browser gRPC and generated OpenAPI management checks.                              |
| `contrib/identity-proxy-e2e/scripts/run.sh redis-check`   | Prove Redis network separation with cross-network `redis-cli` probes.                      |
| `contrib/identity-proxy-e2e/scripts/run.sh browser`       | Run the Playwright IdP/MFA/WebAuthn smoke against an already running stack.                |
| `contrib/identity-proxy-e2e/scripts/run.sh diagnostics`   | Read the operational diagnostics of edge-a through the support API and assert its shape.   |
| `contrib/identity-proxy-e2e/scripts/run.sh managed-clients` | Run one managed OIDC client through the owner Python client against edge-a.              |
| `contrib/identity-proxy-e2e/scripts/run.sh managed-service-providers` | Run one managed SAML service provider through the owner Python client against edge-a. |
| `contrib/identity-proxy-e2e/scripts/run.sh managed-lists` | Run one managed list through the owner Python client against edge-a; read the configuration status of both edges. |
| `contrib/identity-proxy-e2e/scripts/run.sh managed-store` | Prove the managed resource store on both edges; pauses etcd and restarts edge-b.           |
| `contrib/identity-proxy-e2e/scripts/run.sh managed-transfer` | Export the managed clients, empty the etcd of the edges, and import them again.         |
| `contrib/identity-proxy-e2e/scripts/run.sh smoke`         | Reset the stack, then run profile, startup, gRPC, Redis, browser, and post-browser checks. |
| `contrib/identity-proxy-e2e/scripts/run.sh down`          | Stop and remove containers, networks, and volumes.                                         |

## Smoke Flow

`run.sh smoke` executes these steps in order:

1. `profile-check`: verifies the static split-profile invariants.
2. `down -v`: removes any previous stack state for a clean run.
3. `up`: starts the authority, edges, Prometheus, local SAML SP, Redis services, and the etcd of the edges.
4. `rpc --mode pre-browser`: checks gRPC auth, generated OpenAPI management usage, and negative cases before browser state exists.
5. `redis-check`: checks that authority Redis and edge Redis cannot reach each other.
6. `browser`: drives positive and negative OIDC, device-code, TOTP, recovery-code, WebAuthn, SAML, and multi-edge flows.
   Every browser context runs under the suite-wide guards of `scripts/e2e-guards.js`. The page answer guard closes the
   page, and so stops the scenario, as soon as an IdP page navigation answers anything but an HTML page with content
   or turns into a download; browsers differ there, Chromium shows an empty answer as a blank page while Safari offers
   it as a file. The route coverage counts every browser and Node-side request and fails the run when a route of
   `route-inventory.json` was never reached; the report lands in `.work/route-coverage.json`. A new router route fails
   `TestIDPRoutesMatchE2ERouteInventory` in `server/router` until the inventory lists it, either reached by a scenario
   or with an `exempt` reason.
   The managed client part runs at the end of the browser step. It creates clients through the client API of one
   edge as the synthetic config operator and uses them on the other: an authorization-code login with consent, a
   public native client whose loopback redirect the browser follows only because the content security policy
   admits it, a client that signs in with `private_key_jwt` and an inline public key, the introspection of a
   managed client's token by the resource server with the switch, and the secrets of a client from all three
   sources. It then deletes the client of the login and
   shows on both edges that its access token, its refresh token and its identifier ended with it. Every run names
   its clients anew, because a deleted identifier stays unusable for the grace period.
7. `rpc --mode post-browser`: reads authority-side WebAuthn state and confirms sign-count advancement. Between the
   browser and this step, `clickhouse-events`, `clickhouse-history`, and `diagnostics` read what the browser flows left:
   `diagnostics` fetches `POST /api/v1/support/operations/diagnostics` from edge-a with the synthetic support console
   (scope `nauthilus:operations_read`) and requires both sources: the runtime source for `edge-a` and the Prometheus
   source covering `authority`, `edge-a`, and `edge-b` with a finding per component and instance, never `unknown`.
8. `managed-clients`, then `managed-store`, then `managed-transfer`. `managed-clients` runs one client through the owner Python client
   (`contrib/client/nauthilus-admin.py oidc clients ...`) against edge-a: a dry run, a create with a secret read
   from a file, a replace at the revision the client reads itself, a rotation, a delete at a stale revision that
   is refused, and the delete. After every step both edges are asked at the token endpoint whether the secret
   authenticates with a client credentials request; the client does not list that grant, so an accepted secret
   answers `unauthorized_client` and a refused one `invalid_client`. The step ends with a look into the authority
   log: the login of the managed client in the browser part was decided there with the identifier of that client.
   `managed-store` reads the managed resource store of both edges and disturbs it on purpose, which is why it runs
   after the browser.
   A record that no instance accepts is written past the management API with `etcdctl`; both edges report it in
   `managed_store_skipped_records` and answer 404 for it in the client API, and `GET /api/v1/config/status` of
   edge-a names its location and reason to the synthetic config operator with `nauthilus:config_write` only. Then
   etcd is paused, which keeps its connections open and answers nothing: both edges turn `managed_store_connected`
   to `0` after about 45 seconds, keep `managed_store_synchronized 1` and keep serving, and Prometheus shows the
   age of their copy. A managed client created before the pause keeps working on both edges: its secret
   authenticates and an authorization request starts a login; a write to the client API answers 503
   `store-unavailable`, a read 200. Meanwhile edge-b is restarted: it opens no listener and ends with an error
   after its start timeout of 20 seconds. After etcd returns, edge-b starts and both edges follow the store again.
   The check takes about two minutes.
   A check that failed halfway may leave etcd paused and edge-b stopped; the next `managed-store` run and `down`
   undo both first.
   `managed-transfer` carries the managed clients through a loss of the store with the owner Python client
   (`oidc clients export | import`). It creates a client with a secret read from a file and exports every
   managed client to a document, which carries the digest of that secret, no secret, and is readable by its
   owner only; a caller with `nauthilus:config_read` is refused the export. Then every record of the store is
   removed with `etcdctl`, as a lost etcd would leave it, and both edges stop accepting the secret. A dry run
   of the import announces the client and stores nothing; the import brings it back, and both edges accept the
   unchanged secret again. The same import a second time writes nothing, and a new export equals the document
   byte for byte. At the end an import of a document without the client leaves it alone, the same import with
   `--prune` deletes it, and the import of the first document, whose identifier is now taken for the grace
   period, ends with exit status 9 and names the client. The check removes every managed client other checks
   left behind and brings them back as new clients, so it runs last among the managed client checks.
9. `plugin-reload`, then `config-control`: both use the separate plugin reload instance. `plugin-reload` proves with
   `SIGHUP` that a native plugin setting applies without a restart and that a changed artifact path is refused.
   `config-control` then drives `/api/v1/config/{status,validate,reload}` through the owner Python client
   (`contrib/client/nauthilus-admin.py config ...`) with a `nauthilus:config_read` and a `nauthilus:config_write`
   caller and checks its exit codes: a validation publishes nothing and counts as no plugin reload, the read scope
   can neither validate nor reload and does not see the reasons of the last reload, a reload through the API
   advances the generation, a document that changes two restart-bound classes reports both by name, and a broken
   document is rejected. `secret-references` then runs on that instance, which reads all its secrets through
   `${file:...}` from files the run writes beside its document, in strict mode (`runtime.secrets.strict`).
   `vault-references` runs last: it starts the `openbao` dev server, gives it an AppRole and a KV v2 secret, and
   restarts the instance with an optional include (`vault.yml`) that configures `runtime.secrets.vault` and reads
   the password of `/metrics` through `${vault:...}`; it removes the include afterwards.
10. With `NAUTHILUS_E2E_PGO=1` (release gate): after these checks, `cmd/smoke --mode pgo-load`
   drives edge HTTP and authority gRPC authentication while the CPU profiles run; see [PGO.md](PGO.md).

Expected successful output includes:

```text
ok grpc-authenticate
ok grpc-lookup-identity
ok grpc-list-accounts
ok grpc-resolve-user
ok grpc-authenticate-master-user-own-account
ok grpc-authenticate-master-user
ok grpc-authenticate-master-user-target-password-rejected
ok grpc-authenticate-master-user-wrong-password-rejected
ok grpc-authenticate-master-password-on-target-rejected
ok grpc-authenticate-master-user-after-failures
ok recovery-code-generation-consumption
ok idempotency-replay
ok grpc-totp-registration
ok openapi-management-cache-flush-async-status
ok grpc-authenticate-empty-credentials
ok missing-caller-auth
ok missing-scope
ok expired-backend-ref
ok authority-unavailable
ok redis-network-separation-authority
ok redis-network-separation-edge
ok oidc-authorization-code-login
ok oidc-authorize-invalid-response-type
ok oidc-authorize-invalid-client
ok oidc-authorize-invalid-redirect-uri
ok oidc-authorize-protocol-relative-redirect-uri
ok oidc-authorize-encoded-redirect-smuggling-rejected
ok oidc-authorize-double-encoded-redirect-rejected
ok oidc-authorize-backslash-redirect-rejected
ok oidc-authorize-mixed-case-host-redirect-rejected
ok oidc-authorize-trailing-dot-host-redirect-rejected
ok oidc-authorize-userinfo-redirect-rejected
ok oidc-authorize-dot-segment-redirect-rejected
ok oidc-authorize-duplicate-redirect-uri-rejected
ok oidc-authorize-response-type-mix-rejected
ok oidc-authorize-response-type-none-rejected
ok oidc-authorize-response-type-id-token-rejected
ok oidc-authorize-pkce-plain-rejected
ok oidc-authorize-prompt-none-login-required
ok oidc-login-direct-access-rejected
ok oidc-login-invalid-password
ok oidc-consent-denied
ok oidc-login-csrf-missing-rejected
ok oidc-login-csrf-foreign-token-rejected
ok oidc-consent-csrf-missing-rejected
ok oidc-consent-csrf-foreign-token-rejected
ok oidc-session-tampered-cookie-rejected
ok oidc-session-fixation-cookie-ignored
ok oidc-flow-replay-after-callback-rejected
ok oidc-cross-edge-flow-replay-after-callback-rejected
ok oidc-token-invalid-client-secret
ok oidc-client-secret-digest
ok oidc-token-invalid-code
ok oidc-token-unsupported-grant
ok oidc-token-json-body-rejected
ok oidc-token-duplicate-client-id-rejected
ok oidc-token-duplicate-code-rejected
ok oidc-token-duplicate-redirect-uri-rejected
ok oidc-token-combined-client-auth-rejected
ok oidc-token-redirect-mismatch-rejected
ok oidc-token-pkce-missing-verifier-rejected
ok oidc-token-pkce-wrong-verifier-rejected
ok oidc-token-code-client-confusion-rejected
ok oidc-token-code-reuse-rejected
ok oidc-token-refresh-client-mismatch-rejected
ok oidc-token-refresh-reuse-rejected
ok oidc-token-refresh-after-logout-rejected
ok oidc-introspect-invalid-client-secret
ok oidc-introspect-alg-none-token-inactive
ok oidc-introspect-unknown-kid-token-inactive
ok oidc-revoke-endpoint-not-exposed
ok oidc-discovery-metadata-consistent
ok oidc-userinfo-missing-token
ok oidc-userinfo-invalid-token
ok oidc-device-missing-client
ok oidc-device-invalid-client
ok oidc-device-unsupported-client
ok oidc-device-token-authorization-pending
ok oidc-device-token-slow-down
ok oidc-device-token-expired-code
ok oidc-device-token-client-mismatch-rejected
ok oidc-device-invalid-user-code
ok oidc-device-unicode-user-code-rejected
ok oidc-device-user-code-bruteforce-rejected
ok oidc-device-token-consent-denied
ok oidc-device-consent-denied
ok oidc-device-code-login
ok oidc-device-token-reuse-rejected
ok oidc-required-mfa-delayed-response-wrong-password-before-enrollment-rejected
ok totp-registration
ok webauthn-registration
ok oidc-heavy-webauthn-reference-cookie-bounded
ok oidc-heavy-webauthn-registration-both-edges
ok recovery-code-generation
ok mfa-self-service-missing-step-up-rejected
ok mfa-self-service-recovery-regeneration-step-up
ok mfa-self-service-totp-delete-step-up
ok mfa-self-service-webauthn-delete-step-up
ok master-user-mfa-registration
ok oidc-webauthn-missing-credential
ok oidc-webauthn-tampered-assertion
ok oidc-webauthn-wrong-challenge
ok oidc-webauthn-wrong-origin
ok oidc-webauthn-unknown-credential
ok oidc-totp-invalid-code
ok oidc-totp-login
ok oidc-delayed-response-totp-login
ok oidc-delayed-response-totp-wrong-password-rejected
ok webauthn-login
ok oidc-delayed-response-webauthn-login
ok oidc-required-enrollment-webauthn-login
ok oidc-master-user-totp-login
ok oidc-delayed-response-master-user-totp-login
ok oidc-delayed-response-master-user-totp-wrong-password-rejected
ok oidc-master-user-without-mfa-login
ok oidc-master-user-without-mfa-require-mfa-rejected
ok oidc-delayed-response-master-user-without-mfa-require-mfa-rejected
ok oidc-master-user-webauthn-login
ok oidc-delayed-response-master-user-webauthn-login
ok oidc-master-user-wrong-password-rejected
ok oidc-master-user-own-account-login
ok oidc-master-user-target-password-rejected
ok oidc-master-user-password-on-target-rejected
ok oidc-master-user-master-password-login
ok oidc-master-user-userinfo-target
ok oidc-device-code-master-user-login
ok oidc-master-user-target-totp-rejected
ok oidc-master-user-target-recovery-code-rejected
ok oidc-master-user-target-webauthn-not-offered
ok oidc-passwordless-master-user-refused
ok mfa-self-service-master-user-login-refused
ok mfa-self-service-master-user-session-refused
ok mfa-self-service-master-user-passwordless-refused
ok mfa-self-service-master-user-own-account
ok oidc-webauthn-replay-assertion
ok oidc-webauthn-sign-count-rollback
ok oidc-recovery-invalid-code
ok oidc-recovery-code-login
ok oidc-delayed-response-recovery-invalid-code
ok oidc-delayed-response-recovery-code-login
ok oidc-delayed-response-recovery-wrong-password-rejected
ok oidc-recovery-code-reuse-rejected
ok oidc-master-user-recovery-invalid-code
ok oidc-master-user-recovery-code-login
ok oidc-delayed-response-master-user-recovery-invalid-code
ok oidc-delayed-response-master-user-recovery-code-login
ok oidc-delayed-response-master-user-recovery-wrong-password-rejected
ok oidc-master-user-recovery-code-reuse-rejected
ok multi-edge-oidc-continuity
ok multi-edge-webauthn-continuity
ok oidc-heavy-webauthn-login-both-edges
ok saml-sso-login
ok saml-sp-initiated-slo
ok saml-master-user-login
ok saml-master-user-wrong-password-rejected
ok saml-sso-malformed-request-rejected
ok saml-slo-missing-payload-rejected
ok saml-slo-ambiguous-payload-rejected
ok saml-slo-duplicate-request-rejected
ok managed-client-login-across-edges
ok managed-client-introspection-by-switch
ok managed-client-stale-revision-refused
ok managed-client-file-collision-refused
ok managed-client-bounds-enforced
ok managed-client-unknown-in-other-tenant
ok managed-client-api-scoped-to-tenant
ok managed-client-secrets-authenticate
ok managed-client-unlisted-grant-refused
ok managed-client-scope-authority
ok managed-client-service-token
ok managed-client-service-token-either-method
ok managed-client-key-service-token
ok managed-client-service-token-ends-with-client
ok managed-client-device-authorization
ok managed-client-native-loopback-login
ok managed-client-form-action-follows-store
ok managed-client-private-key-jwt-login
ok managed-client-key-ends-with-client
ok managed-client-delete-revokes-tokens
ok managed-client-identifier-kept-after-delete
ok authority-webauthn-sign-count
ok managed-client-rollback-keeps-secret
ok managed-client-python-round-trip
ok managed-client-reaches-authority
ok managed-service-provider-python-round-trip
ok managed-list-reference-status
ok managed-list-python-round-trip
ok managed-store-edges-synchronized
ok managed-store-network-separation
ok managed-store-invalid-record-reported
ok managed-store-reasons-need-write-scope
ok managed-store-outage-keeps-serving
ok managed-client-outage-keeps-serving-clients
ok managed-client-outage-refuses-writes
ok managed-store-start-gate
ok managed-store-follows-after-outage
ok managed-client-export-carries-digests
ok managed-client-import-restores-after-reset
ok managed-client-import-prune-reconciles
```

## Scenario Matrix

| Scenario                                              | Layer                         | Attack / risk                                                                                                                                                 | Expected behavior                                                                                                                                                                     |
|-------------------------------------------------------|-------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `profile-check`                                       | Static Go test                | Configuration drift could collapse the split trust model before runtime tests even start.                                                                     | The checked-in profiles keep authority and edge concerns separate, require remote-only edge backends, use mTLS/caller bearer scopes, and configure the virtual-authenticator harness. |
| `grpc-authenticate`                                   | Authority gRPC                | Positive baseline for the edge-to-authority authentication path.                                                                                              | A valid edge caller token can authenticate the smoke user through the authority-owned backend and receives an opaque backend reference.                                               |
| `grpc-lookup-identity`                                | Authority gRPC                | Positive baseline for scoped identity lookup without password verification.                                                                                   | A scoped caller can perform identity lookup without password verification and receives an authority-owned backend reference.                                                          |
| `grpc-list-accounts`                                  | Authority gRPC                | Positive baseline that account enumeration remains authority-owned.                                                                                           | A scoped caller can list accounts through the authority, proving account enumeration stays on the backend owner.                                                                      |
| `grpc-resolve-user`                                   | Authority gRPC                | Positive baseline that opaque backend references can be resolved only by the authority.                                                                       | A valid backend reference can be resolved into released identity attributes.                                                                                                          |
| `grpc-authenticate-master-user-own-account`           | Authority gRPC                | Positive baseline for a master account that signs in as itself.                                                                                               | The master account authenticates with its own password and the response names the master account.                                                                                     |
| `grpc-authenticate-master-user`                       | Authority gRPC                | Positive baseline for a formatted `target*master` login on the backchannel.                                                                                   | The formatted login authenticates with the master's password and the response names the target account, not the master or the formatted login.                                        |
| `grpc-authenticate-master-user-target-password-rejected` | Authority gRPC negative       | A caller opens a formatted login with the target's own password.                                                                                              | The authority answers `ok=false` with the regular invalid-login text: only the master's password unlocks a formatted login.                                                           |
| `grpc-authenticate-master-user-wrong-password-rejected` | Authority gRPC negative       | A caller guesses the master password of a formatted login.                                                                                                    | The authority answers `ok=false` with the regular invalid-login text.                                                                                                                 |
| `grpc-authenticate-master-password-on-target-rejected` | Authority gRPC negative       | A caller opens the target's plain login with the master's password.                                                                                           | The authority answers `ok=false`: the master's password opens only the formatted login.                                                                                               |
| `grpc-authenticate-master-user-after-failures`        | Authority gRPC master user    | After the rejected attempts, the formatted login with the master's password authenticates again.                                                              | The authority answers for the target account: failed attempts never move the formatted login to the master account.                                                                   |
| `openapi-management-cache-flush-async-status`         | Authority management OpenAPI  | Drift between published OpenAPI management contracts and real external consumer code could leave the generated client usable only in compile-only tests.       | The Go smoke uses the supported generated OpenAPI client with the authority security scope to enqueue an async cache flush and poll the returned job ID until `DONE`.                  |
| `recovery-code-generation-consumption`                | Authority gRPC MFA            | Positive baseline for authority-owned recovery-code lifecycle and one-time use.                                                                               | Recovery codes are generated by the authority and one code can be consumed exactly once.                                                                                              |
| `idempotency-replay`                                  | Authority gRPC MFA            | A caller replays a mutating MFA request with the same idempotency key to force duplicate side effects.                                                        | Reusing the same mutating idempotency key is rejected with `AlreadyExists`.                                                                                                           |
| `grpc-totp-registration`                              | Authority gRPC MFA            | Positive baseline for authority-owned TOTP registration state.                                                                                                | TOTP begin/finish works through authority-owned state.                                                                                                                                |
| `grpc-authenticate-empty-credentials`                 | Authority gRPC negative       | A caller sends an empty username or password value and expects an input error instead of a login decision.                                                    | Both requests return `ok=false` with the regular `Invalid login or password` text, not `InvalidArgument`.                                                                             |
| `missing-caller-auth`                                 | Authority gRPC negative       | An unauthenticated caller tries to invoke authority services directly.                                                                                        | Requests without caller auth fail with `Unauthenticated`.                                                                                                                             |
| `missing-scope`                                       | Authority gRPC negative       | A valid caller token is used for an operation outside its allowed scopes.                                                                                     | Requests with a caller token that lacks the operation scope fail with `PermissionDenied`.                                                                                             |
| `expired-backend-ref`                                 | Authority gRPC negative       | A stale or fabricated backend reference is replayed after the authority no longer knows it.                                                                   | Unknown or expired backend references fail closed with `FailedPrecondition`.                                                                                                          |
| `authority-unavailable`                               | Authority gRPC negative       | The authority dependency is unavailable; the edge must not invent a success response.                                                                         | Calls to an unavailable authority endpoint fail with `Unavailable`.                                                                                                                   |
| `redis-network-separation-authority`                  | Compose topology              | Lateral movement from the authority network into edge-owned Redis state is attempted.                                                                         | Authority Redis cannot reach edge Redis across Compose networks.                                                                                                                      |
| `redis-network-separation-edge`                       | Compose topology              | Lateral movement from edge instances into authority-owned Redis state is attempted.                                                                           | Edge Redis cannot reach authority Redis across Compose networks.                                                                                                                      |
| `oidc-authorization-code-login`                       | Browser OIDC                  | Positive baseline for the normal authorization-code flow.                                                                                                     | A valid authorization-code login through `edge-a` returns an authorization code, access token, and ID token.                                                                          |
| `oidc-authorize-invalid-response-type`                | OIDC authorize negative       | A client requests an unsupported OAuth/OIDC flow shape to bypass the authorization-code-only policy.                                                          | Unsupported response types are rejected with HTTP 400 and no login flow is started.                                                                                                   |
| `oidc-authorize-invalid-client`                       | OIDC authorize negative       | An unknown client tries to start an IdP flow and receive a redirect.                                                                                          | Unknown `client_id` values are rejected with HTTP 400.                                                                                                                                |
| `oidc-authorize-invalid-redirect-uri`                 | OIDC authorize negative       | Open-redirect attempt with a callback outside the registered allow-list.                                                                                      | Redirect URIs outside the registered allow-list are rejected with HTTP 400.                                                                                                           |
| `oidc-authorize-protocol-relative-redirect-uri`       | OIDC authorize negative       | Protocol-relative URLs such as `//evil.example` try to let the browser supply the scheme and escape to another host.                                          | Protocol-relative redirect URIs are rejected with HTTP 400 before browser normalization can turn them into external redirects.                                                        |
| `oidc-authorize-encoded-redirect-smuggling-rejected`  | OIDC authorize negative       | Percent-encoded redirect payloads try to hide a protocol-relative or external host until a later decode step.                                                 | Encoded protocol-relative redirect attempts are rejected before a login flow is created.                                                                                              |
| `oidc-authorize-double-encoded-redirect-rejected`     | OIDC authorize negative       | Double-encoding tries to survive the first validation pass and become dangerous after a second decode.                                                        | Double-encoded redirect-smuggling payloads are rejected instead of being normalized into a trusted callback.                                                                          |
| `oidc-authorize-backslash-redirect-rejected`          | OIDC authorize negative       | Backslash URL confusion tries to exploit parser differences between server validation and browser navigation.                                                 | Backslash-based URL confusion payloads are rejected with HTTP 400.                                                                                                                    |
| `oidc-authorize-mixed-case-host-redirect-rejected`    | OIDC authorize negative       | A non-canonical host variant tries to widen exact redirect matching.                                                                                          | Host casing that does not exactly match the allow-list is rejected.                                                                                                                   |
| `oidc-authorize-trailing-dot-host-redirect-rejected`  | OIDC authorize negative       | A trailing-dot FQDN variant tries to bypass exact host allow-list checks.                                                                                     | Trailing-dot host variants are rejected and cannot bypass exact redirect matching.                                                                                                    |
| `oidc-authorize-userinfo-redirect-rejected`           | OIDC authorize negative       | A user-info URL such as `trusted.example@evil.example` tries to make the trusted name appear before the real host.                                            | User-info host confusion is rejected.                                                                                                                                                 |
| `oidc-authorize-dot-segment-redirect-rejected`        | OIDC authorize negative       | Path normalization with `.` or `..` segments tries to turn an unregistered path into a registered callback after validation.                                  | Dot-segment redirect paths are rejected when they are not exactly registered.                                                                                                         |
| `oidc-authorize-duplicate-redirect-uri-rejected`      | OIDC authorize negative       | OAuth parameter pollution sends multiple `redirect_uri` values and hopes different components pick different ones.                                            | Duplicate `redirect_uri` parameters are rejected instead of accepting the first or last value.                                                                                        |
| `oidc-authorize-response-type-mix-rejected`           | OIDC authorize negative       | Hybrid response types such as `code token` try to enable implicit-token issuance through the authorize endpoint.                                              | Hybrid response-type mixes are rejected; only authorization code is supported.                                                                                                        |
| `oidc-authorize-response-type-none-rejected`          | OIDC authorize negative       | `response_type=none` tries to create an authorization response without issuing a code.                                                                        | `response_type=none` is rejected with HTTP 400.                                                                                                                                       |
| `oidc-authorize-response-type-id-token-rejected`      | OIDC authorize negative       | Implicit-flow `id_token` requests try to bypass the code/token exchange and PKCE path.                                                                        | Implicit-flow style `id_token` authorization requests are rejected.                                                                                                                   |
| `oidc-authorize-pkce-plain-rejected`                  | OIDC authorize negative       | PKCE downgrade attack asks for `plain` so a stolen challenge can also be the verifier.                                                                        | PKCE `plain` is rejected; only S256 is accepted and advertised.                                                                                                                       |
| `oidc-authorize-prompt-none-login-required`           | Browser OIDC negative         | Silent-login probing tries to learn or create authentication state without user interaction.                                                                  | `prompt=none` without an existing session redirects to the client with `error=login_required` and preserves `state`.                                                                  |
| `oidc-login-direct-access-rejected`                   | Browser IdP negative          | Direct endpoint probing hits `/login` without a valid OIDC flow cookie or flow reference.                                                                     | A browser navigation to `/login` without a valid session never reaches an IdP flow: one redirect leads it to a fresh self-service login page instead of an empty conflict response, and the page script removes the restart marker from the address bar. |
| `oidc-login-invalid-password`                         | Browser IdP negative          | Password guessing tries to advance the flow with bad credentials.                                                                                             | A bad password stays on the login flow and renders `Invalid login or password`; no authorization callback is reached.                                                                 |
| `oidc-consent-denied`                                 | Browser OIDC negative         | User denial must not be ignored or converted into a valid authorization code.                                                                                 | Denying consent redirects to the client with `error=access_denied` and its `state`; no authorization code is issued.                                                                                              |
| `oidc-login-csrf-missing-rejected`                    | Browser CSRF negative         | A forged login POST omits the CSRF proof and relies on the victim's cookies.                                                                                  | Login form submission without the CSRF token returns HTTP 400.                                                                                                                        |
| `oidc-login-csrf-foreign-token-rejected`              | Browser CSRF negative         | A token copied from another browser session is replayed into the victim's login flow.                                                                         | A CSRF token copied from another browser session is rejected.                                                                                                                         |
| `oidc-consent-csrf-missing-rejected`                  | Browser CSRF negative         | A forged consent POST attempts to approve scopes without the consent form token.                                                                              | Consent submission without the CSRF token returns HTTP 400.                                                                                                                           |
| `oidc-consent-csrf-foreign-token-rejected`            | Browser CSRF negative         | A consent CSRF token from another session is replayed to approve the current flow.                                                                            | Consent submission with a CSRF token from another browser session is rejected.                                                                                                        |
| `oidc-session-tampered-cookie-rejected`               | Browser session negative      | A forged `secure_data` cookie tries to inject arbitrary session or flow state.                                                                                | The forged cookie is purged and ignored; the navigation to `/login` starts over at the self-service portal with a fresh session and never continues an IdP flow. |
| `oidc-session-fixation-cookie-ignored`                | Browser session negative      | A pre-seeded attacker session cookie tries to steer the victim into attacker-controlled state.                                                                | The invalid fixed cookie cannot steer the login; the IdP creates fresh flow state and completes normally.                                                                             |
| `oidc-flow-replay-after-callback-rejected`            | Browser session negative      | A completed authorization flow is replayed on `edge-a` to attempt a second code or a login loop.                                                              | A completed authorization flow cannot be replayed through `/login` on `edge-a`: the navigation starts over at the self-service portal and issues no second code. |
| `oidc-cross-edge-flow-replay-after-callback-rejected` | Browser session negative      | A completed flow from one edge is replayed through the second edge to abuse shared edge state.                                                                | A completed authorization flow cannot be replayed through `/login` on `edge-b`: the navigation starts over at the self-service portal and issues no second code. |
| `oidc-token-invalid-client-secret`                    | OIDC token negative           | Client-secret guessing attempts to redeem codes or call token operations as a confidential client.                                                            | A wrong client secret returns HTTP 401 with `invalid_client`.                                                                                                                         |
| `oidc-client-secret-digest`                           | OIDC client authentication    | A client whose configuration holds only the SHA-256 digest of its secret requests a token; the digest itself, a wrong secret and an empty one are presented in its place. | The secret behind the digest yields a token; every other value returns HTTP 401 with `invalid_client`.                                                                                |
| `oidc-token-invalid-code`                             | OIDC token negative           | A forged or unknown authorization code is submitted to the token endpoint.                                                                                    | A nonexistent authorization code returns HTTP 400 with `invalid_grant`.                                                                                                               |
| `oidc-token-unsupported-grant`                        | OIDC token negative           | Grant-confusion attempts ask the token endpoint to process an unsupported grant type.                                                                         | Unsupported grant types return HTTP 400 with `unsupported_grant_type`.                                                                                                                |
| `oidc-token-json-body-rejected`                       | OIDC token negative           | Content-type/body-parser confusion sends OAuth parameters as JSON instead of form data.                                                                       | JSON token requests are rejected because the endpoint only accepts form-encoded OAuth parameters.                                                                                     |
| `oidc-token-duplicate-client-id-rejected`             | OIDC token negative           | Parameter pollution sends multiple `client_id` values so auth and grant validation might disagree.                                                            | Duplicate `client_id` form parameters are rejected with `invalid_request`.                                                                                                            |
| `oidc-token-duplicate-code-rejected`                  | OIDC token negative           | Parameter pollution sends multiple authorization codes and hopes different handlers pick different values.                                                    | Duplicate authorization `code` form parameters are rejected with `invalid_request`.                                                                                                   |
| `oidc-token-duplicate-redirect-uri-rejected`          | OIDC token negative           | Parameter pollution sends multiple `redirect_uri` values to bypass code-to-redirect binding.                                                                  | Duplicate `redirect_uri` form parameters are rejected with `invalid_request`.                                                                                                         |
| `oidc-token-combined-client-auth-rejected`            | OIDC token negative           | Ambiguous client authentication supplies HTTP Basic and form credentials at the same time.                                                                    | Supplying both HTTP Basic and form client authentication is rejected with HTTP 401 and `invalid_client`.                                                                              |
| `oidc-token-redirect-mismatch-rejected`               | OIDC token negative           | A stolen valid code is redeemed with a different callback URI than the one used at authorization time.                                                        | The token endpoint returns HTTP 400 and `invalid_grant`.                                                                                                                              |
| `oidc-token-pkce-missing-verifier-rejected`           | OIDC token negative           | A PKCE-bound code is redeemed without proving possession of the verifier.                                                                                     | A PKCE-bound authorization code cannot be redeemed without a `code_verifier`.                                                                                                         |
| `oidc-token-pkce-wrong-verifier-rejected`             | OIDC token negative           | A PKCE-bound code is redeemed with a guessed or substituted verifier.                                                                                         | A PKCE-bound authorization code cannot be redeemed with a wrong verifier.                                                                                                             |
| `oidc-token-code-client-confusion-rejected`           | OIDC token negative           | A code issued to one client is redeemed by another valid client to steal authorization.                                                                       | The token endpoint returns HTTP 400 and `invalid_grant`.                                                                                                                              |
| `oidc-token-code-reuse-rejected`                      | OIDC token negative           | A captured authorization code is replayed after it has already been exchanged once.                                                                           | Reusing an authorization code after a successful exchange returns HTTP 400 and `invalid_grant`.                                                                                       |
| `oidc-token-refresh-client-mismatch-rejected`         | OIDC token negative           | A refresh token stolen from one client is presented by another client.                                                                                        | A refresh token issued to one client cannot be used by another client.                                                                                                                |
| `oidc-token-refresh-reuse-rejected`                   | OIDC token negative           | A rotated refresh token is replayed after the replacement token has been issued.                                                                              | A rotated refresh token cannot be reused.                                                                                                                                             |
| `oidc-token-refresh-after-logout-rejected`            | OIDC token negative           | A previously valid refresh token is replayed after logout and server-side revocation.                                                                         | Logout revokes the user's refresh tokens; later refresh attempts fail with `invalid_grant`.                                                                                           |
| `oidc-introspect-invalid-client-secret`               | OIDC introspection negative   | Unauthorized clients try to introspect tokens by guessing a confidential client's secret.                                                                     | Introspection with a wrong client secret returns HTTP 401 and `invalid_client`.                                                                                                       |
| `oidc-introspect-alg-none-token-inactive`             | OIDC introspection negative   | The classic unsigned JWT trick tries to make `alg=none` look like a valid token.                                                                              | Unsigned `alg=none` JWT-like tokens are treated as inactive.                                                                                                                          |
| `oidc-introspect-unknown-kid-token-inactive`          | OIDC introspection negative   | Key-confusion attempts use a fake `kid` so the verifier might choose the wrong or missing key.                                                                | JWT-like tokens with an unknown signing key ID are treated as inactive.                                                                                                               |
| `oidc-revoke-endpoint-not-exposed`                    | OIDC metadata negative        | Unexpected endpoint exposure would widen the public attack surface.                                                                                           | The smoke confirms that an unimplemented revocation endpoint is not accidentally exposed.                                                                                             |
| `oidc-discovery-metadata-consistent`                  | OIDC metadata                 | Metadata drift could advertise insecure client behavior or wrong public edge endpoints.                                                                       | Discovery points to the public edge issuer/endpoints and advertises S256 but not PKCE plain.                                                                                          |
| `oidc-userinfo-missing-token`                         | UserInfo negative             | A caller probes UserInfo without any bearer token.                                                                                                            | Requests without a bearer token return HTTP 401 with `missing_token`.                                                                                                                 |
| `oidc-userinfo-invalid-token`                         | UserInfo negative             | A forged bearer token is used to request profile claims.                                                                                                      | Requests with a forged bearer token return HTTP 401 with `invalid_token`.                                                                                                             |
| `oidc-device-missing-client`                          | Device authorization negative | Device authorization is requested without identifying the client.                                                                                             | A device authorization request without `client_id` returns HTTP 400 with `invalid_request`.                                                                                           |
| `oidc-device-invalid-client`                          | Device authorization negative | An unknown device-flow client tries to create a device code.                                                                                                  | Unknown device-flow clients return HTTP 401 with `invalid_client`.                                                                                                                    |
| `oidc-device-unsupported-client`                      | Device authorization negative | A valid client without the device-code grant tries to use device authorization anyway.                                                                        | Clients without the device-code grant return HTTP 400 with `unauthorized_client`.                                                                                                     |
| `oidc-device-token-authorization-pending`             | Device token negative         | A device polls before the user has approved, trying to obtain a token early.                                                                                  | Polling a fresh device code before user approval returns HTTP 400 with `authorization_pending`.                                                                                       |
| `oidc-device-token-slow-down`                         | Device token negative         | A device polls too quickly to bypass the polling interval or create load.                                                                                     | Polling the same pending code again before the interval returns HTTP 400 with `slow_down`.                                                                                            |
| `oidc-device-token-expired-code`                      | Device token negative         | An expired or invented device code is replayed at the token endpoint.                                                                                         | Unknown or expired device codes return HTTP 400 with `expired_token`.                                                                                                                 |
| `oidc-device-token-client-mismatch-rejected`          | Device token negative         | A device code issued to one client is polled by another valid device client.                                                                                  | A device code issued to one client cannot be polled by another device-code-capable client.                                                                                            |
| `oidc-device-invalid-user-code`                       | Browser device-flow negative  | User-code guessing tries to authorize an attacker's waiting device.                                                                                           | Submitting an invalid user code renders `Invalid or expired user code` and does not authorize the device.                                                                             |
| `oidc-device-unicode-user-code-rejected`              | Browser device-flow negative  | Unicode lookalikes try to bypass visual/code normalization checks.                                                                                            | Unicode lookalike user codes are rejected and do not authorize a device.                                                                                                              |
| `oidc-device-user-code-bruteforce-rejected`           | Browser device-flow negative  | Repeated bogus user-code guesses try to discover an active device code.                                                                                       | Repeated bogus user-code guesses keep failing closed.                                                                                                                                 |
| `oidc-device-token-consent-denied`                    | Device token negative         | A device polls after the browser user denied consent and tries to receive a token anyway.                                                                     | A denied device request later polls as `access_denied`.                                                                                                                               |
| `oidc-device-consent-denied`                          | Browser device-flow negative  | The browser denial path must terminate the device authorization cleanly.                                                                                      | Denying consent for a device request renders a terminal failed authorization page.                                                                                                    |
| `oidc-device-code-login`                              | Browser device flow           | Positive baseline for the normal device authorization flow.                                                                                                   | A valid device authorization can be approved in the browser and exchanged for an access token.                                                                                        |
| `oidc-device-token-reuse-rejected`                    | Device token negative         | A successfully redeemed device code is replayed to obtain a second token.                                                                                     | A successfully redeemed device code is deleted and cannot be reused.                                                                                                                  |
| `oidc-device-required-mfa-registration-authorizes` | Browser device flow MFA | A device client that requires TOTP stops the login with a conflict instead of starting the registration. | The device login registers TOTP in the browser, proves it, returns to the login page and authorizes the device, which then receives a token. |
| `oidc-device-totp-step-up-authorizes` | Browser device flow MFA | A finished factor proof of a device login answers an error instead of authorizing the device. | A later device login proves TOTP and authorizes the device, which then receives a token. |
| `oidc-device-required-mfa-registration-cancel-denies-device` | Device token negative | A device whose user declined the required registration keeps polling until its code expires. | Declining the registration shows the denied device page and the device's next poll answers `access_denied`. |
| `oidc-required-mfa-delayed-response-wrong-password-before-enrollment-rejected` | Browser MFA negative | A known account without enrolled MFA submits a wrong password to a `delayed_response` client that requires MFA. | The login is rejected generically without creating a required-MFA flow, entering registration, or reaching the OIDC callback. |
| `totp-registration`                                   | Browser MFA                   | Positive baseline for required TOTP enrollment through the edge.                                                                                              | Required TOTP registration completes through the edge while state is persisted on the authority.                                                                                      |
| `webauthn-registration`                               | Browser MFA                   | Positive baseline for deterministic WebAuthn enrollment without platform authenticators.                                                                      | WebAuthn registration completes through a CDP virtual authenticator.                                                                                                                  |
| `oidc-heavy-webauthn-registration-both-edges`         | Browser MFA continuity        | A deliberately cookie-heavy OIDC flow starts on edge-a and completes WebAuthn registration on edge-b.                                                         | Registration succeeds without growing the primary cookie with the ceremony reference.                                                                                                |
| `oidc-heavy-webauthn-reference-cookie-bounded`        | Browser cookie boundary       | The heavy OIDC registration pauses before WebAuthn finish and inspects both encrypted cookies.                                                                 | The primary cookie remains present while the dedicated Secure, HttpOnly, SameSite=Lax, Path=/ reference cookie stays below 512 bytes.                                                |
| `recovery-code-generation`                            | Browser MFA                   | Positive baseline for required recovery-code generation and flow resumption.                                                                                  | Required recovery-code registration generates plaintext codes once and resumes the OIDC flow.                                                                                         |
| `mfa-self-service-missing-step-up-rejected`            | Browser MFA self-service      | A first-factor-only session tries to mutate recovery, TOTP, and WebAuthn self-service state.                                                                  | Sensitive self-service mutations render `Recent MFA verification required` before reaching authority-backed mutations.                                                                |
| `mfa-self-service-recovery-regeneration-step-up`       | Browser MFA self-service      | A browser session with fresh MFA step-up regenerates recovery codes through the edge.                                                                          | Recovery-code regeneration succeeds only after fresh MFA assurance and returns one-time plaintext codes.                                                                               |
| `mfa-self-service-totp-delete-step-up`                 | Browser MFA self-service      | A browser session with fresh MFA step-up deletes a TOTP factor through the edge.                                                                               | TOTP deletion succeeds after fresh MFA assurance and redirects back to the 2FA overview.                                                                                              |
| `mfa-self-service-webauthn-delete-step-up`             | Browser MFA self-service      | A browser session with fresh MFA step-up deletes a WebAuthn device through the edge.                                                                           | WebAuthn deletion succeeds after fresh MFA assurance and redirects back to the WebAuthn device list.                                                                                  |
| `master-user-mfa-registration`                        | Browser MFA                   | A dedicated Master-User account enrolls its own MFA factors before impersonation is tested.                                                                    | The Master-User account can register TOTP, WebAuthn, and recovery codes through the edge.                                                                                             |
| `oidc-webauthn-missing-credential`                    | Browser MFA negative          | The browser/account has no matching credential, simulating a missing or removed authenticator.                                                                | WebAuthn login fails on the login page and never reaches the OIDC callback.                                                                                                           |
| `oidc-webauthn-tampered-assertion`                    | Browser MFA negative          | A valid assertion body is modified after signing, simulating payload or signature tampering.                                                                  | The server rejects the assertion with HTTP 400.                                                                                                                                       |
| `oidc-webauthn-wrong-challenge`                       | Browser MFA negative          | A signed assertion for another challenge is replayed into the current login ceremony.                                                                         | The server rejects the assertion with HTTP 400.                                                                                                                                       |
| `oidc-webauthn-wrong-origin`                          | Browser MFA negative          | A phishing-origin assertion claims an origin outside the configured RP origin set.                                                                            | The server rejects the assertion and does not advance the MFA flow.                                                                                                                   |
| `oidc-webauthn-unknown-credential`                    | Browser MFA negative          | An attacker supplies a credential ID that is not registered for the user.                                                                                     | The WebAuthn assertion with an unknown credential ID is rejected.                                                                                                                     |
| `oidc-totp-invalid-code`                              | Browser MFA negative          | TOTP guessing tries to pass MFA with a malformed or wrong OTP.                                                                                                | The user stays on the TOTP verification page and sees `Invalid OTP code`.                                                                                                             |
| `oidc-recovery-invalid-code`                          | Browser MFA negative          | Recovery-code guessing tries to bypass the second factor.                                                                                                     | The user stays on the recovery-code page and sees `Invalid recovery code`.                                                                                                            |
| `oidc-totp-login`                                     | Browser MFA                   | Positive baseline for a registered TOTP factor after enrollment.                                                                                              | A registered TOTP factor can complete an OIDC login.                                                                                                                                  |
| `oidc-delayed-response-totp-login`                    | Browser MFA                   | Positive baseline for TOTP when the client has `delayed_response` enabled.                                                                                    | A correct first factor and registered TOTP factor complete the OIDC flow with `delayed_response` enabled.                                                                             |
| `oidc-delayed-response-totp-wrong-password-rejected`  | Browser MFA negative          | A wrong password is hidden until after TOTP when `delayed_response` is enabled.                                                                                | Completing TOTP after a wrong first factor returns to the login page with a generic authentication error.                                                                              |
| `oidc-recovery-code-login`                            | Browser MFA                   | Positive baseline for a registered recovery-code factor after enrollment.                                                                                     | A generated recovery code can complete an OIDC login for the user.                                                                                                                    |
| `oidc-delayed-response-recovery-invalid-code`         | Browser MFA negative          | Recovery-code guessing is attempted while the client has `delayed_response` enabled.                                                                          | The user stays on the recovery-code page and sees `Invalid recovery code`.                                                                                                            |
| `oidc-delayed-response-recovery-code-login`           | Browser MFA                   | Positive baseline for recovery-code login when the client has `delayed_response` enabled.                                                                     | A correct first factor and generated recovery code complete the OIDC flow with `delayed_response` enabled.                                                                            |
| `oidc-delayed-response-recovery-wrong-password-rejected` | Browser MFA negative       | A wrong password is hidden until after recovery-code MFA when `delayed_response` is enabled.                                                                  | Completing recovery-code MFA after a wrong first factor returns to the login page with a generic authentication error.                                                                 |
| `webauthn-login`                                      | Browser MFA                   | Positive baseline for a registered WebAuthn credential.                                                                                                       | A registered virtual WebAuthn credential can complete an OIDC login.                                                                                                                  |
| `oidc-delayed-response-webauthn-login`                | Browser MFA                   | Positive baseline for WebAuthn when the client has `delayed_response` enabled.                                                                                | A correct first factor and registered WebAuthn credential complete the OIDC flow with `delayed_response` enabled.                                                                     |
| `oidc-required-enrollment-webauthn-login`             | Browser MFA                   | Required enrollment rules list TOTP and recovery codes while WebAuthn remains an explicitly supported level-3 challenge.                                      | WebAuthn satisfies the level-2 step-up without weakening or reinterpreting the required enrollment set.                                                                               |
| `oidc-master-user-totp-login`                         | Browser MFA                   | A Master-User login completes TOTP MFA for a target account.                                                                                                  | The TOTP factor belongs to the Master-User, while the issued ID token contains the target account in `preferred_username`.                                                            |
| `oidc-delayed-response-master-user-totp-login`        | Browser MFA                   | A Master-User TOTP login works when the client has `delayed_response` enabled.                                                                                | The Master-User's TOTP factor completes the flow and the issued ID token contains the target account.                                                                                  |
| `oidc-delayed-response-master-user-totp-wrong-password-rejected` | Browser MFA negative | A wrong Master-User password is hidden until after the Master's TOTP factor when `delayed_response` is enabled.                                                 | Completing TOTP after a wrong Master-User first factor returns to the login page with a generic authentication error.                                                                  |
| `oidc-master-user-recovery-invalid-code`              | Browser MFA negative          | Recovery-code guessing is attempted for a formatted Master-User login.                                                                                        | The Master-User MFA challenge stays on the recovery-code page and rejects the invalid code.                                                                                           |
| `oidc-master-user-recovery-code-login`                | Browser MFA                   | A Master-User login completes recovery-code MFA for a target account.                                                                                         | The recovery code belongs to the Master-User, while the issued ID token contains the target account in `preferred_username`.                                                          |
| `oidc-delayed-response-master-user-recovery-invalid-code` | Browser MFA negative       | Recovery-code guessing is attempted for a formatted Master-User login with `delayed_response` enabled.                                                        | The Master-User MFA challenge stays on the recovery-code page and rejects the invalid code.                                                                                           |
| `oidc-delayed-response-master-user-recovery-code-login` | Browser MFA                 | A Master-User recovery-code login works when the client has `delayed_response` enabled.                                                                       | The Master-User's recovery code completes the flow and the issued ID token contains the target account.                                                                                |
| `oidc-delayed-response-master-user-recovery-wrong-password-rejected` | Browser MFA negative | A wrong Master-User password is hidden until after the Master's recovery code when `delayed_response` is enabled.                                               | Completing recovery-code MFA after a wrong Master-User first factor returns to the login page with a generic authentication error.                                                     |
| `oidc-master-user-without-mfa-login`                  | Browser MFA                   | A Master-User account with no registered factors can still authenticate a target account for clients without mandatory MFA.                                    | The flow completes without an MFA challenge and the issued ID token contains the target account, not the formatted Master-User login string.                                           |
| `oidc-master-user-without-mfa-require-mfa-rejected`   | Browser MFA negative          | A Master-User account with no registered factors attempts a `require_mfa` authorization-code flow.                                                            | The required factors are checked on the master, who has none, and a master-user session cannot enroll one: the login ends with the page "Authentication method unavailable" and no authorization code is issued. |
| `oidc-delayed-response-master-user-without-mfa-require-mfa-rejected` | Browser MFA negative          | A Master-User account with no registered factors attempts a `delayed_response` `require_mfa` authorization-code flow.                                         | The required factors are checked on the master, who has none, and a master-user session cannot enroll one: the login ends with the page "Authentication method unavailable" and no authorization code is issued. |
| `oidc-master-user-webauthn-login`                     | Browser MFA                   | A Master-User login completes WebAuthn MFA for a target account and then exchanges the authorization code.                                                     | The issued ID token contains the target account in `preferred_username`, not the formatted Master-User login string.                                                                  |
| `oidc-delayed-response-master-user-webauthn-login`    | Browser MFA                   | A Master-User WebAuthn login works when the client has `delayed_response` enabled.                                                                            | The WebAuthn factor belongs to the Master-User, while the issued ID token contains the target account.                                                                                 |
| `oidc-master-user-wrong-password-rejected`            | Browser master user negative  | A formatted login is tried with a wrong master password on a client without `delayed_response`.                                                               | The login page shows the generic invalid-login message and no authorization code is issued.                                                                                           |
| `oidc-master-user-own-account-login`                  | Browser master user           | Positive baseline for a master account that signs in as itself.                                                                                               | The plain master login completes the OIDC flow and the ID token names the master account.                                                                                             |
| `oidc-master-user-target-password-rejected`           | Browser master user negative  | A formatted login is tried with the target's own password.                                                                                                    | The login page shows the generic invalid-login message: the target's password never unlocks a formatted login.                                                                        |
| `oidc-master-user-password-on-target-rejected`        | Browser master user negative  | The target's plain login is tried with the master's password.                                                                                                 | The login page shows the generic invalid-login message: the master's password opens only the formatted login.                                                                         |
| `oidc-master-user-master-password-login`              | Browser master user           | A formatted login of a master with its own password completes without MFA on a client that does not require it.                                               | The ID token names the target account, not the formatted login.                                                                                                                       |
| `oidc-master-user-userinfo-target`                    | Browser master user           | A resource server reads the access token of a master-user login.                                                                                              | The userinfo answer names the target account, the same account as the ID token.                                                                                                       |
| `oidc-device-code-master-user-login`                  | Browser device flow           | A formatted master-user login approves a device authorization.                                                                                                | The device token is issued and its userinfo answer names the target account.                                                                                                          |
| `oidc-master-user-target-totp-rejected`               | Browser master user negative  | A formatted login answers the master's TOTP challenge with the target's valid TOTP code.                                                                      | The TOTP page renders again with an invalid-code message: the second factor must belong to the master.                                                                                |
| `oidc-master-user-target-recovery-code-rejected`      | Browser master user negative  | A formatted login answers the master's recovery challenge with a real recovery code of the target.                                                            | The recovery page renders again with an invalid-code message; the target's recovery-code login right after uses the same code, which proves it was real and stayed unused.            |
| `oidc-master-user-target-webauthn-not-offered`        | Browser master user negative  | A formatted login answers the master's WebAuthn challenge with a security key that holds only the target's credential.                                        | The challenge offers only the master's credentials, so the target's key cannot sign, the ceremony fails, and no authorization code is issued.                                         |
| `oidc-passwordless-master-user-refused`               | Browser master user negative  | A formatted name starts a passwordless login, so a security key alone would impersonate the target.                                                           | The start runs as a decoy: the offered credentials match no key of the master or the target, the key never answers, and no code is issued.                                            |
| `mfa-self-service-master-user-login-refused`          | Browser self-service negative | A formatted login with the correct master password opens the self-service portal, for a master with and without factors.                                      | The portal answers with the generic invalid-login message, like a wrong password, and no portal session follows.                                                                      |
| `mfa-self-service-master-user-session-refused`        | Browser self-service negative | The OIDC session of a formatted login opens the portal, where it would see and change the target's factors.                                                   | The portal and its protected routes answer HTTP 403 with the foreign-account page: the session's factors were proven by the master, not by the target.                                |
| `mfa-self-service-master-user-passwordless-refused`   | Browser self-service negative | A formatted name starts a passwordless portal login.                                                                                                          | The start runs as a decoy, the security key never answers, and the portal stays closed.                                                                                               |
| `mfa-self-service-master-user-own-account`            | Browser self-service          | Positive baseline for a master account that manages its own second factors.                                                                                   | The plain master login with its own TOTP code opens the self-service portal.                                                                                                          |
| `oidc-webauthn-replay-assertion`                      | Browser MFA negative          | A previously successful WebAuthn assertion is posted again to replay MFA.                                                                                     | Reposting the assertion is rejected.                                                                                                                                                  |
| `oidc-webauthn-sign-count-rollback`                   | Browser MFA negative          | A stale or cloned authenticator presents an older signature counter than the authority has stored.                                                            | The credential is rejected fail-closed.                                                                                                                                               |
| `oidc-recovery-code-reuse-rejected`                   | Browser MFA negative          | A consumed recovery code is replayed as a second factor.                                                                                                      | A consumed recovery code cannot be used a second time.                                                                                                                                |
| `oidc-master-user-recovery-code-reuse-rejected`       | Browser MFA negative          | A consumed Master-User recovery code is replayed as a second factor for a formatted login.                                                                    | A consumed Master-User recovery code cannot be used a second time.                                                                                                                    |
| `tenant-discovery-issuer-per-host`                    | Browser tenancy               | A tenant view could miss an issuer or key getter and leak default-tenant metadata to a tenant host.                                                            | Discovery on `127.0.0.1` announces the default issuer, discovery on `tenant-b.example.test` the tenant issuer, and both JWKS sets are disjoint.                                       |
| `tenant-webauthn-related-origins`                     | Browser tenancy               | A tenant view could drop its related origins or publish the WebAuthn document for a tenant that lists none.                                                  | `tenant-b.example.test` serves `/.well-known/webauthn` with its relying-party and related origins; the default host answers 404.                                                   |
| `tenant-client-unknown-on-default-host`               | Browser tenancy negative      | A tenant client is used on the default tenant host.                                                                                                           | The authorize endpoint rejects `tenant-b-browser` on the default host with `Invalid client_id`.                                                                                     |
| `tenant-default-client-unknown-on-tenant-host`        | Browser tenancy negative      | A default-tenant client is used on the tenant host.                                                                                                           | The authorize endpoint rejects `split-e2e-browser` on `tenant-b.example.test` with `Invalid client_id`.                                                                              |
| `tenant-authorization-code-issuer`                    | Browser tenancy               | Positive baseline for a code flow on the tenant host through the remote backend with the forwarded tenant.                                                    | The ID token carries the tenant-b issuer and the tenant userinfo endpoint accepts the tenant access token.                                                                           |
| `tenant-token-inactive-on-default-introspection`      | Browser tenancy negative      | A tenant access token is presented to the default tenant.                                                                                                     | Introspection on the default host reports the tenant token as inactive.                                                                                                              |
| `tenant-token-rejected-by-default-userinfo`           | Browser tenancy negative      | A tenant access token is presented to the default tenant userinfo endpoint.                                                                                   | Userinfo on the default host rejects the tenant token with `invalid_token`.                                                                                                          |
| `listener-metrics-internal-only`                      | Listener roles                | Metrics or IdP routes leak onto a listener that does not carry their role.                                                                                    | `edge-a` serves `/metrics` and `/ping` on the internal listener only, answers `/metrics` on the public listener with 404, and serves no IdP routes internally.                       |
| `legacy-edge-tenant-client-unknown`                   | Legacy compatibility          | A configuration without tenants picks up tenant clients from a shared Redis.                                                                                  | `edge-b` rejects `tenant-b-browser` with `Invalid client_id`.                                                                                                                        |
| `legacy-edge-single-listener-unchanged`               | Legacy compatibility          | The listener and tenant changes alter a configuration without `listeners` or `tenants`.                                                                       | `edge-b` keeps metrics on its single listener and serves every host, including `tenant-b.example.test`, with the default issuer.                                                     |
| `idp-lost-login-step-expired` | Browser lost-state negative | A bookmarked or reloaded login step after its login expired restarts a login the application never asked for, or answers a bare status that Safari offers as a download. | Intermediate steps answer HTTP 409 with the localized "Login Expired" page and a portal link, entries restart once with `restart=1`, script requests keep the bare 409. |
| `mfa-self-service-totp-enrollment` | Browser self-service | The portal "Register TOTP" button answers an empty status instead of the setup page. | The portal opens the TOTP setup, enrolls the factor, confirms it once by step-up and lists it with a delete button. |
| `app-password-needs-second-factor` | Browser self-service negative | A user without a second factor creates app passwords, or gets a bare status. | The page explains that a second factor comes first, shows no form, and a direct request creates nothing. |
| `app-password-self-service-create-step-up` | Browser self-service | A session without a recent second factor creates an app password, or the password can be read again. | The form asks for the second factor once, then shows the password one time; the page lists only name, areas and dates. |
| `app-password-login-both-edges` | App password login | An app password works on one edge only, or displaces the main password. | Two app passwords and the main password authenticate on both edges side by side. |
| `app-password-area-restricted` | App password negative | An app password opens services it was not created for. | Both edges refuse it for a protocol outside its areas and accept the main password there. |
| `app-password-browser-login-refused` | App password negative | An app password opens the browser login and with it the second-factor portal. | The login page refuses it like a wrong password. |
| `app-password-self-service-delete` | Browser self-service | A deleted app password keeps working from a cache. | Right after the deletion in the portal of one edge, both edges refuse the password while the others keep working. |
| `app-password-management-api` | Management API | An administrator cannot manage app passwords, or a read scope changes them. | The API of one edge creates, lists without hashes and deletes; the other edge accepts and then refuses the password; the read scope, an unknown account and a full account are refused. |
| `app-password-expires` | App password negative | An app password works after its end of validity. | A password with a short validity authenticates and is refused after it ends. |
| `idp-site-root-opens-portal-login` | Browser entry | The site root of a browser without a session dead-ends, or a monitoring probe opens a session on every request. | A browser at `/` ends on the portal login page after one restart; a probe that is no page navigation gets 302 `/mfa/register/home` without a session cookie. |
| `idp-public-metadata-documents` | Public metadata | Clients cannot discover the authorization server, or metadata of a foreign issuer path is served. | RFC 8414 metadata names the public issuer, a foreign issuer path answers 404, and the IdP OpenAPI document is readable as JSON and YAML. |
| `oidc-required-mfa-registration-cancel-denies-client` | Browser MFA negative | A user who declines a registration the application requires keeps a session, or the application never learns of the refusal. | The cancel link on the registration page returns `access_denied` with the request `state` to the client, and no code is issued. |
| `oidc-required-mfa-registration-cancel-keeps-sign-on` | Browser MFA negative | Declining one application's required registration signs the user out of the applications they already use. | After the refusal, the application the user signed in to first still gets a code with `prompt=none`. |
| `saml-metadata-published` | SAML | Service providers cannot read the IdP metadata. | `/saml/metadata` answers the IdP `EntityDescriptor`. |
| `saml-slo-post-malformed-request-rejected` | SAML negative | A malformed logout request by HTTP-POST binding is processed. | A malformed `SAMLRequest` posted to `/saml/slo` is rejected with HTTP 400. |
| `mfa-self-service-webauthn-device-rename-step-up` | Browser self-service | Renaming a security key skips the step-up, or the name is lost on the way through it. | A session without portal assurance renames a key through the portal form, proves the key once, and the step-up continuation applies the submitted name. |
| `browser-page-answers-are-html-pages` | Suite-wide guard | Any scenario gets a bare, empty or non-HTML answer to a page navigation, which one browser renders blank and another downloads. | Every IdP page navigation of every scenario that is not a redirect answers `text/html` with content, and no navigation becomes a download. |
| `idp-route-coverage-complete` | Suite-wide guard | A router route no scenario ever reaches breaks unnoticed. | Every route of `route-inventory.json` without an `exempt` reason was reached by a browser or Node-side request; SAML routes count only when the SAML SP runs. |
| `multi-edge-oidc-continuity`                          | Browser continuity            | Positive baseline that shared edge state supports failover/continuation across edges.                                                                         | A flow started on `edge-a` can complete on `edge-b` through shared edge state.                                                                                                        |
| `multi-edge-webauthn-continuity`                      | Browser continuity            | Positive baseline that WebAuthn challenge state survives edge switching.                                                                                      | A WebAuthn MFA flow can start on `edge-a`, continue on `edge-b`, and still complete.                                                                                                  |
| `oidc-heavy-webauthn-login-both-edges`                | Browser continuity            | A deliberately cookie-heavy OIDC login starts on edge-a and completes its WebAuthn ceremony on edge-b.                                                        | The OIDC callback succeeds while both edges consume the dedicated ceremony-reference cookie contract.                                                                                |
| `authority-webauthn-sign-count`                       | Authority gRPC post-check     | Persistence drift would leave the authority unaware of browser-side authenticator use.                                                                        | The authority observes a WebAuthn sign-count increment after the browser login.                                                                                                       |
| `saml-sso-login`                                      | Browser SAML                  | Positive baseline for the local SAML SP and edge IdP integration.                                                                                             | The default Compose `saml-sp` can complete SAML SSO through the edge and receive a successful assertion.                                                                               |
| `saml-sp-initiated-slo`                               | Browser SAML                  | Positive baseline for SP-initiated logout and IdP SLO response handling.                                                                                      | A logged-in SAML SP session can initiate logout, receive the IdP LogoutResponse, and return to the SP login page.                                                                     |
| `saml-master-user-login`                              | Browser SAML                  | A formatted master-user login completes SAML SSO.                                                                                                             | The service provider receives an assertion whose `uid` attribute is the target account.                                                                                               |
| `saml-master-user-wrong-password-rejected`            | Browser SAML negative         | A formatted SAML login is tried with a wrong master password.                                                                                                 | The IdP login page shows the generic invalid-login message and the service provider is never reached.                                                                                 |
| `saml-sso-malformed-request-rejected`                 | SAML SSO negative             | A malformed `SAMLRequest` tries to enter the SSO parser without a valid AuthnRequest.                                                                         | The edge rejects the malformed SSO request with HTTP 400.                                                                                                                             |
| `saml-slo-missing-payload-rejected`                   | SAML SLO negative             | An attacker probes `/saml/slo` without either `SAMLRequest` or `SAMLResponse`.                                                                                | Protocol admission rejects the malformed payload with HTTP 400 before canonical state handling.                                                                                      |
| `saml-slo-ambiguous-payload-rejected`                 | SAML SLO negative             | Payload parameter pollution sends both `SAMLRequest` and `SAMLResponse` in one SLO message.                                                                  | Protocol admission rejects the ambiguous payload with HTTP 400 before canonical state handling.                                                                                      |
| `saml-slo-duplicate-request-rejected`                 | SAML SLO negative             | Duplicate `SAMLRequest` parameters attempt to exploit parser disagreement.                                                                                    | Protocol admission rejects the duplicated parameter with HTTP 400 before canonical state handling.                                                                                   |
| `saml-slo-negative-fixtures`                          | Go handler guardrail          | Deeper SAML logout attacks cover replayed request IDs, RelayState tampering, unsigned-message downgrade, and SHA-1 signature downgrade.                      | Handler tests reject replayed logout request IDs, tampered RelayState signatures, unsigned requests when signatures are required, and SHA-1 signatures.                               |
| `managed-client-login-across-edges` | Managed clients | A confidential client is created through the client API of edge-a and used on edge-b at once. | edge-b serves the client at the revision of its creation (`min_revision`), shows its name on the consent page, and completes an authorization-code login with the generated secret. The client names `client_secret_basic`, so its secret in the form is refused with 401. |
| `managed-client-introspection-by-switch` | Managed clients | The access token of that login is introspected on both edges by `split-e2e-managed-rs`, whose `token_introspection` block has `managed_clients: true`, and by `split-e2e-browser`, which has no such block. | The resource server with the switch gets `active: true` with the user; the file client without it gets `active: false`. After the client is deleted, the resource server gets `active: false` too (asserted with `managed-client-delete-revokes-tokens`). |
| `managed-client-stale-revision-refused` | Managed clients negative | A replace names a revision that another write has passed, or none. | The stale replace answers 412 `revision-mismatch`, the unconditional one 428. |
| `managed-client-file-collision-refused` | Managed clients negative | A create names the identifier of a client of the configuration file. | The API answers 409 `client-owned`; the file client stays as it is. |
| `managed-client-bounds-enforced` | Managed clients negative | A create asks for a redirect URI outside the allowed patterns and a grant the provider does not support; another asks for `offline_access` without the refresh grant. | The API answers 422 with the two fields and repeats no value of the request; the second create is refused for its scope. |
| `managed-client-unknown-in-other-tenant` | Tenancy | The managed client of the default tenant is used on the host of `tenant-b`. | The authorization endpoint of `tenant-b` answers `Invalid client_id`. |
| `managed-client-api-scoped-to-tenant` | Tenancy | The client API is asked for the clients of `tenant-b`, for the managed client of the default tenant in `tenant-b`, and for an unknown tenant. | `tenant-b` lists its own file client by identifier and owner only; the client of the default tenant answers 404 `client-not-found` there; the unknown tenant answers 404 `managed-clients-disabled`. |
| `managed-client-secrets-authenticate` | Managed clients | A secret is supplied at creation, generated by a rotation, and set by the operator, through either edge. | After each change only the newest secret authenticates on both edges; a short secret is refused with 422. |
| `managed-client-unlisted-grant-refused` | Managed clients negative | A managed client without the client credentials grant authenticates and asks for it. | The token endpoint answers `unauthorized_client` and issues no token. |
| `managed-client-scope-authority` | Managed clients negative | A writer that holds `nauthilus:config_write` alone creates a service client with `nauthilus:config_read`. | The API answers 403 `forbidden-client` with the place of the scope and repeats no value of the request. |
| `managed-client-service-token` | Managed clients | A writer that holds both scopes creates the service client on edge-a; the client fetches a JWT service token from edge-b and lists the clients on both edges. | The token names the client in `client_id`; both edges accept it for the read scope. |
| `managed-client-service-token-either-method` | Managed clients | The service client names no `token_endpoint_auth_method`; it fetches a second token from edge-a with `client_id` and `client_secret` in the form instead of HTTP Basic. | A client without a method signs in over Basic or the form, like a client of the file. |
| `managed-client-key-service-token` | Managed clients | The same writer creates a service client with `private_key_jwt` and an Ed25519 key and no secret on edge-a. | edge-b issues a service token for a signed assertion, and edge-a accepts it at the management API. |
| `managed-client-service-token-ends-with-client` | Managed clients negative | The service client is deleted. | Both edges refuse its service token with 401 once they applied the delete. |
| `managed-client-device-authorization` | Managed clients | A managed client of the device and refresh grants without a redirect URI starts a device authorization with `offline_access`; the user authorizes it in the browser. | The client polls an access, ID and refresh token issued to it, and edge-b redeems the refresh token. |
| `managed-client-native-loopback-login` | Managed clients | A public client with a redirect to plain HTTP on `127.0.0.1` is created on edge-a and logs in through edge-b with PKCE. | The browser follows the redirect of the consent form to the loopback listener, and the code is exchanged without a secret. |
| `managed-client-private-key-jwt-login` | Managed clients | A client with `token_endpoint_auth_method: private_key_jwt` and an inline Ed25519 public key is created on edge-a and logs in through edge-b with PKCE; the code is redeemed with a signed assertion. | A key field that also holds the private key is refused with 422. The client gets no secret and the secret operation answers 422. The token endpoint refuses an assertion of another key, a request without an assertion and a guessed secret, accepts the assertion of the registered key once, and refuses the same assertion again on the other edge. |
| `managed-client-key-ends-with-client` | Managed clients negative | The key based client is deleted and signs a new assertion. | Both edges drop the client at the revision of the delete; the token endpoint answers 401 `invalid_client`. |
| `managed-client-form-action-follows-store` | Managed clients | The `form-action` directive of the login page of edge-b is read before the native client exists, while it exists, and after its deletion. | The loopback source appears with the client and disappears with it. |
| `managed-client-delete-revokes-tokens` | Managed clients | The client of the login is deleted on edge-a. | Both edges refuse its access token at the userinfo endpoint and its refresh token at the token endpoint, and start no login for it. |
| `managed-client-identifier-kept-after-delete` | Managed clients negative | A create names the identifier of the client that was just deleted. | The API answers 409 `client-deleted` and names the time the identifier is free. |
| `managed-client-rollback-keeps-secret` | Owner Python client | The history of the client of the round trip is read after create, replace and rotate, and the client is rolled back to its first version. | The history names the three writes with what each did to the secret and carries neither secret nor digest; after the rollback the client has its first name, the rotated secret still signs in on both edges, and the history ends with the rollback. |
| `managed-client-python-round-trip` | Owner Python client | One client is created, replaced, rotated and deleted with `nauthilus-admin.py oidc clients` against edge-a. | Every step succeeds and shows on both edges; a supplied secret is never printed; a delete at a stale revision is refused and names `revision-mismatch`. |
| `managed-service-provider-python-round-trip` | Owner Python client | One SAML service provider below the synthetic SP is created, replaced, rolled back, exported, imported unchanged and deleted with `nauthilus-admin.py saml service-providers` against edge-a. | Both edges answer an unsigned AuthnRequest of its entity ID with 400 before the create, with 302 to the login while it exists, and with 400 after the delete; the entity ID of the service provider of the file is refused with `service-provider-owned`, and the deleted one is named `service-provider-not-found`. |
| `managed-list-reference-status` | Configuration status | The relay domains of both edges reference `@list.e2e_hosted_domains`; the check creates that list with `nauthilus-admin.py lists create` against edge-a. | Before the create, `GET /api/v1/config/status` of each edge names the reference under `managed_lists.missing_references` with its path and list; after it, each edge reports no missing reference. |
| `secret-references-counted-by-origin` | Secret references | The plugin reload instance reads its Redis secrets and its backchannel Basic passwords through `${file:...}` in strict mode. | `GET /api/v1/config/status` reports `secrets` with strict on, every secret counted as a file reference and no inline path. |
| `secret-reference-unresolvable-fails-validate` | Secret references negative | A document references a secret file that does not exist. | `config validate` ends with exit status 7 (`rejected`); the error says the file does not exist and repeats neither the file path nor its directory. |
| `secret-strict-mode-refuses-inline` | Secret references negative | A document writes the reader password inline although strict mode is on. | `config validate` ends with exit status 7 and names `runtime.secrets.strict`; the error does not repeat the password. |
| `secret-rotation-refused-until-restart` | Secret references | The secret file of the reader password changes on disk while the instance runs. | `config validate` and `config reload` end with exit status 6 (`restart_required`) and name the backchannel route class; the running instance still answers the old password with 200 and the new one with 401. |
| `secret-rotation-applies-after-restart` | Secret references | The instance restarts after the rotation. | The status answers the new reader password with 200 and the old one with 401. The check starts from freshly written secret files and a restart; an EXIT trap restores the old password with another restart, also when a check of the rotation fails. |
| `vault-reference-resolved-at-start` | Vault secret references | The plugin reload instance restarts with an include that configures the Vault provider against the OpenBao dev server (AppRole, secret ID from a file) and protects `/metrics` with a password from a KV v2 secret. | `/metrics` answers the password from OpenBao with 200 and another one with 401; the status counts one Vault reference and the secret ID as a file reference in strict mode. |
| `vault-token-revoked-after-load` | Vault secret references | OpenBao counts its tokens before and after the start. | The count is unchanged: the load revoked the token of its login. |
| `vault-reference-refused-for-bootstrap` | Vault secret references negative | A candidate reads the backchannel reader password from OpenBao. | `config validate` ends with exit status 7 and names the bootstrap rule; the error repeats neither the Vault path nor a secret. |
| `vault-login-refused-fails-validate` | Vault secret references negative | The secret ID file holds a value OpenBao does not accept. | `config validate` ends with exit status 7 and says that the server refused the login, without the secret ID, the path or the address. An EXIT trap removes the include and restarts the instance, also when a check fails. |
| `managed-list-python-round-trip` | Owner Python client | One network list is created, extended with `lists add`, shortened with `lists remove`, rolled back, exported, imported unchanged and deleted against edge-a. | `lists add` skips an element the list holds; the history names one create and two replaces; the rollback restores the first elements; the deleted list is named `list-not-found`. |
| `managed-client-reaches-authority` | Edge and authority | The authority log is read after the managed client login of the browser part. | The authority decided that login with the identifier of the managed client, which the edge resolved from its copy of the store. |
| `managed-client-outage-keeps-serving-clients` | Managed store outage | etcd is paused while a managed client exists. | On both edges its secret authenticates and an authorization request starts a login. |
| `managed-client-outage-refuses-writes` | Managed store outage | A client is created through the client API while etcd is paused. | Both edges answer 503 `store-unavailable`; a read answers 200. |
| `managed-store-edges-synchronized`                    | Managed store                 | Both edges start with `storage.etcd` and must hold a complete copy before they serve.                                                                        | Both edges report `managed_store_synchronized 1`, `managed_store_connected 1`, and no refused record.                                                                                 |
| `managed-store-network-separation`                    | Compose topology              | Lateral movement from the authority side or from another edge-side service into the managed store is attempted.                                              | Neither `authority-redis` nor `edge-redis` can open a connection to `edge-etcd`; a probe of their own port shows that the tool works.                                                 |
| `managed-store-invalid-record-reported`               | Managed store negative        | A record that no instance accepts is written past the management API with `etcdctl`.                                                                         | Both edges count it as refused and answer 404 for it in the client API; the status of edge-a names its location and reason.                                                                         |
| `managed-store-reasons-need-write-scope`              | Managed store negative        | A caller with `nauthilus:config_read` only asks for the status while a record is refused.                                                                    | The answer carries the count and neither the refused records nor the last error.                                                                                                      |
| `managed-store-outage-keeps-serving`                  | Managed store outage          | etcd is paused: it keeps its connections open and answers nothing.                                                                                           | Both edges turn `managed_store_connected` to `0`, keep their copy and keep serving discovery; Prometheus shows the age of the copy on both.                                           |
| `managed-store-start-gate`                            | Managed store outage          | edge-b is restarted while etcd does not answer.                                                                                                              | edge-b opens no listener and ends with an error that names the managed resource store.                                                                                                |
| `managed-store-follows-after-outage`                  | Managed store outage          | etcd returns and a record is written and removed again.                                                                                                      | edge-b starts, and both edges report the record and its removal.                                                                                                                      |
| `managed-client-export-carries-digests` | Owner Python client | Every managed client is exported with `nauthilus-admin.py oidc clients export --file`; a caller with the read scope asks for the export. | The document is readable by its owner only and names the client with the digest of its secret and no secret; the read scope gets 403. |
| `managed-client-import-restores-after-reset` | Managed store loss | Every record of the store is removed with `etcdctl`, then the document is imported, first as a dry run. | Both edges refuse the secret after the loss; the dry run announces the client and stores nothing; after the import both edges accept the unchanged secret and the history of the client holds the import alone, not what the reset left behind; a second import writes nothing and a new export equals the document. |
| `managed-client-import-prune-reconciles` | Owner Python client | A document without the client is imported without and with `--prune`; then the first document is imported again. | Without `--prune` the client stays; with it the client is deleted on both edges; the import over the deleted identifier exits with status 9 and names the client and the time its identifier is free. |

## SAML

The default Compose stack starts `saml-sp`, a local `contrib/saml2testclient` service on `https://localhost:39095`. The browser smoke uses that SP by default, completes SAML SSO, performs SP-initiated SLO, and then probes live SAML SSO/SLO negative cases.

To run the browser smoke against a different compatible test SP, provide its login URL:

```sh
NAUTHILUS_E2E_SAML_URL=https://your-test-sp.example/login \
  contrib/identity-proxy-e2e/scripts/run.sh browser
```

Set `NAUTHILUS_E2E_SAML_URL` to an empty string only when you intentionally want to suppress the SAML branch.

The browser smoke covers live malformed SSO and SLO payload-shape attacks. The Go handler guardrails still cover deeper SLO protocol and signature cases, including replayed logout request IDs, tampered RelayState signatures, unsigned logout requests when signatures are required, and SHA-1 signature rejection.

## Environment Variables

| Variable                             | Default                            | Description                                                                    |
|--------------------------------------|------------------------------------|--------------------------------------------------------------------------------|
| `NAUTHILUS_E2E_IMAGE`                | `nauthilus:identity-proxy-e2e`     | Image used by Docker Compose.                                                  |
| `NAUTHILUS_E2E_REDIS_IMAGE`          | `redis:7-alpine`                   | Redis image used by Docker Compose.                                            |
| `NAUTHILUS_E2E_PROMETHEUS_IMAGE`     | `prom/prometheus:v3.5.0`           | Prometheus image used by Docker Compose.                                       |
| `NAUTHILUS_E2E_ETCD_IMAGE`           | `gcr.io/etcd-development/etcd:v3.7.4` | etcd image of the managed resource store.                                   |
| `NAUTHILUS_E2E_SKIP_BUILD`           | unset                              | Set to `1` to reuse the configured Nauthilus image.                            |
| `NAUTHILUS_E2E_FORCE`                | unset                              | Set to `1` to regenerate `.work/` certificates and keys.                       |
| `NAUTHILUS_E2E_EDGE_A`               | `https://split.example.test:38080` | Public browser URL for `edge-a`.                                               |
| `NAUTHILUS_E2E_EDGE_B`               | `https://split.example.test:38082` | Public browser URL for `edge-b`.                                               |
| `NAUTHILUS_E2E_EDGE_A_API`           | `https://127.0.0.1:38080`          | Host API URL for token/device endpoints when browser DNS names are not needed. |
| `NAUTHILUS_E2E_EDGE_A_INTERNAL`      | `http://127.0.0.1:38084`           | Internal metrics and health listener of `edge-a`.                              |
| `NAUTHILUS_E2E_TENANT_B`             | `https://tenant-b.example.test:38080` | Public browser URL of the named tenant `tenant-b` on `edge-a`.              |
| `NAUTHILUS_E2E_CALLBACK_BIND_HOST`   | `127.0.0.1`                        | Local bind address for the OIDC callback server used by the browser smoke.     |
| `NAUTHILUS_E2E_CALLBACK_PUBLIC_HOST` | `split.example.test`               | Hostname used in the OIDC redirect URI.                                        |
| `NAUTHILUS_E2E_CALLBACK_PORT`        | `39094`                            | Local callback HTTPS port.                                                     |
| `NAUTHILUS_E2E_CALLBACK_TIMEOUT_MS`  | `90000`                            | Browser callback timeout.                                                      |
| `NAUTHILUS_E2E_CALLBACK_CERT`        | `.work/certs/edge-http.crt`        | Callback server certificate.                                                   |
| `NAUTHILUS_E2E_CALLBACK_KEY`         | `.work/certs/edge-http.key`        | Callback server private key.                                                   |
| `NAUTHILUS_E2E_USERNAME`             | `split-user@example.test`          | Base test username.                                                            |
| `NAUTHILUS_E2E_PASSWORD`             | `split-password`                   | Test password used by the authority test backend.                              |
| `NAUTHILUS_E2E_STRICT_TLS`           | unset                              | Set to `1` to keep Node TLS verification enabled.                              |
| `NAUTHILUS_E2E_HEADED`               | unset                              | Set to `1` to run Chromium with a visible window.                              |
| `NAUTHILUS_E2E_TRACE`                | unset                              | Set to `1` for extra browser smoke trace output.                               |
| `NAUTHILUS_E2E_PGO`                  | unset                              | Set to `1` to run the PGO authentication workload and merge its CPU profiles.  |
| `NAUTHILUS_E2E_PGO_SECONDS`          | `30`                               | CPU profile duration per Nauthilus instance.                                   |
| `NAUTHILUS_E2E_PGO_MIN_SAMPLES`      | `1000`                             | Minimum CPU samples a PGO candidate must carry.                                |
| `NAUTHILUS_E2E_SAML_URL`             | `https://localhost:39095/saml/login` | SAML SP login URL; set to an empty string to intentionally skip SAML.        |

## Generated Material And Secrets

`scripts/prepare-materials.sh` writes generated local-only material to `contrib/identity-proxy-e2e/.work/`:

- local CA certificate and key;
- authority gRPC server certificate;
- edge HTTPS certificate for `split.example.test` and `tenant-b.example.test`;
- edge mTLS client certificate;
- authority OIDC signing key;
- edge OIDC signing keys of the default tenant and of `tenant-b`;
- edge service-principal private/public key pair.

`.work/` is ignored and should not be committed. The checked-in config files contain demo-only local secrets for repeatability; do not reuse them in a real deployment.

## Production Notes

This stack is a smoke profile, not a production deployment template. For production, replace all demo secrets, certificates, issuer values, token lifetimes, Redis credentials, network policies, and backend definitions. Keep the same security shape:

- edge IdP state belongs to edge Redis;
- authority backend state belongs to authority Redis;
- edge-to-authority traffic uses mTLS and authenticated caller tokens;
- remote backend operations are explicitly scoped;
- backend references are opaque authority-owned handles;
- public browser traffic terminates only on the intended edge endpoints.

## Troubleshooting

Docker access errors usually mean the local sandbox or user session cannot reach the Docker socket. Run the same command in a Docker-capable shell.

If Playwright is missing, install local dependencies:

```sh
npm --prefix contrib/identity-proxy-e2e install
npx --prefix contrib/identity-proxy-e2e playwright install chromium
```

`prepare` also regenerates cached material that lacks a current key file or the `tenant-b.example.test` SAN. If the
stack reused stale key material anyway, regenerate it:

```sh
NAUTHILUS_E2E_FORCE=1 contrib/identity-proxy-e2e/scripts/run.sh prepare
```

If a previous run left containers behind, reset the stack:

```sh
contrib/identity-proxy-e2e/scripts/run.sh down
contrib/identity-proxy-e2e/scripts/run.sh up
```

If local Go tests fail with a listener permission error such as `bind: operation not permitted`, rerun in an environment that allows local `httptest` listeners. This is an environment restriction, not an expected E2E profile failure.
