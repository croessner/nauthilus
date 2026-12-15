# Managed OIDC Clients

A managed OIDC client is a client that is created and changed through the management API while Nauthilus runs,
instead of in the configuration file. It lives in the [managed resource store](managed_resource_store.md). This
page describes what such a client may be, how it is written, and what happens to its tokens when it goes away.

Managed clients are opt-in. An instance without `identity.oidc.managed_clients.enabled` has none, its routes of
the client API answer `404`, and nothing on this page affects it.

## What a managed client is

Nauthilus knows three owners of a client. An identifier belongs to exactly one of them, in this order:

| Owner | Where it lives | Who writes it |
|---|---|---|
| File | `identity.oidc.clients` | the operator, in the configuration document |
| Managed | managed resource store | a caller of the management API with `nauthilus:config_write` |
| Dynamic | Redis | a native application through dynamic client registration |

A managed client is a restricted client. It is meant for applications that users log in to, which an operator or
an automation adds without a restart. It can never become a service caller:

- Its grant types are `authorization_code` and `refresh_token`. The token endpoint refuses every other grant
  for it with `unauthorized_client`. The `client_credentials` grant is not available, so a managed client never
  holds a token for the management API, the support API or an authority. The scope `offline_access` needs the
  grant `refresh_token`: a client without that grant gets no refresh token.
- A resource server sees its user tokens only if the operator said so in the file: `token_introspection.clients`
  of a file client names file clients only, and `token_introspection.managed_clients: true` on the client of
  the resource server admits every managed client of the tenant, for introspection and for the resources that
  resource server owns. The API cannot grant this, and it cannot be granted for a single managed client.
- It may not ask for a scope of Nauthilus itself (`nauthilus:...`).
- It authenticates with a secret (`client_secret_basic` or `client_secret_post`), with an assertion it signs
  with its private key (`private_key_jwt`), or not at all (`none`) as a public client. A client without a
  secret, public or key based, must use PKCE.
- A `private_key_jwt` client stores one public key inline in `client_public_key`: an RSA key of 2048 to 8192
  bits with the public exponent 65537 (`RS256`, the default of `client_public_key_algorithm`) or an Ed25519
  key (`EdDSA`). The field takes exactly one PEM block of type `PUBLIC KEY`, at most 8192 bytes, and nothing
  else: no text around it, no PEM headers, no certificate and no second block. Every read returns the field,
  so a file that also holds the private key is refused instead of stored. A managed client names no key file
  of the server and no JWKS URI. A replace with another key changes the key; the previous one stops working
  on every instance as soon as the change arrives there.
- It brings no claim mappings. Every managed client gets the mappings of `identity.oidc.managed_clients`,
  because a mapping releases backend attributes.
- It has no `skip_consent`: a user is asked before a managed client receives data.
- A client of the configuration file always wins. An identifier that the file holds cannot be created through the
  API, and a managed record that a later file client shadows is refused on every instance. Deleting such a
  record leaves a tombstone like every delete.

## Configuration

```yaml
storage:
  etcd:
    endpoints: ["etcd-0:2379", "etcd-1:2379", "etcd-2:2379"]

identity:
  oidc:
    managed_clients:
      enabled: true
      allowed_redirect_uris:
        - "https://*.apps.example.com/callback"
        - "http://127.0.0.1:*/callback"
      allowed_scopes: [openid, profile, email, offline_access]
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Switches managed clients on. Needs `identity.oidc.enabled` and `storage.etcd.endpoints`. |
| `allowed_redirect_uris` | none, required | Patterns a redirect URI has to lie within. |
| `allowed_post_logout_redirect_uris` | `allowed_redirect_uris` | Patterns for post-logout redirect URIs and front-channel logout URIs. |
| `allowed_backchannel_logout_uris` | none | Patterns for back-channel logout URIs. Without it no managed client may carry one, because such a URI makes the server send requests. |
| `allowed_scopes` | every supported scope except `nauthilus:...` | Scopes a managed client may ask for. |
| `allowed_grant_types` | `authorization_code`, `refresh_token` | May only narrow the two. Without `refresh_token` no managed client may ask for `offline_access`. |
| `id_token_claims`, `access_token_claims` | none | Claim mappings of every managed client. |
| `maximum_access_token_lifetime` | `1h` | Upper bound of the access token lifetime of a managed client. |
| `maximum_refresh_token_lifetime` | `720h` | Upper bound of its refresh token lifetime. |
| `deletion_grace_period` | `15m` | How long the identifier of a deleted client stays unusable. At least `11m`. |

The section belongs to the identity section that all tenants share. Every tenant with OIDC enabled inherits the
switch and the bounds, like the supported scopes and the token settings; a tenant cannot set bounds of its own.
The clients themselves belong to one tenant each: a client of one tenant is unknown in every other, and its
identifier is free there.

A pattern is `scheme://host[:port]/path` or `scheme:/path`. The scheme is literal. The host is literal or starts
with `*.`, which admits every host below the rest and not the rest itself. The port is literal, absent, or `*`.
The path is literal or ends with `/*`. A pattern is compared part by part, so a wildcard never reaches across a
part: `https://*.example.com/cb` does not admit `https://evil.test/x.example.com/cb`.

- What stands for `*.` is made of host labels: letters, digits and inner hyphens, separated by single dots.
  A pattern that could admit nothing, such as `https://example.com//*`, is refused when the configuration is
  loaded.
- A path below `/*` is made of plain segments of letters, digits and `._~-`. Empty segments, segments of dots,
  percent-encoding and path parameters are refused there, because a receiver may read them as another path.
  A redirect URI that needs such a path gets a literal pattern.
- The query of a redirect URI is not compared. A fragment and a user are never admitted.
- `http` is admitted for loopback hosts only, whatever a pattern says. A native application that registers a
  loopback redirect may use any port at run time, as RFC 8252 asks for; a pattern such as
  `http://127.0.0.1:*/callback` says so openly.

The bounds are owned by the file on purpose: a credential that may write clients must not be able to widen them.
They are restart-bound like the rest of the identity section.

**Instances that share a store must share the bounds.** Every instance checks a record against its own bounds,
at the write and again whenever it reads the store. A record that one instance accepts and another refuses is
served by the first and reported as a refused record by the second. Roll out a change of the bounds to all
instances before clients are written that need it.

**Instances with managed clients accept a user token only of a client they can resolve.** This is how a
deleted client loses its tokens (see below). An access token that a user obtained through a file client is
therefore refused on an instance that does not hold that client in its own configuration. Instances that share
Redis must carry the same file clients, which a rolling change of the client list already needs for every other
endpoint. Service tokens of the `client_credentials` grant are outside the rule: only a file client can hold
one.

## Client API

The routes live under `/api/v1/identity/oidc/clients` and are described in `server/openapi/openapi.yaml`. Reads
need `nauthilus:config_read` or `nauthilus:config_write`, writes need `nauthilus:config_write`;
`nauthilus:admin` includes both. `?tenant=<name>` selects a tenant; without it the default tenant is meant, and
a listener that is pinned to a tenant ignores the parameter.

| Method and path | Purpose |
|---|---|
| `GET /` | List the clients of both owners in pages (`after`, `limit`, `source`). |
| `POST /` | Create a managed client. `201` with `Location` and `ETag`. |
| `GET /{client_id}` | Read one client. |
| `PUT /{client_id}` | Replace the settings of a managed client. Needs `If-Match`. |
| `DELETE /{client_id}` | Delete a managed client. Needs `If-Match`. |
| `POST /{client_id}/secret` | Give a client that signs in with a secret a new one: generated, or supplied in the body. |

- **No configuration content.** A client of the file is listed and read with its identifier and its owner only.
  The API never returns a secret or a digest of one, of any owner.
- **Revisions.** The `ETag` of a managed client is its revision in the store. `PUT` and `DELETE` need
  `If-Match` with that tag, or `*` for an unconditional write; without the header the answer is `428`, with a
  tag that is no longer current `412`. A write therefore never overwrites a change its caller has not seen.
  The secret route takes `If-Match` and does not need it: of two rotations at the same time both succeed, and
  the secret of the later one is the one that works. Send the tag where two writers may rotate one client.
- **Read your write.** Every write returns the revision of the store after it. A read with
  `?min_revision=<n>` on another instance waits up to two seconds until that instance has applied the revision
  and answers `412` with `Retry-After` otherwise.
- **Dry run.** `?dry_run=true` runs every check of a create, replace or delete and changes nothing.
- **Secrets.** A client that signs in with a secret and is created without `client_secret` gets a generated
  secret, which the answer carries once. A supplied secret has at least 32 characters. Nauthilus stores the
  SHA-256 digest of a secret, never the secret. A replace keeps the secret; only the secret route changes it.
  A `private_key_jwt` client and a public client hold no secret: a supplied one is refused, and so is the
  secret route. A replace that moves a client from a key to a secret generates a secret and returns it once; a
  replace that moves it to a key drops the secret.
- **Public keys.** `client_public_key` is not secret and is part of what a read returns. It travels through
  create and replace like every other setting.
- **Problems.** An error is an RFC 9457 problem document (`application/problem+json`) whose `type` is
  `urn:nauthilus:problem:<name>`. A refused client names the fields it breaks under `errors`. A problem names
  fields and rules and never repeats a value of the request, which may be a secret.

| Problem | Status | Meaning |
|---|---|---|
| `managed-clients-disabled` | 404 | Managed clients are off, the tenant is unknown or has OIDC off, or the instance has no store. |
| `client-not-found` | 404 | No client with this identifier. |
| `invalid-client` | 422 | The settings break a rule or a bound; see `errors`. |
| `client-owned` | 409 | The identifier belongs to a client of the configuration file. |
| `client-exists` | 409 | A managed client with this identifier exists. |
| `client-deleted` | 409 | The identifier was deleted and is not free before `free_at`. |
| `revision-required` | 428 | The write needs `If-Match`. |
| `revision-mismatch` | 412 | The client changed since the revision of `If-Match`. |
| `revision-not-applied` | 412 | The instance has not applied `min_revision` yet. |
| `store-unavailable` | 503 | etcd did not answer in time. The write is usually not applied, but an answer that got lost after the commit looks the same: read the client before repeating a write that is not conditional. |

The operator client `contrib/client/nauthilus-admin.py` covers the API with `oidc clients list | show | create |
replace | delete` and `oidc clients secret rotate | set`; `--public-key-file` on create and replace reads the
public key of a `private_key_jwt` client from a PEM file. See its README.

## Deleting a client

A delete ends the client at once on the instance that handled it, and on every other instance as soon as its
watch delivers the change, usually within a second.

Nauthilus does not search Redis for what the client was given. It applies a rule when a token or a consent is
presented instead: **what was issued to a managed client is accepted only while that very client resolves.**

- The record of a client carries the time of its creation. A JWT access token (`iat`), an opaque access token, a
  refresh token, an authorization code and a consent page that is still open (each with the time of the
  authorization it goes back to), a remembered consent and the token hint of a logout are refused when their
  client no longer resolves, or when they are older than the client that resolves under the identifier now.
- A browser session remembers when it signed in to a client. Its logout calls the front-channel and
  back-channel logout addresses of a managed client only if the session used that very client, so a successor
  learns nothing of a user who never signed in to it.
- A delete leaves a tombstone that keeps the identifier unusable for `deletion_grace_period`. In that time a
  create answers `client-deleted`. The period outlasts an authorization code and the tolerated clock
  difference, so what the deleted client was given last has expired before a successor can exist.
- After the period the tombstone is removed and the identifier is free. A new client under it starts with a new
  creation time, so nothing of its predecessor passes to it. One minute of clock difference between instances
  is tolerated.
- What the deleted client left in Redis expires by its own lifetime.

Consequences:

- Replacing the settings of a client keeps its tokens. Deleting and creating it again does not.
- An instance that is cut off from etcd keeps serving a client that was deleted elsewhere until it reaches the
  store again; `managed_store_age_seconds` shows this window. While it lasts, that instance still issues tokens
  for the deleted client. If the window is longer than `deletion_grace_period` and a new client was created
  under the identifier meanwhile, the other instances take those tokens for tokens of the new client. Do not
  reuse the identifier of a deleted client while an instance is cut off, or choose a grace period that covers
  the outage you plan for.
- A client that moves from the configuration file into the store counts as a new client: what was issued
  before its creation is refused. A file client carries no creation time, so an identifier that the file takes
  over from a managed client keeps the tokens of that client.

## While etcd is away

Managed clients follow the rules of the store: reads are served from the copy of the instance, so logins,
token requests and logouts of existing managed clients keep working. A write answers `503 store-unavailable`
with `Retry-After`.

## Observing

| Metric | Meaning |
|---|---|
| `managed_oidc_clients` | Managed clients in the copy of this instance. |
| `managed_oidc_client_tombstones` | Deleted clients whose identifier is not free yet. |
| `managed_oidc_client_writes_total{operation,outcome}` | Writes this instance handled. `operation` is `create`, `replace`, `secret` or `delete`; `outcome` is `applied`, `dry_run`, the kind of a refusal such as `invalid`, `stale` or `unavailable`, or `error`. |

Request metrics of the identity provider label every managed client as `managed`, so that the number of clients
does not become the number of time series.

Every write that reaches a tenant with managed clients leaves one line at level `notice` with the message
`Managed OIDC client write`, whether it was applied or refused for a rule, a revision, an owner or the store:
the operation, the outcome, the tenant, the client identifier, the caller (`actor`), the revision it expected
and the revision of the store after it. The line carries no setting of the client, and `(invalid)` in place of
an identifier that has not the form of one. The counter follows the same writes. A request that is refused
before that (a body that cannot be read, a missing `If-Match`, an unknown tenant, a missing scope) is no write
and shows in the access log only.

A record that an instance refuses, for example because it was written past the API or because the bounds of the
instance are narrower, is not served and shows in `managed_store_skipped_records` and in
`GET /api/v1/config/status` with its location and the rule it breaks. Nauthilus removes only what it wrote:
tombstones whose grace period is over. A refused record, and the records of a tenant that has managed clients
switched off since, stay in etcd until somebody removes them.

## Tests

`go test -short ./server/idp/managedclient/...` covers the rules, the service and the kind over a store in
memory. The identity-proxy E2E stack runs managed clients on two instances against a real etcd, in the browser
and through the Python client; see `contrib/identity-proxy-e2e/README.md`.
