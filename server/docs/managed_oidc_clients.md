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

A managed client is a client like one of the file, written through the API instead of the document. It carries
the settings of a client of the file under the same keys, and the per-client rules of the file hold for it. An
operator or an automation adds it without a restart: an application users log in to, a device without a browser,
a service that fetches its own tokens, or a resource server that introspects tokens.

- Its grant types are any of `authorization_code`, `refresh_token`, `client_credentials` and the device grant
  `urn:ietf:params:oauth:grant-type:device_code`, within the bound of the file. The token endpoint refuses every
  grant the client does not list with `unauthorized_client`. `refresh_token` needs `authorization_code` or the
  device grant, and the scope `offline_access` needs `refresh_token`. A browser client lists its redirect
  URIs; a service client, a device client and a resource server that only introspects need none.
- `client_credentials` needs a confidential client, as a client of the file does: one that signs in with a
  secret, or with its key through `private_key_jwt` (RFC 7523). Such a client holds service tokens
  for the management API, the backchannel or an authority, as far as its scopes reach. They end with the client
  like the tokens of its users (see below).
- It may ask for the scopes of Nauthilus itself (`nauthilus:...`) and for the scopes the operator names at Lua
  and plugin hooks (`scopes` of a Lua hook, `required_scopes` of a plugin hook, such as `nauthilus:custom:...`),
  and may describe such a hook scope as a custom scope of its own; only the scopes Nauthilus defines cannot be
  custom scopes. But **a caller hands on only the scopes of Nauthilus it holds**, listed or described. A scope a
  hook requires counts as such a scope whatever its name, `postfix:policy` as much as `nauthilus:custom:postfix`. A credential with `nauthilus:config_write` cannot give a client `nauthilus:admin` or
  `nauthilus:security`; `nauthilus:admin` and the unrestricted Basic credential hand on every scope. The rule
  holds for every write that leaves a client with such a scope: create, replace, the secret route, import and
  rollback. A narrower caller therefore cannot take over the secret of a client with more rights either; it may
  still delete it. A write that breaks the rule is refused with `403` and `forbidden-client`.
- It may carry custom scopes of its own with claims and localized descriptions (`description_de` beside
  `description`, as in the file), implied, required and optional scopes, the consent settings (`consent_mode`,
  `consent_ttl`, `skip_consent`), `passwordless_login`, `revoke_refresh_token`, `delayed_response`,
  `logout_redirect_uri`, `mfa_policy` and claim mappings for the ID token and the access token. A client without
  mappings gets those of `identity.oidc.managed_clients`. A custom scope never takes the name of a scope of
  Nauthilus.
- It may be a resource server: `allow_backchannel_introspection` and `token_introspection` with `resources`,
  `clients`, `dynamic_client_profiles` and `managed_clients` work as for a client of the file, and need a client
  that signs in with a secret or a key. `token_introspection.clients` of any client names clients of the file
  and managed clients alike.
- `token_introspection.reads` and `token_introspection.published` exist in the file only: the first would open the
  user tokens of another resource server to whoever may create clients.
- `token_introspection.resources` lists at most 16 RFC 8707 resource indicators the client owns. A resource
  indicator has one owner: a client of the file, a hosted resource, or one managed client of the tenant. The
  write of a client claims its indicators in the same store transaction as the record, under
  `tenants/<tenant>/oidc/resource-claims/<SHA-256 of the indicator>`, so two writers never both get one; a
  replace that drops an indicator and a delete give it up in that transaction too. An indicator that the file
  holds, or that another managed client owns, is refused with `client-claimed`, whose `errors` name its place.
  A claim whose client no longer lists the indicator, or no longer exists, is taken over by the next write
  that asks for it. A claim record an instance cannot read, written by a newer release or damaged, holds its
  indicator: the store status reports it as skipped, and only removing the record in the store frees the
  indicator. A dry run of an import reports claimed indicators as the import would, in the order of the
  document. The file wins also here: a file client that later names the indicator of a managed client
  owns it on every instance from its next start. The managed client keeps the indicator in its record but owns
  nothing through it, and its next write has to leave the indicator out.
  The claim records need no grant of their own: they live below `tenants/` like the clients.
- A hosted resource of the file, such as the [support MCP](support_mcp.md), may list a managed client in
  `static_clients`. A write of such a client has to keep the rules of support access (public or PKCE, only
  `authorization_code` and `refresh_token`, MFA required, a scope of the resource), and every request checks them
  again.
- It authenticates with a secret (`client_secret_basic` or `client_secret_post`), with an assertion it signs
  with its private key (`private_key_jwt`), or not at all (`none`) as a public client. A client without a
  secret, public or key based, must use PKCE.
- A client that names no `token_endpoint_auth_method` signs in with its secret over Basic or in the form,
  exactly like a client of the configuration file without the key. A public client therefore names `none`.
  This holds for every write: a create, a replace and an import without the key. Before this release a
  write without the key stored `client_secret_basic`; such records keep it until a replace or an import
  leaves the key out. A caller that wants Basic only names `client_secret_basic`. With
  `token_endpoint_allow_get` on, a client without a method may also send its secret in the query string,
  as a client of the file may.
- A client may list no redirect URI, like a client of the configuration file: a resource server that only
  introspects the tokens of other clients needs none. An authorization request of such a client is refused.
  A change of the redirect URIs applies to new authorization requests; a login that began before it, at most
  the lifetime of the authorization flow ago, still ends at the redirect URI it began with, as for a client of
  the file after a reload.
- A `private_key_jwt` client stores one public key inline in `client_public_key`: an RSA key of 2048 to 8192
  bits with the public exponent 65537 (`RS256`, the default of `client_public_key_algorithm`) or an Ed25519
  key (`EdDSA`). The field takes exactly one PEM block of type `PUBLIC KEY`, at most 8192 bytes, and nothing
  else: no text around it, no PEM headers, no certificate and no second block. Every read returns the field,
  so a file that also holds the private key is refused instead of stored. A managed client names no key file
  of the server and no JWKS URI. A replace with another key changes the key; the previous one stops working
  on every instance as soon as the change arrives there.
- What a client of the file has and a managed client does not: `client_secret` (a managed client stores the
  digest), `client_public_key_file` (the key is inline), and the deprecated `remember_me_ttl`.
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
| `allowed_redirect_uris` | none | Narrows the redirect URIs to patterns. Without it a redirect URI needs only its form: https, http to a loopback host, or the scheme of a native application with a host or a path (reverse domain notation or a short name such as `oc://android.example.org`). A short list of schemes a browser handles itself, such as `file`, `data`, `javascript` or `chrome`, is refused; narrow the rest with patterns where needed. |
| `allowed_post_logout_redirect_uris` | `allowed_redirect_uris` | Narrows post-logout redirect URIs, the logout redirect URI and front-channel logout URIs to patterns. |
| `allowed_backchannel_logout_uris` | none | Patterns for back-channel logout URIs. Without it no managed client may carry one, because such a URI makes the server send requests. |
| `allowed_scopes` | every scope the provider knows, `nauthilus:...` and the scopes of hooks included, and the custom scopes of a client | Narrows the scopes a managed client may ask for, its own custom scopes included. Who may hand on a scope of Nauthilus, the caller's scopes decide. |
| `allowed_grant_types` | all four grants | Narrows the grants. Without `refresh_token` no managed client may ask for `offline_access`. |
| `id_token_claims`, `access_token_claims` | none | Claim mappings of a managed client that names none of its own. |
| `maximum_access_token_lifetime` | `1h` | Upper bound of the access token lifetime of a managed client. |
| `maximum_refresh_token_lifetime` | `720h` | Upper bound of its refresh token lifetime. |
| `deletion_grace_period` | `15m` | How long the identifier of a deleted client stays unusable. At least `11m`, and while the device grant is allowed at least the device code lifetime and one minute. |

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
They are optional: without them a managed client may be everything a client of the file may be, except that a
back-channel logout URI, which makes the server send requests, always needs a pattern of
`allowed_backchannel_logout_uris`. The opt-in is `enabled`. They are restart-bound like the rest of the identity section.

**Instances that share a store must share the bounds.** Every instance checks a record against its own bounds,
at the write and again whenever it reads the store. A record that one instance accepts and another refuses is
served by the first and reported as a refused record by the second. Roll out a change of the bounds to all
instances before clients are written that need it.

**Instances with managed clients accept a user token only of a client they can resolve.** This is how a
deleted client loses its tokens (see below). An access token that a user obtained through a file client is
therefore refused on an instance that does not hold that client in its own configuration. Instances that share
Redis must carry the same file clients, which a rolling change of the client list already needs for every other
endpoint. Service tokens of the `client_credentials` grant follow the same rule: a service token names its
client in `client_id`, and one of a managed client ends with it.

**An instance without managed clients accepts no access token of a managed client.** Every access token of a
managed client carries the claim `nauthilus_client_source: managed` (an opaque token keeps the mark in its
session). An instance that has managed clients turned off, or that runs without the store, cannot ask whether
such a client still lives, so it refuses the token. Turning the switch off therefore ends the access tokens of
every managed client on that instance, those of deleted clients included. A claim mapping cannot set the
claim.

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
| `GET /{client_id}/history` | List the versions the store keeps of a managed client; see [Change history and rollback](#change-history-and-rollback). |
| `POST /{client_id}/rollback` | Restore the settings of an earlier version. Needs `If-Match`. |

Two routes beside the collection move all managed clients of a tenant at once; see
[Export and import](#export-and-import).

- **No configuration content.** A client of the file is listed and read with its identifier and its owner only.
  No route returns a stored secret; only a secret the server generates is shown, once, in the answer to the
  write that made it. The routes above return no digest of one either; the export returns the digests
  of the managed clients, never anything of a file client, and needs the write scope for it.
- **Revisions.** The `ETag` of a managed client is its revision in the store. `PUT`, `DELETE` and a rollback need
  `If-Match` with that tag, or `*` for an unconditional write; without the header the answer is `428`, with a
  tag that is no longer current `412`. A write therefore never overwrites a change its caller has not seen.
  The secret route takes `If-Match` and does not need it: of two rotations at the same time both succeed, and
  the secret of the later one is the one that works. Send the tag where two writers may rotate one client.
- **Read your write.** Every write returns the revision of the store after it. A read with
  `?min_revision=<n>` on another instance waits up to two seconds until that instance has applied the revision
  and answers `412` with `Retry-After` otherwise.
- **Dry run.** `?dry_run=true` runs every check of a create, replace, rollback or delete and changes nothing.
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
  fields and rules and never repeats a value of the request, which may be a secret; the one exception is the
  report an incomplete import carries, which names every client by its client ID like the report of a complete
  import, and never a secret or its digest.

| Problem | Status | Meaning |
|---|---|---|
| `managed-clients-disabled` | 404 | Managed clients are off, the tenant is unknown or has OIDC off, or the instance has no store. |
| `client-not-found` | 404 | No client with this identifier. |
| `invalid-client` | 422 | The settings break a rule or a bound; see `errors`. |
| `forbidden-client` | 403 | The client would carry or describe a scope of Nauthilus the caller does not hold; `errors` names the place of each, never the scope. |
| `client-owned` | 409 | The identifier belongs to a client of the configuration file. |
| `client-exists` | 409 | A managed client with this identifier exists. |
| `client-claimed` | 409 | A resource indicator in `token_introspection.resources` belongs to the file, a hosted resource or another managed client; `errors` name its place. |
| `client-deleted` | 409 | The identifier was deleted and is not free before `free_at`. |
| `revision-required` | 428 | The write needs `If-Match`. |
| `revision-mismatch` | 412 | The client changed since the revision of `If-Match`. |
| `revision-not-applied` | 412 | The instance has not applied `min_revision` yet. |
| `store-unavailable` | 503 | etcd did not answer in time. The write is usually not applied, but an answer that got lost after the commit looks the same: read the client before repeating a write that is not conditional. |
| `import-incomplete` | 409, 503 | An import left clients failed or skipped. The problem carries the report; see below. |

The operator client `contrib/client/nauthilus-admin.py` covers the API with `oidc clients list | show | create |
replace | delete | history | rollback | export | import` and `oidc clients secret rotate | set`; `--public-key-file` on create and
replace reads the public key of a `private_key_jwt` client from a PEM file. See its README.

## Change history and rollback

Every write of a managed client stores a version of it in etcd, in the same transaction as the client, so that
no change is stored without its version and no version without its change. The store keeps the newest 20
versions of each client.

- **What a version holds.** The time, the caller (`actor`, as the audit line names it), the operation
  (`create`, `replace`, `secret`, `delete`, `import` or `rollback`), what the write did to the secret (`set` for
  a new secret, `kept`, or `none` for a client without one) and the settings it stored. A version holds no
  secret and no digest of one; the version of a deletion holds no settings.
- **Reading it.** `GET /{client_id}/history` lists the versions oldest first, each with its `revision`, and
  needs the read scope. The history is read from etcd, so the instance needs to reach the store. `oidc clients
  history <client_id>` shows the same.
- **Rollback.** `POST /{client_id}/rollback` with `{"revision": <n>}` stores the settings of that version as
  the newest version, as a replace with them would: the client keeps its secret and its creation time, so
  what was issued to it stays valid. A version without a secret (a public client or a `private_key_jwt`
  client) drops the secret; a version that signs in with a secret while the client holds none gives it a
  generated secret, returned once. `If-Match` is required as for a replace, and `?dry_run=true` checks the
  rollback. The settings are checked against the bounds that apply now: a version that breaks them is refused
  with the fields it breaks. `oidc clients rollback <client_id> --to <n>` reads the current revision itself.
- **Deleted clients.** A deleted client keeps its history while its identifier is blocked, so the history
  shows who deleted it. It cannot be rolled back: a client comes back as a new client, by a create or an
  import. A new client under the identifier starts a history of its own, and the sweep that frees the
  identifier removes the history of the deleted client. The audit lines keep the record of what happened
  before.
- **What the history is not.** It is the short memory of each client, not an archive. For a record of every
  change kept as long as you like, keep exports in a repository (see below); the audit lines name every write.

## Export and import

| Method and path | Purpose |
|---|---|
| `GET /api/v1/identity/oidc/clients-export` | The managed clients of a tenant as one document. |
| `POST /api/v1/identity/oidc/clients-import` | Bring the managed clients of a tenant to the state of a document. |

Both need `nauthilus:config_write` (or `nauthilus:admin`): the document carries the digests of the client
secrets, which are what a secret is checked against. Every export leaves an audit line with the caller.

**The document** is JSON in the syntax of the configuration file, with the clients where the file lists its
own:

```json
{
  "identity": {
    "oidc": {
      "clients": [
        {
          "client_id": "app-one",
          "name": "Example application",
          "client_secret_digest": "sha256:0ebe1091ff6d2ecd2dd0d4a38a457273c3d77a29643393a4d7f5107765c8fa4d",
          "token_endpoint_auth_method": "client_secret_basic",
          "redirect_uris": ["https://app.example.test/callback"],
          "scopes": ["openid", "profile"],
          "grant_types": ["authorization_code", "refresh_token"],
          "access_token_lifetime": "30m0s",
          "require_pkce": false
        }
      ]
    }
  }
}
```

- The keys are those of `identity.oidc.clients`. A secret appears as `client_secret_digest` and never as
  `client_secret`; a `private_key_jwt` client carries its `client_public_key`; a lifetime is a duration as the
  file writes it and is left out when the provider default applies. The document holds no revision and no
  creation time, so two exports of the same state are the same text and can be compared.
- It contains the managed clients only, in the order of their identifiers: no client of the file, no deleted
  client, no dynamically registered client.
- The export is lossless for every kind of client: the import of an export stores the same clients, and a
  confidential client keeps signing in with the secret it had.
- JSON is YAML, so the loader of the configuration file reads the document as it is. That is how a client moves
  to the file: put its entry into the client list of the configuration and restart the instances; the client
  list of the file is read at start, and a reload does not apply it. The file then owns the identifier and the managed record under it is no longer served; delete it when the file is in place. Mind
  that a list in the configuration replaces a list from an included file as a whole: a document that is
  included provides the client list only when no other part of the configuration sets one.
- Keep a document like the configuration file. A digest does not reveal a generated secret, but it is what an
  attacker needs to test guesses for a weak one offline.

**An import** takes such a document (at most 8 MiB and 10000 clients) and compares it with the store client by
client. The server reads a request for at most ten seconds, so a document of several MiB needs a connection
that delivers it in that time.

| Outcome | When |
|---|---|
| `created` | The store did not hold the client. It is a new client with a creation time of now. |
| `replaced` | Settings or digest differed. The client keeps its creation time, so its tokens stay valid. |
| `unchanged` | The client is stored as the document names it; nothing is written. |
| `deleted` | Only with `?prune=true`: a managed client the document does not name. It leaves a tombstone like every delete. |
| `failed` | The client could not be brought to the state of the document; `problem` says why. |
| `skipped` | The import did not get to the client. |

- **The document decides.** An import sends no revision: it overwrites what another caller stored in the
  meantime. Use it where the document is the source of truth, and the single-client routes where two writers
  may meet.
- **All or nothing for the rules.** The whole document is checked before the first write. One that breaks a
  rule anywhere answers `422 invalid-client` with the broken fields by their place (at most a hundred), for example
  `identity.oidc.clients[3].redirect_uris[0]`, and nothing is written. That covers a document without the
  client list (an empty list is a list), an identifier listed twice or held by a client of the file, and a
  `client_secret`. A document the reader cannot take answers `400`: a key of the file a managed client cannot
  have, such as `client_public_key_file`, a value of the wrong type, or a key that is named twice. Every refused
  document is counted and leaves the audit line of an import, except one that answers `400`.
- **A digest is taken as it is.** The rules of a client apply to a document as they do to the single-client
  routes, with one exception: the minimum length of a secret cannot be checked on its digest. A digest has
  the form `sha256:` followed by 64 hexadecimal digits; an import takes them in either case and holds a digest
  that differs only in case for the same. `client_secret` is refused with any value, also an empty string or
  `null`.
- **Not one transaction.** The writes are single changes, each with its audit line. etcd bounds the size of a
  transaction, and a document may name more clients than fit. An import that stops half way has moved some
  clients and not others; it says which.
- **Repeating finishes it.** Every write only moves a client towards the document, so the same import can run
  again at any time and ends where the first one would have. An import starts writes for five seconds and
  then answers `503 import-incomplete` with `Retry-After` and the rest as `skipped`; the Python client repeats
  it by itself as long as clients were skipped and the last run stored something, in at most 100 requests. The same answer follows when etcd stops answering, and the log of the instance then says
  what etcd answered. A client that fails for a reason of its own, in practice an identifier that a deleted
  client still holds, makes the answer `409 import-incomplete`; the other clients of the document are stored
  all the same, in a large import after another run or two.
- **Pruning** brings the managed clients down to the document: `?prune=true` deletes every managed client the
  document does not name, and with an empty list all of them. Without it an import never deletes.
- **Dry run.** `?dry_run=true` reports what the import would do, from the copy of the store this instance
  holds, and changes nothing. It works while etcd is away. A dry run of a document that passes the rules is
  counted and audited as a dry run whatever it found; a refused document counts as `invalid` either way.
- **The copy of the instance decides what needs a write.** A client the instance holds as the document names
  it is `unchanged` without a look at the store, and pruning removes the clients the instance serves. Two
  things can therefore escape one run. A change that another instance stored a moment before, which this
  instance has not applied yet: the next run sees it. And a record the instance refuses as invalid (see
  `managed_resource_store.md`): it is neither exported nor pruned, a dry run announces its identifier as
  `created`, and the import then replaces it. A record that cannot be read as a client at all makes the
  import report the client as `failed` with `invalid-client`: delete it with the single-client route and
  import again. `GET /api/v1/config/status` shows such records.
- **Restoring is not undeleting.** A client that an import creates is a new client. Tokens and consents that
  were issued to a client of the same identifier before, also to the one the document was exported from, are
  not accepted for it (see [Deleting a client](#deleting-a-client)); the secret keeps working, the users sign in
  again. The one exception is the clock tolerance of that rule: what was issued up to a minute before the import
  still passes. Through the API that cannot happen, because the grace period of a delete is longer; after the
  loss of etcd, with Redis and the signing keys kept, it can. Import only when at least two minutes have passed
  since the store was lost, which leaves room for clocks that differ between instances. After a delete the identifier is free only when the grace period has passed; an import in that time
  reports the client as `failed` with `client-deleted` and can be repeated later.

Typical uses:

- **Backup.** `nauthilus-admin.py oidc clients export --file clients.json` on a schedule, kept like the
  configuration. After a loss of the etcd data: `oidc clients import clients.json`. A snapshot of etcd restores
  more (creation times, and with them tokens and consents) and is the first choice for a disaster; see
  `managed_resource_store.md`.
- **Promotion.** Export from one environment and import into another. The bounds of the target apply: a
  redirect URI the target does not allow refuses the document.
- **Git as the source of truth.** Keep the document in a repository and run `oidc clients import --prune` in
  the pipeline; `--dry-run` shows the change of a merge request.

## Deleting a client

A delete ends the client on every instance as soon as its copy of the store applies the change, usually within
a second; the instance that handled the delete waits up to two seconds for its own copy before it answers.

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
| `managed_oidc_client_writes_total{operation,outcome}` | Writes this instance handled. `operation` is `create`, `replace`, `secret`, `delete`, `rollback` or `import`; `outcome` is `applied`, `dry_run`, the kind of a refusal such as `invalid`, `stale` or `unavailable`, or `error`. An import counts once as `import` (with `incomplete` when clients were left, `dry_run` for a dry run of a document that passed the rules, `invalid` for a refused document) and once for every client it wrote or failed to write. `incomplete` counts every request that left clients, also one that only used up its five seconds and that the Python client then repeats; a client write the store did not take is counted under its own operation with the outcome `unavailable`. |

Request metrics of the identity provider label every managed client as `managed`, so that the number of clients
does not become the number of time series.

Every write that reaches a tenant with managed clients leaves one line at level `notice` with the message
`Managed OIDC client write`, whether it was applied or refused for a rule, a revision, an owner or the store:
the operation, the outcome, the tenant, the client identifier, the caller (`actor`), the revision it expected
and the revision of the store after it. The line carries no setting of the client, and `(invalid)` in place of
an identifier that has not the form of one. The counter follows the same writes. A request that is refused
before that (a body that cannot be read, a missing `If-Match`, an unknown tenant, a missing scope) is no write
and shows in the access log only.

An import leaves such a line for every client it wrote or failed to write, and one line `Managed OIDC client
import` with the caller, the pruning and dry-run switches, the outcome and the number of clients by outcome. A
dry run and a refused document leave the summary line only. When the store stops answering during an import,
a line at level `warn` carries what the store said; an instance without a store says so in that line instead. An export leaves one line `Managed OIDC client export` with the caller and the number of clients.

A record that an instance refuses, for example because it was written past the API or because the bounds of the
instance are narrower, is not served and shows in `managed_store_skipped_records` and in
`GET /api/v1/config/status` with its location and the rule it breaks. Nauthilus removes only what it wrote:
tombstones whose grace period is over. A refused record, and the records of a tenant that has managed clients
switched off since, stay in etcd until somebody removes them.

## Tests

`go test -short ./server/idp/managedclient/...` covers the rules, the service and the kind over a store in
memory. The identity-proxy E2E stack runs managed clients on two instances against a real etcd, in the browser
and through the Python client; see `contrib/identity-proxy-e2e/README.md`.
