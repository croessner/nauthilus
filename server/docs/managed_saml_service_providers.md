# Managed SAML Service Providers

A managed SAML service provider is a service provider that is created and changed through the management API
while Nauthilus runs, instead of in the configuration file. It lives in the
[managed resource store](managed_resource_store.md), like a [managed OIDC client](managed_oidc_clients.md), and
the API, the revisions, the history and the documents work the same way. This page describes what is particular
to service providers.

Managed service providers are opt-in. An instance without `identity.saml.managed_service_providers.enabled` has
none, the routes of the service provider API answer `404`, and nothing on this page affects it.

## What a managed service provider is

A service provider has one of two owners. An entity ID belongs to exactly one of them, and the file wins:

| Owner | Where it lives | Who writes it |
|---|---|---|
| File | `identity.saml.service_providers` | the operator, in the configuration document |
| Managed | managed resource store | a caller of the management API with `nauthilus:config_write` |

A managed service provider takes part in every SAML path a service provider of the file takes part in: the
login (`/saml/sso`), the logout in both directions, and the name the login page shows. It is restricted:

- **Its entity ID names it.** It is an absolute URI of at most 1024 bytes without space or control characters.
  The store keeps the service provider under the SHA-256 of its canonical entity ID, the form a login compares:
  the scheme and the host of a URL in lower case, without a fragment and without a trailing slash (a path of
  only `/` stays, so `https://sp.example.com` and `https://sp.example.com/` are two entity IDs). Every
  spelling a login accepts therefore names the same service provider, and a new entity ID is a new service
  provider. Audit lines name the service provider by that digest (`entity_key`) and never by its entity ID.
- **Its URLs lie within the bounds of the file.** The assertion consumer service URL is required. It, the single
  logout URL and the logout redirect URI use `https`, also for loopback hosts, and lie within the patterns
  of the file; a back-channel logout URL needs patterns of its own, because it makes the server send requests.
  The patterns are those of managed OIDC clients; see [managed_oidc_clients.md](managed_oidc_clients.md#configuration).
- **It releases only attributes of the file.** `allowed_attributes` names a part of the list of the file; a
  service provider without the list receives the whole list of the file, never every attribute of the backend.
- **Its certificate is stored inline.** `cert` takes exactly one PEM certificate of at most 16 KiB and nothing
  else: no text around it, no PEM headers, no key and no second block. A service provider that signs its
  requests or logout messages (`authn_requests_signed`, `logout_requests_signed`, `logout_responses_signed`)
  needs it. A managed service provider names no certificate file of the server.
- **Its MFA settings follow the rules of the file.** `require_mfa`, `supported_mfa` and `required_mfa_level`
  are checked as for a service provider of the file.
- A managed service provider has no `passwordless_login` and nothing else the API does not list; a key it does
  not know is refused with `400`.

## Configuration

```yaml
storage:
  etcd:
    endpoints: ["etcd-0:2379", "etcd-1:2379", "etcd-2:2379"]

identity:
  saml:
    enabled: true
    managed_service_providers:
      enabled: true
      allowed_acs_urls:
        - "https://*.apps.example.com/saml/*"
      allowed_attributes: [uid, mail, displayName]
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Switches managed service providers on. Needs `identity.saml.enabled` and `storage.etcd.endpoints`. |
| `allowed_acs_urls` | none, required | Patterns an assertion consumer service URL has to lie within. |
| `allowed_logout_urls` | `allowed_acs_urls` | Patterns for single logout URLs and logout redirect URIs, which a browser is sent to. |
| `allowed_backchannel_logout_urls` | none | Patterns for back-channel logout URLs. Without it no managed service provider may carry one. |
| `allowed_attributes` | none, required | The attributes a managed service provider may receive. |
| `deletion_grace_period` | `15m` | How long the entity ID of a deleted service provider stays unusable. At least `11m`. |

The section belongs to the identity section that all tenants share, like the bounds of managed clients: every
tenant with SAML enabled inherits the switch and the bounds. A service provider belongs to one tenant: it is
unknown in every other, and its entity ID is free there. The bounds are owned by the file and restart-bound.
Instances that share a store must share them, as for managed clients.

## Service provider API

The routes are described in `server/openapi/openapi.yaml`. Reads need `nauthilus:config_read` or
`nauthilus:config_write`, writes and the document need `nauthilus:config_write`; `nauthilus:admin` includes
both. `?tenant=<name>` selects a tenant as for managed clients. An entity ID is a URL or a URN, so the routes of
one service provider name it in the query parameter `entity_id` instead of a path segment.

| Method and path | Purpose |
|---|---|
| `GET /api/v1/identity/saml/service-providers` | List the service providers of both owners in pages (`after`, `limit`, `source`). |
| `POST /api/v1/identity/saml/service-providers` | Create a managed service provider under the `entity_id` of the body. `201` with `Location` and `ETag`. |
| `GET /api/v1/identity/saml/service-provider?entity_id=…` | Read one service provider. |
| `PUT /api/v1/identity/saml/service-provider?entity_id=…` | Replace its settings. Needs `If-Match`. A body without `entity_id` takes the one of the query. |
| `DELETE /api/v1/identity/saml/service-provider?entity_id=…` | Delete it. Needs `If-Match`. |
| `GET /api/v1/identity/saml/service-provider/history?entity_id=…` | List the versions the store keeps of it. |
| `POST /api/v1/identity/saml/service-provider/rollback?entity_id=…` | Restore the settings of an earlier version (`{"revision": <n>}`). Needs `If-Match`. |
| `GET /api/v1/identity/saml/service-providers-export` | The managed service providers of a tenant as one document. |
| `POST /api/v1/identity/saml/service-providers-import` | Bring them to the state of a document (`prune`, `dry_run`). |

- **No configuration content.** A service provider of the file is listed and read with its entity ID and its
  owner only. The export holds the managed service providers only.
- **Revisions, read your write, dry run, history and rollback** work as for managed clients; see
  [managed_oidc_clients.md](managed_oidc_clients.md#client-api). A service provider holds no secret, so its
  versions have no `secret` field and a rollback restores the settings as they were.
- **Documents.** The document is JSON in the syntax of the configuration file,
  `{"identity": {"saml": {"service_providers": [...]}}}`, with the keys of the API. The import takes at most
  8 MiB and 10000 service providers, refuses a document that breaks a rule anywhere with the fields by their
  place (`identity.saml.service_providers[3].acs_url`), refuses two entries that name one service provider and
  an entity ID the file holds, and reports every service provider by its entity ID. Its outcomes, its time
  limit, pruning and repeating are those of the import of managed clients; see
  [managed_oidc_clients.md](managed_oidc_clients.md#export-and-import).
- **Problems.** An error is an RFC 9457 problem document. A problem names fields and rules and never repeats a
  value of the request; the one exception is the report an incomplete import carries, which names every service
  provider by its entity ID like the report of a complete import.

| Problem | Status | Meaning |
|---|---|---|
| `managed-service-providers-disabled` | 404 | Managed service providers are off, the tenant is unknown or has SAML off, or the instance has no store. |
| `service-provider-not-found` | 404 | No service provider with this entity ID. |
| `invalid-service-provider` | 422 | The settings break a rule or a bound; see `errors`. |
| `service-provider-owned` | 409 | The entity ID belongs to a service provider of the configuration file. |
| `service-provider-exists` | 409 | A managed service provider with this entity ID exists. |
| `service-provider-deleted` | 409 | The entity ID was deleted and is not free before `free_at`. |
| `revision-required` | 428 | The write needs `If-Match`. |
| `revision-mismatch` | 412 | The service provider changed since the revision of `If-Match`. |
| `revision-not-applied` | 412 | The instance has not applied `min_revision` yet. |
| `store-unavailable` | 503 | etcd did not answer in time; read the service provider before repeating a write that is not conditional. |
| `import-incomplete` | 409, 503 | An import left service providers failed or skipped. The problem carries the report. |

The operator client `contrib/client/nauthilus-admin.py` covers the API with `saml service-providers list | show |
create | replace | delete | history | rollback | export | import`; `--cert-file` on create and replace reads the
certificate from a PEM file. See its README.

## Deleting a service provider

A delete ends the service provider on every instance as soon as its copy of the store applies the change,
usually within a second; the instance that handled the delete waits up to two seconds for its own copy before it
answers: a login or a logout that names its entity ID is refused there. The entity ID
stays unusable for `deletion_grace_period`; a create in that time answers `service-provider-deleted`.

While etcd is away, reads are served from the copy of the instance, so logins and logouts of existing managed
service providers keep working; a write answers `503 store-unavailable` with `Retry-After`.

## Observing

| Metric | Meaning |
|---|---|
| `managed_saml_service_providers` | Managed service providers in the copy of this instance. |
| `managed_saml_service_provider_tombstones` | Deleted service providers whose entity ID is not free yet. |
| `managed_saml_service_provider_writes_total{operation,outcome}` | Writes this instance handled, labelled as for managed clients. |

Every write that reaches a tenant with managed service providers leaves one line at level `notice` with the
message `Managed SAML service provider write`: the operation, the outcome, the tenant, the digest of the entity
ID (`entity_key`), the caller, the revision it expected and the revision of the store after it. An import leaves
`Managed SAML service provider import`, an export `Managed SAML service provider export`. A record an instance
refuses shows in `managed_store_skipped_records` and in `GET /api/v1/config/status`.

## Tests

`go test -short ./server/idp/managedsp/...` covers the rules and the service over a store in memory, and
`server/handler/frontend/idp` serves the SAML paths with a managed service provider. The identity-proxy E2E stack
runs one service provider through the Python client against both instances; see
`contrib/identity-proxy-e2e/README.md`.
