# Upgrading to Dynamic Configuration

This page explains how to bring a running installation onto a version that has managed resources and secret
references, one instance after another, without an outage. The features are described on their own pages:
[managed resource store](managed_resource_store.md), [managed OIDC clients](managed_oidc_clients.md),
[managed SAML service providers](managed_saml_service_providers.md), [managed lists](managed_lists.md) and
[secret references](secret_references.md).

Every one of these features is off until the configuration turns it on. A new binary with an unchanged
configuration behaves like the version before it: it needs no etcd and no Vault, and it reads the same file.

## The rule: binaries first, configuration second

An older version refuses a configuration that uses any of the new keys or references, because it refuses
unknown keys and placeholders it cannot parse. That includes `storage.etcd`, `identity.oidc.managed_clients`,
`identity.saml.managed_service_providers`, `auth.controls.managed_lists`, `runtime.secrets`,
`client_secret_digest`, and every `${file:...}` or `${vault:...}` reference. The refusal is safe, since nothing
is half applied, but an older instance that restarts during the rollout no longer starts.

Upgrade in two passes:

1. **Binaries.** Roll the new version out to every instance with the configuration unchanged. Wait until every
   instance runs it, including edges, authorities and mail instances.
2. **Configuration.** Then change the configuration, by a rolling restart where the changed keys are
   restart-bound and by a reload where they are not. `POST /api/v1/config/validate` checks a candidate on each
   instance before you apply it.

In Kubernetes this means two rollouts: the image first, the ConfigMap second. A rollout that changes both at
once starts new pods with the new configuration while old pods that restart read it too and fail.

## Turning on the managed resource store

`storage.etcd` is restart-bound. With the store on, an instance opens no listener until it has read the store
once; see [Start](managed_resource_store.md#start).

- Turn the store on for every instance that serves a feature which reads managed resources, before the first
  managed resource is written. An instance without the store does not know a managed client, service provider
  or list: a login of a managed client fails there, and a list reference cannot even be loaded there.
- Mail instances belong to that group once they reference managed lists: they then need etcd at start like the
  identity instances.
- Instances that share a store must share the bounds of each feature, such as `allowed_redirect_uris` or
  `max_elements`. Change bounds on all instances before writing resources that need the new bounds; until then
  an instance with the old bounds reports such a record as refused and does not serve it.
- Grant the etcd user of Nauthilus read and write access to `<root>tenants/` and `<root>history/` only, before
  the first instance starts with the store.

## Turning on managed OIDC clients

An instance without managed clients cannot resolve a managed client, so its logins and tokens work only on
instances that have them. Instances with managed clients also accept a user token only of a client they can
resolve, which is how a deleted client loses its tokens, so instances that share Redis must carry the same file
clients. Switch `identity.oidc.managed_clients.enabled` on for every instance in one rolling restart and write
the first managed client afterwards. Managed SAML service providers follow the same order.

During the rollout of the binaries two differences between versions are visible and harmless:

- A browser session records which managed clients it logged in to. An older instance ignores that field, so a
  logout handled by an older instance may miss the front- or back-channel logout call of a managed client
  once.
- An edge sends the facts of the OIDC client it resolved to its authority in the new field `oidc_client`. An
  older authority ignores it. An older edge does not send it, so for a client that the file of the authority does
  not hold, Lua and native plugins on the authority see `oidc_client_source` empty for those requests.

## Secret references and Vault

Move a secret to a reference only after pass 1. The deprecated `*_file` keys keep working, so there is no
deadline. A change of a restart-bound secret, which most secrets are, needs a rolling restart; until an
instance restarts, it refuses every reload (see [Rotation](secret_references.md#rotation)).

A Vault reference adds Vault to the dependencies of every start and reload of that instance. Introduce
`runtime.secrets.vault` and the first `${vault:...}` reference on one instance, check
`GET /api/v1/config/status` (`secrets.vault`), then roll it out to the others. Bootstrap values, such as
the Redis, etcd and management API credentials, cannot come from Vault.

`runtime.secrets.strict` refuses every secret written in a secret field of the document. Turn it on last, once
`GET /api/v1/config/status` reports `secrets.inline` as `0` on every instance. Strict mode and that count cover
the secret fields of the schema only: a password in the opaque settings of a native plugin module, such as the
ClickHouse plugin, is neither counted nor refused (see [Strict mode](secret_references.md#strict-mode)).

## Schema versions of managed resources

Each record carries a schema version, today `1` for every kind. An instance refuses a record whose version is
newer than it understands and reports it as skipped. An instance writes the version it knows; nothing checks
across the cluster which versions the other instances understand. Keeping them compatible is therefore the job
of the operator: when a release raises the version of a kind, its release notes say so, and writes of that kind
wait until every instance runs that release. New optional fields do not raise the version.

A release may also widen the rules a record is held to without raising the version. Since the release that lets
managed OIDC clients name no `token_endpoint_auth_method`, list no redirect URI for the `authorization_code` grant
(the default grant included), use the redirect scheme of a native application such as `oc://host`, or carry the
scopes of hooks, an older instance refuses such a record as invalid and skips it: the client then works only on
instances of the new release. A service or device client without redirect URIs that names its method stays
readable. Write clients that use these forms once
every instance runs it, and expect them to be skipped again when an instance goes back to an older release.

## Callers and monitoring

- The management API has new routes below `/api/v1/config`, `/api/v1/identity/oidc/clients`,
  `/api/v1/identity/saml/service-providers` and `/api/v1/lists`, and the scopes `nauthilus:config_read` and
  `nauthilus:config_write`. Grant them to the automation that needs them; nothing else changes for existing
  callers.
- New metric families start with `managed_store_`, `managed_oidc_client`, `managed_saml_service_provider` and
  `managed_list`. A Prometheus scrape with a keep rule has to admit them, for example with
  `managed_(store|oidc_client|saml_service_provider|list)_?.*`.

## Going back

To return to an older version, first remove every new key and reference from the configuration and restart
with the new binary, then roll the older binary out. Records in etcd stay where they are and are used again
after a later upgrade. On the older version managed clients cannot log in, since it does not know them. Tokens
already issued to a managed client are a different matter: the older version does not check a token against its
client, so an access token stays valid there until it expires, at most `maximum_access_token_lifetime` after it
was issued. Where that matters, delete the managed clients on the new version first, which stops new tokens
for them, and let the older binary serve requests only after that time has passed.
