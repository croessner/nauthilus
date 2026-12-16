# Multiple HTTP listeners, tenants and domains

Nauthilus can serve several HTTP listeners from one process and host several identity tenants, each on its own
domains. A deployment without the new settings behaves exactly as before: one listener, one identity, unchanged
Redis keys and cookies.

## HTTP listeners

`runtime.servers.http.listeners` is a map of named listeners. Each listener has its own address and TLS material and
serves only the route groups of its roles.

```yaml
runtime:
  servers:
    http:
      trusted_proxies: [10.0.0.0/8]   # stays global, like haproxy_v2 and http3
      listeners:
        public:
          address: "[::]:9443"
          roles: [idp, auth, health]
          tls:
            enabled: true
            cert: /etc/nauthilus/tls/public.crt
            key: /etc/nauthilus/tls/public.key
        internal:
          address: "127.0.0.1:9080"
          roles: [metrics, health, pprof]
        mail:
          address: "10.0.0.5:9080"
          roles: [auth]
          default_tenant: acme        # callers may still name another tenant
        mail-acme:
          address: "10.0.0.5:9081"
          roles: [auth]
          tenant: acme                # pinned: callers cannot choose another tenant
```

| Role | Routes |
|---|---|
| `idp` | OIDC, SAML, login, consent, MFA, the frontend assets and `security.txt`. Requires the frontend to be enabled. |
| `auth` | `/api/v1/*` backchannel, custom hooks, custom aliases and `security.txt`. |
| `metrics` | `/metrics`. |
| `health` | `/ping`, `/livez` and `/healthz`. |
| `pprof` | `/debug/pprof`. At most one listener may carry it. |

Rules:

- With `listeners` set, the top-level `address` and the top-level TLS block must be empty; TLS is configured per
  listener.
- Without `listeners`, an implicit listener named `default` with all roles is built from the top-level fields.
- Every listener binds before any serves. A bind error stops startup with a clear error.
- Listen addresses must not collide with each other, with the gRPC authority or with the MCP server.
- `default_tenant` names the tenant that auth requests on this listener use when they do not name one.
- `tenant` pins the listener to one tenant. Every request it accepts belongs to that tenant, whatever the caller
  sends: the tenant header is ignored, not rejected. On `/api/v1/auth/*` and `/api/v1/mfa-backchannel/*`, the routes
  that read the header, a header naming another tenant is logged at debug level (module `auth`). Use it when a reverse proxy or network segment, not the client, decides the tenant. `tenant` and
  `default_tenant` are mutually exclusive; both must name `default` or a configured tenant. Without `tenant` the
  listener behaves as described for `default_tenant` and Host dispatch.
- A pinned listener with the `idp` role serves the IdP of its tenant on every Host and has no Host dispatcher, so
  `tenancy.strict_hosts` does not apply to it. The issuer, the WebAuthn `rp_id` and the host-only cookies of the
  tenant must still match the host under which clients reach the listener.
- Without a listener that has the `idp` role, the IdP is not built and its signing key rotation does not run on this
  instance.
- Changing listeners requires a restart.

## Tenants

A tenant is an identity (OIDC issuer, clients and signing keys, SAML entity, WebAuthn relying party, TOTP issuer,
frontend links) bound to a set of domains, plus an optional subset of the global backend order.

```yaml
tenancy:
  strict_hosts: true   # optional, see Host dispatch

tenants:
  acme:
    domains: [login.acme.example]
    identity:
      oidc:
        issuer: https://login.acme.example
        signing_keys: [...]
        clients: [...]
      webauthn:
        rp_id: login.acme.example
        rp_display_name: ACME
        rp_origins: [https://login.acme.example]
      totp_issuer: ACME
    auth:
      backends:
        order: [ldap(acme)]
```

- The global `identity` section is the implicit tenant `default`. Named tenants inherit its protocol settings
  (lifetimes, scopes, MFA policy) but never its issuer, clients, signing keys or SAML service providers.
- Names match `^[a-z0-9][a-z0-9-]{0,62}$`; `default` is reserved.
- A domain belongs to one tenant only and must not be a host of the default tenant (see Host dispatch), such as the
  host of the global OIDC issuer or of the global SAML `entity_id`. The issuer must be an
  absolute `https` URL on a tenant domain (`http` is accepted in developer mode only). Issuers and SAML entity IDs
  are unique across all tenants. Inside one identity section with OIDC enabled, global or tenant, every
  `client_id` is unique and not empty; a configuration that breaks the rule does not load. Two tenants, or a
  tenant and the global section, may use the same `client_id`, because each resolves only its own clients.
- The WebAuthn `rp_id` defaults to the issuer host and must equal a tenant domain or a parent domain of one. A tenant
  `webauthn` block overrides only the fields it sets; the authenticator settings come from the global block and the
  origins from the issuer. Every `rp_origins` entry must be on the `rp_id` domain. The issuer yields a relying party
  only while OIDC is enabled for the tenant; a tenant without `rp_id` and without an enabled issuer has no WebAuthn,
  and its ceremonies fail closed.
- `webauthn.passwordless_login` sets the tenant's default for the security-key login without a password; unset, the
  tenant inherits the global `identity.mfa.webauthn.passwordless_login`. Its clients and service providers may set their
  own `passwordless_login`; the tenant's MFA self-service portal follows the default. A tenant without a relying party
  never offers the login.
- Every entry of a tenant backend order must exist in the global order.
- Changing tenants requires a restart.

### Host dispatch

IdP listeners select the tenant by the `Host` header only. `X-Forwarded-Host` is never trusted for this, so a
reverse proxy must preserve `Host`. A host that no named tenant lists goes to the default tenant.

`tenancy.strict_hosts: true` narrows that fallback to the hosts of the default tenant: the host of the enabled global
OIDC issuer, the host of the enabled global SAML `entity_id`, the hosts of the configured global WebAuthn
`rp_origins` and `related_origins`, and, with related origins, the global `rp_id` host that browsers ask for
`/.well-known/webauthn` (the issuer host while `rp_id` is unset, as for the relying party). The built-in WebAuthn
fallbacks `localhost` and `https://localhost` do not count. The setting applies without named tenants as well; if
the default tenant then has none of these hosts, the IdP routes of unpinned listeners reach no host and startup logs a
warning. Any other host keeps the
host-independent route groups of the listener (`auth`, `health`, `metrics`, `pprof`), served for the default tenant
as on a listener without the `idp` role, so probes and authentication callers may use any `Host`. Every other route
of such a host, the IdP routes included, gets `421 Misdirected Request`. Pinned listeners have no Host dispatch, so
the setting does not apply to them.

### Identity state

Tokens, codes, consents, signing keys, DCR registrations, SAML SLO state and browser sessions of a named tenant live
under `<redis prefix>tenant:<name>:`. The default tenant keeps the unprefixed keys. Browser cookies are host-only, so
sessions never cross tenant domains.

JWTs are checked for the `iss` of the serving tenant before any token-state read, so tenants that share a static
signing key still cannot accept each other's tokens.

The administrative user flush and the OIDC session API act on all tenants unless the request names one: a flushed
account loses its tokens in every tenant, and the session listing merges the sessions of all tenants and labels each
with its `tenant`.

### WebAuthn related origins

A passkey is bound to its relying-party ID (`rp_id`). Login hosts below that domain can use it directly. Hosts on
other registrable domains need WebAuthn Related Origin Requests: the browser fetches
`https://<rp_id>/.well-known/webauthn` and accepts the ceremony when the calling origin is listed there.

```yaml
identity:
  mfa:
    webauthn:
      rp_id: example.com
      rp_origins: [https://login.example.com]
      related_origins: [https://login.example.net, https://login.example.org]

tenants:
  acme:
    identity:
      webauthn:
        rp_id: login.acme.example
        related_origins: [https://login.acme-group.example]
```

- `related_origins` lists bare `https` origins (`http` in developer mode only, no trailing slash), each once. They
  need a relying party, so a tenant without `rp_id` and without OIDC issuer cannot set them. Named tenants never
  inherit the global list. Neither a related origin nor an `rp_origins` entry may be on a host that Host dispatch
  assigns to another tenant: a named tenant's domain or a host of the default tenant, which include the hosts of the
  global `rp_origins` and `related_origins`. A shared parent `rp_id` claims no host; only the global `rp_id` host
  counts, once global related origins are set. Named tenants may share an origin on a host that no tenant claims,
  that is, neither a tenant domain nor a host of the default tenant.
- The relying party accepts `rp_origins` and `related_origins`.
- Every IdP listener serves `GET /.well-known/webauthn` with `{"origins": [...]}` (all accepted origins) for the
  tenant that its `Host` header selects, but only when that tenant lists related origins.
- Browsers fetch the document from the `rp_id` host itself. That host must reach the tenant's IdP engine: make it a
  tenant domain, or let the web server that owns it proxy this one path with the `Host` header of a tenant domain.

## Tenant of an authentication request

The tenant is a typed field of the auth request. Only the transport adapters set it.

| Entry point | Tenant |
|---|---|
| HTTP `/api/v1/auth/*` | On a pinned listener (`tenant`) always the pinned tenant; the header is ignored. Otherwise the header `auth.request.headers.tenant` (default `X-Nauthilus-Tenant`), else the listener `default_tenant`, else `default`. An unknown tenant gets 400. On a Host-dispatched IdP engine the engine tenant wins and a contradicting header gets 400. |
| HTTP `/api/v1/mfa-backchannel/*` | As for `/api/v1/auth/*`. The target identity is looked up and changed in that tenant. |
| Custom hooks (Lua and native) | The pinned tenant of the listener, else the engine tenant on a Host-dispatched engine, else the listener `default_tenant`, else `default`. The tenant header is not honoured; hooks have their own authorization. Lua sees it as `request.tenant`, native hooks as `RequestSnapshot.Tenant`. |
| IdP login and MFA flows | The tenant of the serving engine. |
| gRPC authority | With `runtime.servers.grpc.authority.tenant` always that tenant; the metadata is ignored, even when it is repeated or names an unknown tenant, and logged at debug level when it names another tenant. Otherwise the metadata `x-nauthilus-tenant`; absent means `default`. An unknown or repeated value fails with `InvalidArgument`. |

The gRPC authority can be pinned like an HTTP listener. The value must name `default` or a configured tenant and is
validated even while the authority is disabled:

```yaml
runtime:
  servers:
    grpc:
      authority:
        enabled: true
        tenant: acme   # optional; pins every authority call to acme
```

The tenant header and metadata are removed from the request metadata that policies and plugins see.

With a tenant, the request:

- walks only the tenant's backends;
- resolves OIDC clients among the tenant's clients;
- uses tenant-qualified account mappings (`username|protocol|<tenant>\x1f<oidc_cid>`) and positive-cache entries
  (`UCP:<cache>:<tenant>\x1f<account>`), so equal account names of different tenants never share cached state;
- keys LDAP identity-cache entries the same way (`UCI:<cache>:<tenant>\x1f<username>`);
- passes its tenant to LDAP filters and modify targets as the macro `%{tenant}` (`default` for the default tenant), so
  tenants that share a directory can select their own entries, for example `(&(uid=%{user})(o=%{tenant}))`;
- keys the in-process cache of backend decisions by tenant, because the tenant's backend order may resolve another
  identity for the same credentials;
- caches its WebAuthn user under `webauthn:user:<tenant>\x1f<unique_user_id>`. A credential change invalidates the
  entry in every tenant, because tenants may share the backend that changed;
- uses only the WebAuthn credentials of its relying party (see "Shared user backends" below);
- logs the key `tenant`, and exposes `request.tenant` to Lua and `RequestSnapshot.Tenant` to Go plugins.
  `request.redis_prefix` stays the global prefix.

### Brute force

Network buckets, bans, verification leases, tolerations and the address-wide password history stay global: they
protect the client network, whatever tenant the request named.

Account state is tenant-qualified like the positive cache, so equal account names of different tenants never share
it: the account-scoped password history (`pw_hist:{<tenant>\x1f<account>:<ip>}:...`), the address set of an account
(`pw_hist_ips:<tenant>\x1f<account>`), the repeating-wrong-password window of a request without a username, the
burst gate and its cached L1 burst decision (`bf:burst:<sha1_hex>` over `<tenant>\x1f<username or account>`), and the
pass-through login budget of account affinity. Windows, known networks and known facts of a named login follow its
account-mapping field, which is tenant-qualified already. The default tenant keeps its keys.

The affected-account index holds plain account names. Its listing shows the addresses of all tenants, its
maintenance keeps a name while any tenant has history for it, and the administrative user flush removes the account
state of every tenant.

### Restricting administrative requests to one tenant

`DELETE /api/v1/cache/flush`, its `/async` variant and `POST /api/v1/bruteforce/list` accept an optional `tenant`
field, and the OIDC session routes `/api/v1/oidc/sessions/{user_id}[/{token}]` an optional `tenant` query parameter
(`default` names the implicit default tenant). An unknown tenant gets 400; without it the request acts on every
tenant as described above. On a pinned listener these requests always act on the pinned tenant only; the `tenant`
field or parameter is ignored and, when it names another tenant, logged at debug level.

- A restricted cache flush removes only the tenant's account-mapping fields and the accounts they map to, its
  positive-cache entries, its account brute-force state and its OIDC tokens. The legacy bare-username mapping field
  belongs to the default tenant. The network buckets and bans of the flushed history addresses are global and are
  flushed as before. The account leaves the affected-account index only when no other tenant still has history for
  it. The optional Lua cache-flush hook runs unchanged.
- A restricted listing shows only the tenant's password-history addresses. Accounts stay listed with an empty list
  when they have no history in that tenant, because the index cannot tell which tenant an expired history belonged
  to. Ban entries stay global. With `account_resolution: account_mapping`, login names resolve only through the
  tenant's own account mappings.

- A restricted session request lists, deletes or flushes only the sessions stored in the tenant's identity state.

The managed client routes `/api/v1/identity/oidc/clients` take the same `tenant` query parameter with another
default: a managed client belongs to exactly one tenant, so a request without the parameter acts on the default
tenant. The switch and the bounds (`identity.oidc.managed_clients`) belong to the identity section all tenants
share, so every tenant with OIDC enabled inherits them; an unknown tenant answers 404. A client of one tenant is
unknown in every other. Instances that share a store must know the same tenants: a record of a tenant an
instance does not have is reported there as refused. See [`managed_oidc_clients.md`](managed_oidc_clients.md).
The managed service provider routes below `/api/v1/identity/saml/` follow the same rules with the switch and the
bounds of `identity.saml.managed_service_providers`; a tenant with SAML off answers 404. See
[`managed_saml_service_providers.md`](managed_saml_service_providers.md).
Managed lists (`/api/v1/lists`) are global, like the auth controls that read them: they belong to the default
tenant, and a request that names another tenant or arrives on a listener pinned to one answers 404. See
[`managed_lists.md`](managed_lists.md).

The brute-force flush (`/api/v1/bruteforce/flush`) works on networks and has no tenant field, so it acts network-wide
on a pinned listener as well. Pinning selects the tenant of requests; it is not an authorization boundary for
management credentials.

## Edge and authority

An edge with a `remote` backend forwards a named tenant to the authority as `x-nauthilus-tenant`. The default tenant
is not sent, so single-tenant edges stay compatible with older authorities. The authority must define the same
tenant names, and at least the backend orders and OIDC clients that the edge's requests reference. TOTP enrollment
and validation on the authority use the TOTP issuer and skew of the forwarded tenant, so the authority also needs the
tenant's `totp_issuer`.

## Shared user backends and passkeys

TOTP secrets, recovery codes and WebAuthn credentials live in the user backend (LDAP attributes, the Lua backend or
a native plugin's `WebAuthnBackend`), not in a tenant. Tenants that list the same backend therefore see the same
stored factors for a user.

A passkey only works for the relying party it was registered for, so Nauthilus records the relying-party ID with each
credential (`rpId` in the stored JSON of LDAP and Lua backends, `rp_id` on the gRPC identity contract, `RPID` in the
native plugin API) and scopes every use to the relying party of the request tenant:

- login and registration ceremonies offer and exclude only the user's credentials of that relying party;
- WebAuthn counts as an available second factor only when the user holds such a credential. A passkey registered
  for another tenant cannot sign in here, so it does not count here: a user whose only second factor is such a
  passkey signs in with the password alone, unless `require_mfa` applies, which leads them through enrollment for
  this tenant as usual;
- the self-service device list shows passkeys of other relying parties read-only, labelled with their `rp_id`, and
  refuses to rename or delete them; "delete all" removes only the tenant's own passkeys.

Credentials stored before Nauthilus recorded the relying party have no `rpId`. They count for every relying party,
as before, and are bound to the relying party of their next successful login. Every passkey login drops the cached
WebAuthn users of every tenant, because it changes the stored sign count and may bind a credential; other tenants
then stop counting a bound credential as their own at once.

A named tenant without `webauthn.rp_id` has no relying party and owns no passkey: it offers no WebAuthn factor, and
its portal shows every stored passkey read-only, including those without `rpId`.

## Limitations

- Templates and languages are shared. Only links, the TOTP issuer and the WebAuthn display name are per tenant.
  Every IdP page names its tenant in `<meta name="idp-tenant">` (`default` for the default tenant) next to
  `<meta name="idp-client-name">`, so scripts in customized templates can give each tenant its own look and feel.
- Management bearer tokens (backchannel, gRPC caller auth) are validated by the default tenant's IdP.
- Custom hooks learn their tenant but keep the global configuration and Redis prefix; a hook that keeps per-tenant
  data must qualify it with `request.tenant` itself.
- TOTP secrets and recovery codes are stored in the user backend. Tenants that share a backend share them: a TOTP
  secret enrolled in one tenant's portal works, and can be deleted, in the other; generating recovery codes in one
  tenant replaces them for both. Give a tenant its own backend, or with LDAP its own user entries selected through
  `%{tenant}`, to keep these factors apart.
- Nauthilus does not check the browser limit of related origins (five distinct registrable domains); origins beyond
  it are ignored by browsers.
