# Secret References

A secret field of the configuration document can hold a reference instead of the secret itself. Nauthilus
resolves the reference when it loads the document, at start and on every explicit reload. The secret stays out of
the document, out of Git and out of ConfigMaps, and any secret manager that writes files delivers it: Vault Agent,
External Secrets Operator, a CSI secret driver, SOPS, or a plain Kubernetes secret. A built-in provider also reads
secrets directly from the KV v2 engine of HashiCorp Vault or OpenBao.

References are optional per installation and per value. A document without references loads as before.

## Syntax

| Reference | Resolves to | Where it is accepted |
|---|---|---|
| `${file:/run/secrets/redis}` | The content of the file | Secret fields only, as the whole value |
| `${vault:secret/data/nauthilus/ldap#bind_pw}` | One key of a KV v2 secret in Vault or OpenBao | Secret fields only, as the whole value, never for a bootstrap value |
| `${env:NAME}` | The environment variable `NAME` | Every string field, whole or embedded |
| `${NAME}` | The same as `${env:NAME}` | Every string field, whole or embedded |

```yaml
storage:
  redis:
    password: "${file:/run/secrets/redis-password}"
    password_nonce: "${file:/run/secrets/redis-nonce}"
    encryption_secret: "${env:REDIS_ENCRYPTION_SECRET}"

auth:
  backends:
    ldap:
      default:
        bind_pw: "${file:/run/secrets/ldap-bind}"
```

- **A file reference is the whole value.** `prefix-${file:/x}` is refused. Environment placeholders keep the
  inline substitution with several placeholders in one string they always had.
- **A file reference is accepted only by a secret field.** A secret field is a field of the secret type in the
  schema, such as every password, `client_secret`, `bind_pw`, `encryption_secret`, `password_nonce`, the OIDC
  and SAML signing keys, and the authority `static_token` and `client_private_key`. `nauthilus -n` shows their
  values as `***REDACTED***`. A file reference in any other field is refused, because the dump would print what
  it read.
- **Policy provider and effect secrets are still refused.** `policy.namespaces.<namespace>.providers.<name>.secrets`
  and `...effects.<name>.secrets` are secret fields and resolve references like the others, but the policy
  refuses every non-empty value there until providers and effects get a typed credential carrier. A reference
  there therefore fails `validate`, a reload and the start, as an inline value does.
- **The path is absolute.** Symbolic links are followed, because a mounted Kubernetes secret is a link into a
  versioned directory.
- **One trailing newline is removed**, `\n` or `\r\n`, because editors and `echo` append one and several secret
  validators refuse whitespace. Any other whitespace is part of the secret.
- **A file is at most 64 KiB and not empty.** A larger or empty file is a delivery fault.
- **`$$` escapes.** `$${file:/x}` is the literal text `${file:/x}`.

Other provider names are refused.

## Vault and OpenBao

`${vault:<path>#<key>}` reads one key of a KV v2 secret. The path is the API path below `/v1/`, with the `data/`
segment of KV v2, so `secret/data/nauthilus/ldap#bind_pw` reads the key `bind_pw` of the secret `nauthilus/ldap`
in the engine mounted at `secret/`, and `kv/team-a/data/app#password` reads below the mount `kv/team-a/`. A mount
with a `/` in its name stays unambiguous, and no mount is configured. A path without a mount, a `data` segment and
a secret name is refused before any request. This checks the shape of a KV v2 path only; that the path belongs to a
KV v2 engine and nothing else is readable is the job of the Vault policy of the role. The value of the key must be
a non-empty string. The provider speaks the API that HashiCorp Vault and OpenBao
share; it needs no agent and no sidecar.

```yaml
runtime:
  secrets:
    vault:
      address: "https://vault.example.com:8200"
      namespace: ""            # optional, sent as X-Vault-Namespace (Vault Enterprise, OpenBao namespaces)
      timeout: 10s             # per request, at most 1m
      tls:
        ca_file: "/etc/nauthilus/vault-ca.pem"
      auth:
        method: approle        # or kubernetes
        approle:
          mount: "approle"     # default
          role_id: "nauthilus"
          secret_id: "${file:/run/secrets/vault-secret-id}"
        kubernetes:
          mount: "kubernetes"  # default
          role: "nauthilus"
          token_file: "/var/run/secrets/kubernetes.io/serviceaccount/token"  # default

auth:
  backends:
    ldap:
      default:
        bind_pw: "${vault:secret/data/nauthilus/ldap#bind_pw}"
```

- **One login per load.** The first Vault reference of a load (start, reload, validation) logs in with AppRole or
  with the service account token of the pod. Every path is read once per load, also when several keys of one
  secret are referenced. After the load the provider revokes its token with `auth/token/revoke-self` and nothing
  renews one. The revocation is best effort: when the server does not confirm it, loading logs a warning and the
  token expires with the TTL of its role, so keep that TTL short. A document without Vault references never
  contacts the server.
- **Its own credentials stay local.** `runtime.secrets.vault` is resolved before the rest of the document and only
  from literals, `${file:...}` and `${env:...}`; `NAUTHILUS_RUNTIME_SECRETS_VAULT_...` variables override its
  fields as for every other field. The Kubernetes token file is read again at every login, because the kubelet
  rotates it.
- **TLS.** `tls` takes `ca_file`, `cert` and `key` for a client certificate, `skip_verify`, `min_tls_version` and
  `cipher_suites`, as the other outbound clients do. The files are read at every load. An `http://` address works
  for a development server; loading logs a warning, because the token and the secrets travel in clear text. The
  address carries no credentials. The client follows no redirect, because it would send the token to the new
  address, and it uses the proxy of `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` like the other outbound HTTP
  clients; exclude the Vault host with `NO_PROXY` when the proxy must not see the traffic.
- **Errors name the configuration path, not the secret.** A refused login, a missing secret or key, a denied read
  or an unreachable server fails the candidate like a missing file, and the error names neither the Vault path,
  the key, the address nor what the server answered.
- **The policy needs read access to the referenced paths only**, for example
  `path "secret/data/nauthilus/*" { capabilities = ["read"] }`. A short token TTL on the role is enough, because a
  load takes seconds.

## One source per value, no fallback

A field holds a literal or one reference; two sources are never merged. A reference that cannot be resolved fails
the candidate:

- At start, the instance does not start.
- On a reload, the reload is refused and the active generation stays.
- `POST /api/v1/config/validate` reports it.

There is no fallback to an inline or cached value. The error names the configuration path and the reason, such
as `the file does not exist` or `the file is not readable`. It never repeats the file path or the content.

## Strict mode

```yaml
runtime:
  secrets:
    strict: true
```

In strict mode every secret field is empty or holds exactly one reference as its whole value: `${file:/path}`,
`${vault:<path>#<key>}` (not for a bootstrap value, see below), `${env:NAME}` or `${NAME}`. A literal secret, or text with an embedded placeholder, refuses the candidate, and the
error lists the paths. An installation that moved to references cannot drift back to literals in a secret field.

- A `NAUTHILUS_` environment variable that overrides a secret field, such as
  `NAUTHILUS_STORAGE_REDIS_PASSWORD`, counts as an environment source.
- An inline client secret digest (`client_secret_digest`) is no secret and stays allowed.
- A deprecated `*_file` key (see below) holds a path, not a secret, and stays allowed.
- Strict mode and the counts below cover the secret fields of the schema only. The settings of a native plugin
  module (`plugins.modules[].config`) are opaque to Nauthilus: a password there, such as the one of the ClickHouse
  plugin, is neither counted nor refused, and a file reference there is refused like in any other non-secret
  field. Lua scripts that read credentials on their own are outside it as well.

The configuration view that all native plugins share leaves out every secret field and the settings of every
module; a module reads its own settings from its module view.

## Where secrets come from

`GET /api/v1/config/status` reports a `secrets` block for the active generation:

```json
{
  "generation": 12,
  "secrets": {"strict": false, "inline": 2, "env": 1, "file": 9, "vault": 3,
              "inline_paths": ["auth.backends.ldap.default.bind_pw", "storage.redis.password_nonce"]}
}
```

The counts cover every non-empty secret field. `inline_paths` lists the paths of the inline ones and helps a
migration to references. Only a caller with `nauthilus:config_write` gets it, like the reasons of a reload. The
block never carries a value or a file path. The parts of the status are read one after another; while a reload
publishes a new generation, `generation` and `secrets` can describe neighbouring generations, and a second read
agrees.

## Upgrading a running installation

A version before secret references refuses a document that holds a reference. Upgrade every instance before the
first reference reaches the document; [Upgrading to dynamic configuration](dynamic_configuration_upgrade.md)
describes the order.

## Deprecated `*_file` keys

The reference syntax replaces the secret `*_file` keys. They stay valid; loading logs a warning, and a later
major release removes them.

| Deprecated | Replacement |
|---|---|
| `identity.oidc.signing_keys[].key_file` | `identity.oidc.signing_keys[].key: "${file:/path}"` |
| `identity.saml.key_file` | `identity.saml.key: "${file:/path}"` |
| `runtime.clients.grpc.nauthilus_authorities.<name>.caller_auth.oidc_bearer.static_token_file` | `...static_token: "${file:/path}"` |
| `runtime.clients.grpc.nauthilus_authorities.<name>.caller_auth.oidc_bearer.client_private_key_file` | `...client_private_key: "${file:/path}"` |

A field and its `*_file` key are exclusive. TLS keys, CA bundles and public keys keep their file keys; they are
read as files by the TLS stack and are not deprecated.

## Privileges and chroot

References are read again on every reload, after the process dropped its privileges. A secret file therefore has
to be readable by `runtime.process.run_as_user` and, with `runtime.process.chroot`, has to exist at the same path
inside the chroot. When privileges are dropped, the start reads every file reference once more as the
unprivileged user, also one whose value a `NAUTHILUS_` variable overrides, because every load reads the file
before the override applies. A file that only root can read fails the start, not every later reload. The same
holds for the local files of the Vault provider when the document holds a Vault reference: the Kubernetes token
file and the `tls.ca_file`, `tls.cert` and `tls.key` files, which also have to exist inside a chroot.

## Rotation

Nauthilus reads secret files and Vault secrets at start and on an explicit reload (`SIGHUP`,
`POST /api/v1/config/reload`). It watches neither; a new version of a Vault secret behaves like a changed file.

Nearly every secret sits in a restart-bound part of the process: Redis, LDAP, the routes (frontend encryption
secret, backchannel Basic credentials), the HTTP transport (metrics endpoint password), the remote authority
clients, the native plugin host configuration (ClickHouse password) and the operations diagnostics sources. A
reload compares these parts with the running process before it applies anything. **Once a restart-bound secret has
changed on disk, every reload of that instance is refused until it restarts, including an unrelated policy
change.** The reload result names the restart class.

Rotate in this order:

1. Make the peer accept the old and the new value, where it can (LDAP, Redis ACL, the token endpoint).
2. Deliver the new value to the secret file.
3. Restart the instances promptly, one after another (rolling restart), so that reloads work again.
4. Remove the old value at the peer.

The passwords of the Policy API client profiles sit in the reloadable policy section and rotate with a reload.

Key material is different: replacing `encryption_secret` or `password_nonce` makes stored data unreadable or stored
hashes useless, and signing keys need an overlap period. References deliver these values; rotating them needs its
own procedure.

## Bootstrap values

Values Nauthilus needs before it can reach anything else come only from local sources: a literal, `${file:...}`
or `${env:...}`. A Vault reference is refused for every secret field below

- `storage.redis` (the Redis connection and its key material),
- `storage.etcd` (the managed resource store),
- `runtime.secrets` (the settings of the Vault provider itself), and
- `auth.backchannel` (the management API authentication),

so that an outage of Vault never locks the operator out of the instance and the stores it starts with. The
listener TLS keys are files, not secret fields.
