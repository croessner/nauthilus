# Secret References

A secret field of the configuration document can hold a reference instead of the secret itself. Nauthilus
resolves the reference when it loads the document, at start and on every explicit reload. The secret stays out of
the document, out of Git and out of ConfigMaps, and any secret manager that writes files delivers it: Vault Agent,
External Secrets Operator, a CSI secret driver, SOPS, or a plain Kubernetes secret.

References are optional per installation and per value. A document without references loads as before.

## Syntax

| Reference | Resolves to | Where it is accepted |
|---|---|---|
| `${file:/run/secrets/redis}` | The content of the file | Secret fields only, as the whole value |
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

`${vault:...}` and other provider names are refused today. A built-in Vault and OpenBao provider may follow on
demand; it would never deliver a bootstrap value.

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
`${env:NAME}` or `${NAME}`. A literal secret, or text with an embedded placeholder, refuses the candidate, and the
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
  "secrets": {"strict": false, "inline": 2, "env": 1, "file": 9,
              "inline_paths": ["auth.backends.ldap.default.bind_pw", "storage.redis.password_nonce"]}
}
```

The counts cover every non-empty secret field. `inline_paths` lists the paths of the inline ones and helps a
migration to references. Only a caller with `nauthilus:config_write` gets it, like the reasons of a reload. The
block never carries a value or a file path. The parts of the status are read one after another; while a reload
publishes a new generation, `generation` and `secrets` can describe neighbouring generations, and a second read
agrees.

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
before the override applies. A file that only root can read fails the start, not every later reload.

## Rotation

Nauthilus reads secret files at start and on an explicit reload (`SIGHUP`, `POST /api/v1/config/reload`). It does
not watch them.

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

Values Nauthilus needs before it can reach anything else, such as the Redis and etcd credentials, the listener TLS
keys and the management API authentication, come only from local sources: a literal, `${file:...}` or
`${env:...}`. A networked provider would never deliver them.
