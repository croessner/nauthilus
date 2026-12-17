# Nauthilus Admin Client

`nauthilus-admin.py` is a dependency-free Python 3 operator client for the
Nauthilus REST backchannel API.

It intentionally keeps secrets out of the repository. Runtime credentials can
come from command-line flags, environment variables, or an env-style file such
as `/etc/nauthilus/admin-client.env` with mode `0600`.

## Configuration

Minimal OIDC client-credentials configuration:

```sh
NAUTHILUS_URL=https://nauthilus.example.invalid
NAUTHILUS_TOKEN_URL=https://nauthilus.example.invalid/oidc/token
NAUTHILUS_CLIENT_ID=...
NAUTHILUS_CLIENT_SECRET=...
NAUTHILUS_CLIENT_AUTH_METHOD=post
NAUTHILUS_SCOPES="nauthilus:authenticate nauthilus:admin nauthilus:security"
```

If the operating host must connect to an internal IP while keeping the public
TLS server name, add a resolve override:

```sh
NAUTHILUS_RESOLVE=nauthilus.example.invalid:443:192.0.2.10
```

## Examples

```sh
./nauthilus-admin.py cache flush alice@example.test
./nauthilus-admin.py cache flush-file users.txt --continue-on-error
./nauthilus-admin.py cache flush-file users.txt --async --wait --live --pending-ok
./nauthilus-admin.py bruteforce list --account alice@example.test --limit 100
./nauthilus-admin.py bruteforce flush --ip 203.0.113.10 --rule rule-a --protocol imap
./nauthilus-admin.py oidc sessions list alice
./nauthilus-admin.py raw GET /api/v1/openapi.json
```

`bruteforce list` requests a bounded page of 100 entries by default. The IP
and account filters apply to separate result sections: `--ip` alone still
lists affected accounts. An unbounded account listing can exceed a reverse
proxy response-header timeout. Use both filters for an incident, or inspect
`page.has_more` and request `--limit 100 --offset 100` (then subsequent
`next_offset` values) for additional pages. A page is not the complete list.
Affected accounts age out: an account stays listed for at least
`auth.controls.brute_force.affected_accounts.retention` (default 24h) after its
last counted failed or blocked request, and while it still has an IP history.

`--account` names are checked literally by default. With `--via-mapping` the
client asks the server to also check the accounts Nauthilus stored for each
login name (`account_resolution: account_mapping`, at most 100 names). The
JSON response stays on stdout; one line per name goes to stderr, leading with
whether brute-force state was found, followed by the mapping status (`mapped`,
`unmapped`, `ambiguous`, or undecided). A stored mapping only exists for names
that were used for a login and is not re-verified against the backend; an
alias that was never used, or a different spelling, is reported as unmapped
and only the literal name is checked. The client exits with status 1 when a
name stays undecided (HTTP 500 body is still rendered), when the server
ignores the mode (older server: only literal names were checked), or when an
older server with request validation rejects it.

```sh
./nauthilus-admin.py bruteforce list --account alias@example.test --via-mapping
```

On a multi-tenant server, `--tenant <name>` restricts `cache flush`,
`cache flush-file`, `bruteforce list` and `oidc sessions list|delete` to one
tenant (`default` names the implicit default tenant). A flush then removes
only that tenant's account mappings, positive-cache entries, account
brute-force state and OIDC tokens; a brute-force listing shows only that
tenant's password-history addresses; the session commands see only that
tenant's sessions. Without `--tenant`, they act on every tenant, and each
listed session names its `tenant`. An unknown tenant is rejected with 400.

```sh
./nauthilus-admin.py cache flush alice@example.test --tenant acme
./nauthilus-admin.py bruteforce list --account alice@example.test --tenant acme
./nauthilus-admin.py oidc sessions delete alice --tenant acme
```

`mfa webauthn` manages the WebAuthn devices of one user through the MFA
backchannel. `list` shows each device with its `id`, name, last use, sign
count and authenticator metadata; `delete` removes one device by `--device-id`
or every device with `--all` (exactly one of both is required). `--backend`
(`lua` or `ldap`) and `--backend-name` select the MFA backend; the server
defaults to the default Lua backend. `--tenant` looks the user up in that
tenant and is sent as `X-Nauthilus-Tenant`; without it the server uses the
listener tenant. Listing needs the `nauthilus:webauthn_read` scope, deleting
`nauthilus:webauthn_write` (or `nauthilus:admin` for both).

```sh
./nauthilus-admin.py mfa webauthn list alice@example.test
./nauthilus-admin.py mfa webauthn delete alice@example.test --device-id 5Wq0...
./nauthilus-admin.py mfa webauthn delete alice@example.test --all --backend ldap
./nauthilus-admin.py mfa webauthn list alice@acme.test --tenant acme
```

Repeated `--resolve` flags replace `NAUTHILUS_RESOLVE`; without CLI overrides,
the process environment takes precedence over the env file. Comma-separated
environment values remain supported.

A secret (`client-secret`, `bearer-token`, `basic-password`) comes from the
first of the command line, the process environment and the env file that names
it, by its value or by its `*-file` form: `--client-secret-file` therefore wins
over a `NAUTHILUS_CLIENT_SECRET` that is set for another instance.

The `raw` subcommand is deliberately included so operators can reach future
backchannel routes before the convenience layer grows first-class subcommands.

## Managed lists

The `lists` commands read and change the named lists that are kept in the
managed resource store. They need `auth.controls.managed_lists.enabled` and
`storage.etcd`. The policy, the brute-force allowlists and the static relay
domains reference a list as `@list.<name>`. A change reaches every instance
without a reload. Lists are global, so no
command takes `--tenant`.

```sh
./nauthilus-admin.py lists list
./nauthilus-admin.py lists show relay_domains
# Create from a file of elements, one per line; the type is fixed from now on
./nauthilus-admin.py lists create relay_domains --type domains --elements-file domains.txt
# Replace every element; the type stays
./nauthilus-admin.py lists replace relay_domains --elements-file domains.txt
# Add or remove single elements; the list is replaced at the revision read
./nauthilus-admin.py lists add relay_domains example.org example.net
./nauthilus-admin.py lists remove relay_domains example.net
./nauthilus-admin.py lists history relay_domains
./nauthilus-admin.py lists rollback relay_domains --to 1234
./nauthilus-admin.py lists delete relay_domains
./nauthilus-admin.py lists export --file lists.json
./nauthilus-admin.py lists import lists.json --prune
```

A list has the type `strings`, `networks` or `domains`. The server stores the
elements in canonical form: a network as its masked prefix, an address in its
standard form, a domain in lower case without a final dot. `add` skips an
element the list already holds in another spelling and `remove` finds it; both
note an element that changed nothing. When another caller changed the list in
between, they read it again, unless `--revision` binds them, and they keep the
description of the list; `replace` sets the description it is given and clears
it without `--description`. An IPv4-mapped address or network counts as the
IPv4 one it maps. Standard input carries either `--data-file -` or
`--elements-file -`, not both. The document of `export` and `import` lists the
lists under `lists`. See `server/docs/managed_lists.md`.

## Managed SAML service providers

The `saml service-providers` commands work like `oidc clients` (below) for the
SAML service providers that are kept in the managed resource store. They need
`identity.saml.managed_service_providers.enabled` and `storage.etcd`. A service
provider is named by its entity ID; the commands send it as the `entity_id`
query parameter, so a URL or a URN needs no escaping on the command line.

```sh
./nauthilus-admin.py saml service-providers list
./nauthilus-admin.py saml service-providers show https://sp.example.test/saml/metadata
# Create from a JSON object; the certificate comes from a PEM file
./nauthilus-admin.py saml service-providers create https://sp.example.test/saml/metadata \
  --data-file sp.json --cert-file sp.pem
./nauthilus-admin.py saml service-providers replace https://sp.example.test/saml/metadata --data-file sp.json
./nauthilus-admin.py saml service-providers history https://sp.example.test/saml/metadata
./nauthilus-admin.py saml service-providers rollback https://sp.example.test/saml/metadata --to 1234
./nauthilus-admin.py saml service-providers delete https://sp.example.test/saml/metadata
./nauthilus-admin.py saml service-providers export --file service-providers.json
./nauthilus-admin.py saml service-providers import service-providers.json --prune
```

The settings carry the keys of `identity.saml.service_providers`, such as
`name`, `acs_url`, `slo_url` and `allowed_attributes`; their URLs and
attributes must lie within the bounds of the file. `replace`, `delete` and
`rollback` read the revision first, as for clients. The document of `export`
and `import` lists the service providers under
`identity.saml.service_providers`. See
`server/docs/managed_saml_service_providers.md`.

## Managed OIDC clients

The `oidc clients` commands read and change the OIDC clients that are kept in
the managed resource store instead of the configuration file. They work on an
instance that has `identity.oidc.managed_clients.enabled` and `storage.etcd`
set; elsewhere the server answers 404. Without `--tenant` they act in the
default tenant.

```sh
# Clients of both owners; file clients are listed by identifier and owner only
./nauthilus-admin.py oidc clients list
./nauthilus-admin.py oidc clients show app-one
# Create from a JSON object; the server generates the secret and shows it once
./nauthilus-admin.py oidc clients create --data-file app-one.json
# Check a request without changing anything
./nauthilus-admin.py oidc clients create --data-file app-one.json --dry-run
# Edit the output of show and send it back
./nauthilus-admin.py oidc clients show app-one > app-one.json
./nauthilus-admin.py oidc clients replace app-one --data-file app-one.json
./nauthilus-admin.py oidc clients delete app-one
# A client that signs in with private_key_jwt: its public key comes from a PEM file
./nauthilus-admin.py oidc clients create --data-file app-one.json --public-key-file app-one.pub.pem
# Change that key: the file takes the place of the key in the settings
./nauthilus-admin.py oidc clients replace app-one --data-file app-one.json --public-key-file new.pub.pem
# New secret: generated by the server, or supplied without an argument
./nauthilus-admin.py oidc clients secret rotate app-one
./nauthilus-admin.py oidc clients secret set app-one --secret-file /run/secrets/app-one
# The newest versions of a client, and back to one of them; the secret stays
./nauthilus-admin.py oidc clients history app-one
./nauthilus-admin.py oidc clients rollback app-one --to 1234 --dry-run
./nauthilus-admin.py oidc clients rollback app-one --to 1234
# All managed clients as one document, and back
./nauthilus-admin.py oidc clients export --file clients.json
./nauthilus-admin.py oidc clients import clients.json --dry-run
./nauthilus-admin.py oidc clients import clients.json
# Make the server equal to the document: also delete what it does not name
./nauthilus-admin.py oidc clients import clients.json --prune
```

The settings are a JSON object with the fields of the API, for example:

```json
{
  "client_id": "app-one",
  "name": "Example application",
  "redirect_uris": ["https://app.example.test/callback"],
  "scopes": ["openid", "profile"],
  "grant_types": ["authorization_code", "refresh_token"]
}
```

A managed client carries the settings of a client of the configuration file,
under the same keys: custom scopes and claims, consent settings, token
introspection, the `client_credentials` and the device grant, and the scopes of
Nauthilus. It is held to the per-client rules of the file and to the bounds of
`identity.oidc.managed_clients`: patterns the file names narrow redirect and
logout URIs, a back-channel logout URI always needs one, and a bound the file
names for grants and scopes narrows them. A
request that breaks a rule is refused with the fields it breaks; the message
names fields and rules and repeats no value.

A service client of the `client_credentials` grant needs no redirect URI:

```json
{
  "client_id": "reporting",
  "scopes": ["nauthilus:config_read"],
  "grant_types": ["client_credentials"]
}
```

It signs in with the generated secret, or with its key alone: set
`token_endpoint_auth_method` to `private_key_jwt` and pass `client_public_key`.

A caller hands on only the scopes of Nauthilus it holds itself. A credential
with `nauthilus:config_write` creates the client above only if it also holds
`nauthilus:config_read`; `nauthilus:admin` and the unrestricted credential hand
on every scope. A write that would hand on more is refused with HTTP 403 and
the problem type `forbidden-client`; the rule holds for `replace`, the `secret`
commands, `import` and `rollback` as well.

Secrets:

- A client that signs in with a secret and is created without `--secret-file` or `--ask-secret` gets
  a secret the server generates. The answer of `create` and of `secret rotate`
  shows it once; the server keeps only its digest, and no command reads a
  secret back.
- A supplied secret has at least 32 characters. It comes from a prompt
  (`--ask-secret`, or `secret set` without options), from a file, or from
  standard input with `--secret-file -`, and is never an argument. `--data`
  refuses a `client_secret` field for the same reason; a settings file may
  carry one.
- `replace` keeps the secret. Use the `secret` commands to change it.

`replace` and `delete` are conditional: the command reads the revision of the
client first and sends it as `If-Match`, so that a change made in between is
refused with `revision-mismatch` instead of being overwritten. `--revision N`
names the revision instead, for example the one a script read earlier.

`delete` ends the client at once: its tokens and the consents users gave it are
no longer accepted. The identifier stays unusable for the grace period of the
instance (`deletion_grace_period`, 15 minutes by default); a `create` in that
time is refused and names the time the identifier is free.

`export` fetches the managed clients of a tenant as one JSON document in the
syntax of the configuration file (`identity.oidc.clients`). It carries the
digests of the client secrets and no secret, so a confidential client keeps its
secret through an export and an import. `--file` writes the document for its
owner alone (mode 0600) and replaces an existing file as a whole; without it the
document goes to standard output. Clients of the configuration file are no part
of it.

`import` sends such a document, from a file or from standard input with `-`.
The server creates the clients it does not hold, replaces those that differ and
leaves the others alone; the document decides, whatever another caller stored
in the meantime (a change stored a moment before that the instance has not
seen yet can escape one run; the next run catches it). `--prune` also deletes the managed clients the document does
not name, and all of them when its client list is empty. `--dry-run` reports
what would happen and changes nothing. A document that breaks a rule changes
nothing either: the error lists the fields by their place, such as
`identity.oidc.clients[3].redirect_uris[0]`. A JSON text that names a key
twice is refused before anything is sent, for `import` as for `create` and
`replace`: the parser would keep the last one, and a repeated, empty client
list would prune everything.

An import is a series of single writes, not one transaction. The server cuts a
long one short after a few seconds, and stops it when the store stops
answering; the command repeats it as long as clients were skipped and the last
run made progress, in at most 100 requests, and says so; a run that only failed
clients is not repeated. A client that cannot be stored,
for example because a deleted client still holds its identifier, does not stop
the others. When clients are left in the end, the command prints the report,
names the clients that failed and counts those it did not get to on standard
error, and exits with status 9. Running the same import again finishes the work. A client that
an import creates is a new client: the secret works as before, tokens and
consents of an earlier client of that identifier do not, except what was issued
up to a minute before the import; after the loss of the store, import two
minutes later or more.

Reads need `nauthilus:config_read` or `nauthilus:config_write`, writes need
`nauthilus:config_write`; `nauthilus:admin` includes both. `export` counts as a
write, because of the digests.

## Client secret digest

`oidc clients digest` prints the value of the configuration key
`client_secret_digest` for a client secret, so that a configuration can carry
the digest instead of the secret (`sha256:` and the hexadecimal SHA-256
digest). The digest is computed locally: no server is contacted, and the
management configuration and its credentials are not read.

The secret is never an argument, which would leave it in the shell history
and the process list. Without options the command asks for it twice without
echo. `--secret-file FILE` reads it from a file and `--secret-file -` from
standard input, which must not be a terminal. The bytes are hashed as they
are, except for one line break at the end, which the command leaves out and
reports on stderr. An empty secret has no digest.

The server compares the secret byte for byte and trims nothing. The command
therefore warns on stderr when the secret still contains a line break or
control character, starts with a byte order mark, or has white space at its
edge: a client that reads or trims its secret differently would present
another value. Pipe only the line that holds the secret.

```sh
./nauthilus-admin.py oidc clients digest
./nauthilus-admin.py oidc clients digest --secret-file /run/secrets/m2m-client
pass show nauthilus/m2m-client | head -n 1 | ./nauthilus-admin.py oidc clients digest --secret-file -
```

A plain digest is only as strong as the secret behind it: use a long random
secret, for example `openssl rand -hex 32`. A secret of letters and digits also
needs no encoding when a client sends it with HTTP Basic.

## Reputation administration

The existing client also supports the optional native reputation Management
API. These operations require a backchannel bearer token with `nauthilus:admin`;
Basic backchannel credentials and Policy-resource tokens cannot authorize them.
The server derives the audit actor from the authenticated identity.

```sh
./nauthilus-admin.py reputation lookup ip 192.0.2.8
./nauthilus-admin.py reputation lookup account --subject-file /run/private/account.txt
./nauthilus-admin.py reputation override put ip 192.0.2.8 --band blocked --ttl-seconds 3600 --reason incident --origin operator --audit-id ticket-123
./nauthilus-admin.py reputation override delete ip 192.0.2.8 --previous-audit ticket-123 --reason resolved --origin operator --audit-id ticket-124
./nauthilus-admin.py reputation override import /run/private/static-import.json
./nauthilus-admin.py reputation allocation status
./nauthilus-admin.py reputation allocation drain --reason key_rotation --origin operator --audit-id rotation-123
```

Subjects are sent only in JSON bodies. `--subject-file` keeps the subject out of
process arguments and shell history. No command offers enumeration or storage
key access. Override lifetime is mandatory: `--ttl-seconds 0` explicitly means
no expiration. Replacing an existing override requires `--previous-audit`;
`--slot previous` explicitly addresses the previous subject-key generation.

`override import` applies the `overrides` of a `reputation-static-import.v1`
artifact written by `scripts/convert-static-reputation.py`. The whole artifact
is validated first (schema, exact entry fields, kind, band, audit fields,
`expires_at`, duplicate subjects); any problem aborts the import with the
offending `overrides[N]` indices and nothing is sent. Each valid entry becomes
one `override put` to the active slot: `ttl_seconds` is computed as
`expires_at - now` immediately before its request, `expires_at: 0` maps to
`ttl_seconds: 0` (non-expiring), and entries whose expiry has already passed are
skipped and reported as `skipped-expired`. The artifact `creator` is ignored
because the server records the authenticated token identity. The import does
not send `previous_audit`, so replacing an existing override still requires an
explicit `override put --previous-audit`. The `ip_override_networks` section
is reputation configuration input and is not applied by the client. Artifacts
written by earlier converter versions may also carry `identity_contracts` and
`policy_rules`; the client accepts and ignores them.

Entries are applied sequentially without retries. Each entry produces a result
line on stderr (`applied`, `skipped-expired`, `failed` with the reason, or
`not-attempted`) and a JSON summary on stdout. The first failure stops the
import unless `--continue-on-error` is given; any failed entry makes the command
exit non-zero.

The client does not retry mutations. On a transport error, timeout or uncertain
response, inspect lookup/status before repeating the same change. Drain retry
requires the same authenticated actor and audit fields. The server verifies
primary state before acknowledging success; the receipt is the latest retained
change, not a complete event history. Allocation rotation additionally requires
all 16 shard fences, the maximum retention wait and, after interruption, explicit
server `allocation_maintenance` configuration. See the
[reputation operator guide](../plugins/reputation/README.md#identifier-rotation-and-allocation-drain).

On the managed mailhost, the canonical installation is `/usr/local/sbin/auth-cli`.
`auth-cli-prod` selects the host-local `/etc/nauthilus/admin-client.env` file;
updating the client does not replace that wrapper, credentials or token cache.
The new commands return 404 until the server-side reputation plugin is deployed.

## Configuration state and control

The `config` commands read the configuration state of one instance and make it
check or reload its configuration document. They return no configuration
content. Each command acts on the instance that answers the request: behind a
load balancer, address every instance on its own.

```sh
# Active configuration generation and the result of the last reload
./nauthilus-admin.py config status
# Would a reload publish the document on disk? Nothing is changed.
./nauthilus-admin.py config validate
# Reload the document, like SIGHUP, and get the result
./nauthilus-admin.py config reload
```

`config validate` and `config reload` need `nauthilus:config_write`.
`config status` needs `nauthilus:config_read` or `nauthilus:config_write`; the
reasons of the last reload (`errors`) are shown only with the write scope,
because they are error text of the document, of plugins, and of components.
`nauthilus:admin` includes both scopes, `nauthilus:security` neither. The
unrestricted Basic credential (`auth.backchannel.basic_auth.username`) passes
every management scope check and can therefore reload as well. An entry point
that belongs to one tenant, through a pinned listener or a tenant host name,
refuses the commands, because the configuration belongs to the whole process.

`validate` runs every step of a reload up to the commit: the document is
decoded and validated, compared with the configuration the process started
with, checked by the reloadable native plugins, and the policy generation is
prepared and discarded. It is no reload: nothing is published, the last reload
result stays as it is, and native plugins count no reload for it.

The report names every restart-bound configuration class of the restart
baseline in which the document differs from the configuration the process
started with, not only the first one; a restart-bound change that a native
plugin declares appears in `errors` only. Such a document is not published.
`restart required` means that every reason found is a restart-bound change. It
does not promise that a restart accepts the document: a restart-bound document
is refused before its policy is prepared, so check the document again after
the restart-bound part is settled, or start the instance with it in a test
environment. A document that is invalid and also changes restart-bound
configuration is `rejected`, with the classes listed.

`duration_seconds` is the time the instance held its operations gate. A
validation holds it like a reload; reloads, restarts, and other validations
wait for it. A reload runs to its end on the server even when the client gives
up: with the default `--timeout`, a reload that takes longer ends the command
with exit code 1, and `config status` shows its result afterwards.

| Exit code | Meaning |
| --- | --- |
| 0 | The document is valid (`validate`) or is the active configuration (`reload`) |
| 6 | Restart required; nothing was published (HTTP 409) |
| 7 | Rejected: the document is invalid; nothing was published (HTTP 422) |
| 8 | Applied with errors: the document is active, but a component failed to apply it |
| 1 | Any other error |

The report is printed on standard output for every one of these outcomes; the
reasons are repeated as notes on standard error.

## Support history

The `support` commands are read-only lookups in the recorded authentication
history and brute-force ban history. Each command sends one `POST` with a JSON
body to `/api/v1/support/...`; logins, accounts, addresses and filters never
appear in the URL.

They require the `nauthilus:history_read` scope. `nauthilus:history_detail`
grants the same complete history access and is kept so existing grants keep
working; `attempts detail` works without `--login`/`--account` with either
scope. Both a backchannel bearer token and a scoped Basic
credential (`auth.backchannel.basic_auth.users`) may hold these scopes; the
server rejects the unrestricted Basic credential and callers that only hold
`nauthilus:admin`. With OIDC client credentials, request the scopes explicitly,
for example `NAUTHILUS_SCOPES="nauthilus:history_read nauthilus:history_detail"`.
With `--basic-user`, the scopes are the ones configured for that user on the
server.

```sh
# Attempts of one login during the last two hours
./nauthilus-admin.py support attempts search --login alice@example.test --since 2h
# One attempt; --around is any instant of it, for example started_at from the search
./nauthilus-admin.py support attempts detail --attempt-id fl1.0123456789abcdef0123456789abcdef \
  --around 2026-11-17T08:15:02Z --login alice@example.test
# Telephone support: why was the attempt rejected, and which recorded attempts fed the ban
./nauthilus-admin.py support attempts search --login kunde@example.test --since 30m \
  --client-ip 203.0.113.42 --include-ban-context --response-mode compact
# Bans of one client IP during the last week, all pages
./nauthilus-admin.py support bans search --ip 203.0.113.10 --since 7d --all
./nauthilus-admin.py support bans search --network 203.0.113.0/24 \
  --from 2026-11-01T00:00:00Z --until 2026-11-08T00:00:00Z --audit-reference INC-4711
```

The window is either `--since DURATION` (`30m`, `2h`, `7d`; from now minus the
duration until now) or both `--from` and `--until` as RFC3339 timestamps. It
must not exceed 31 days and `--from` must be earlier than `--until`; the client
checks this locally. `--limit` accepts 1-50 attempts or 1-20 bans per page.
`--cursor` continues from the `next_cursor` of an earlier page with the same
query. `--all` follows `next_cursor` for at most 20 pages and prints one merged
answer: attempts deduplicated by `attempt_id`, bans by `ban_ref`, the other
blocks from the last page (the `history` block stays `partial` if any page was
partial), plus `"pages": n`. If 20 pages are not enough, a stderr warning names
the cursor to continue with. `--audit-reference` (`[A-Za-z0-9._:/-]{1,64}`)
links the lookup to a ticket in the server audit log.

`attempts search --include-ban-context` asks the server to link every
brute-force rejected attempt to the recorded ban effective at that time
(`ban_contexts`, with attribution codes and evidence limits); `--response-mode
compact` asks the server for `attempt_summaries` instead of full attempts
(`attempts` is then empty), `--response-mode detailed` for the full answer. Both
are server-side API parameters sent in the body; they never change the token's
rights. With `--all`, `attempt_summaries` are deduplicated by `attempt_id` and
`ban_contexts` by `request_id`; a partial `ban_history` block prints a stderr
warning but does not change the exit code.

| Exit | Meaning                                                                   |
|------|---------------------------------------------------------------------------|
| 0    | processed and `history.availability` is `available`                       |
| 3    | processed, but history is `partial`; a stderr warning lists `history.conditions` |
| 4    | history unavailable or busy (HTTP 503 or 429)                             |
| 5    | query too broad (HTTP 422); narrow the window or add filters              |
| 1    | any other error: local validation, HTTP 400/401/403/500, transport errors |
| 2    | command-line usage error                                                  |

The JSON `error.code` decides the exit code when the server sends one; the
message text is only displayed. A login failure recorded in the history is data,
never a non-zero exit by itself. An empty search result (or a detail lookup
without an attempt) prints a stderr note with `result_basis` and
`history.conditions`: it does not prove that no login or ban happened, because
history delivery is not guaranteed to be complete.

`attempts search` and `attempts detail` accept `--summary`, a local text
rendering of the JSON answer (it does not replace `--response-mode`): instead of JSON they
print a header line (`result_basis`, `availability`, `completion_since`), one
line per attempt with `outcome/outcome_basis`, `final`, `progress`, the four
steps (`primary/second_factor/code_issuance/code_redemption`), the OIDC
`completion` state and `authentication`, finding codes and known gaps, and for
`detail` one line per event with stage, code, the stored decision status
(`answered`, `message`) and the committed `transport` status. A field the answer
does not carry, for example in an answer of an older server, prints as `-`; it
never defaults to a success. Read the OIDC fields as follows: `completion=tokens_issued`
means Nauthilus redeemed the code and issued tokens (its part is complete; a
webmail session is not observed), `redemption_pending` and
`code_expired_redemption_not_observed` mean no redemption was observed (never
proof of an abort), `not_recorded` means the flow predates completion
recording. `answered=200 message="OK"` is the stored host decision status, not
the HTTP status the browser received (`transport`, for example 302). Compact
answers print one line per `attempt_summaries` entry, and every ban context
prints a `ban-context` line followed by one `ban` line with network, rule,
activation, planned end, end reason, relation, attribution code, other
contributors, subject and other-account counts, completeness, and limitations.

The JSON output always carries the complete answer. A `jq` view of the same
fields that also copes with older answers:

```sh
./nauthilus-admin.py --output json support attempts search --login alice@example.test --since 2h |
  jq -r '.attempts[] | [.attempt_id, .outcome, .outcome_basis, .progress,
         (.completion.state // "-"), (.completion.authentication // "-"),
         ((.recording.known_gaps // []) | join(",") | if . == "" then "-" else . end)] | @tsv'
./nauthilus-admin.py --output json support attempts detail --attempt-id fl1.0123456789abcdef0123456789abcdef \
  --around 2026-11-17T18:34:56Z --login alice@example.test |
  jq -r '.attempt.events[] | [.sequence, .stage, .code, (.decision.answered_status_code // "-"),
         (.decision.answered_status_message // "-"), (.context.transport_status // "-")] | @tsv'
```

The managed mail stack may run an older or backported copy of this client (see
`/usr/local/sbin/auth-cli` above). The `support` commands exist only in this
owner-repository client. Syncing a deployed copy is a separate, deliberate
step; changing this file does not install or overwrite any live copy.

Run the hermetic client contracts with
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s contrib/client -p 'test_*.py'`.
