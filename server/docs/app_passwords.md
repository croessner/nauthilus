# App passwords

An app password is a random password for one device. A user creates it for a mail or calendar program that cannot ask
for a second factor, and can revoke it without touching any other device. The main password then no longer has to be
stored on devices.

## Form

```text
nap-xxxxxxxxxxxxxxxxxxxxccccc
```

| Part | Length | Content |
|------|--------|---------|
| Prefix | 4 | `nap-` |
| Random part | 20 | lower-case Crockford base32 (no `i`, `l`, `o`, `u`), 100 bits from the system random source |
| Checksum | 5 | 25 bits: the leading bits of SHA-256 over a fixed domain string, the prefix and the random part, same alphabet |

The whole password has 29 characters. The page shows it in one piece with a button that copies it.

Recognition is exact and case-sensitive, needs no lookup, and is a pure function of the submitted password. A normal
password is mistaken for an app password only if it has the prefix, the length and the alphabet and also hits the
checksum: one in about 33 million of the passwords that already look like one. A user who sets an app password as the
main password cannot log in with it.

The checksum is not a secret and proves nothing. Anyone can compute a well-formed app password; the hash comparison
decides. A mistyped app password usually fails the checksum and is then checked like a normal password, including the
LDAP bind. A device that keeps retrying it can lock the account in the directory, as with any wrong password today.

## Login

### Place in the request

Brute-force checks, environment sources and policy run as before. The step belongs to the backend provider
(`prepareBackendPlan`, `server/core/authn_candidate_runtime.go`), before the process-local cache and before the
configured backend order.

```mermaid
flowchart TD
  A[Backend provider] --> B{Feature on and form matches?}
  B -- no --> C[Existing path: local cache, cache, backends]
  B -- yes --> D{Login may use app passwords?}
  D -- no --> R[Failed login, counted]
  D -- yes --> E[Backend order without cache]
  E --> F[Backend finds the account without a password]
  F --> G[Backend reads the stored records of this account]
  G --> H{Hash, area and expiry match?}
  H -- yes --> OK[Authenticated]
  H -- no --> R
  E -- backend unavailable --> T[Temporary failure]
```

The step does not add a second pipeline. It derives a plan from the configured one: the `cache` entry and all password
cache metadata are dropped, and the password check of every local backend is replaced by the app password check. The
`remote` backend is exempt (see [Remote backend](#remote-backend)). The existing `VerifyPasswordPipeline` runs that
plan. It keeps its rules: the first backend that finds the user decides, a backend that is not responsible is skipped,
and an outage is a temporary failure, never a wrong password. Accounting, password history, subject sources and the
policy result follow unchanged. Identity lookups and other requests that carry no password check never enter the step.

### Finding the account must not authenticate

A backend is asked for the account with the existing no-password flag. In that mode several places answer
"authenticated" for every user they find: the LDAP bind step, the `test` backend, the identity cache and the pipeline
itself; a Lua script may do the same. Anyone can compute a well-formed app password, so taking over that answer would
open every account. Therefore:

- The flag is set and the password field is cleared only for the duration of the backend call. Both are restored before
  the result reaches the pipeline. This prevents mistakes, it is not isolation: a trusted script can still read the
  original HTTP request.
- The core sets the backend's result to "not authenticated" and changes that only after a stored record matched.
- A required test sends an unknown, well-formed app password to every backend type, including a Lua script that always
  answers "authenticated". It must fail.

### Why no cache takes part

- The Redis password cache keeps one password per account and cache name. While an entry lives, a different password
  ends the login as failed. With two devices and two passwords, the cache would lock out one of them. An entry also does
  not record which area an app password is limited to, and one cache name usually serves several protocols.
- The process-local cache of successful logins would keep a revoked app password alive on each instance.

One property of the request, set from the form of the password, therefore switches off every read and every write of
both caches and of the LDAP identity cache. Revocation takes effect with the next login, apart from replication delay
inside the directory. Open sessions are not closed.

The property depends on the form only, not on the feature switch, because an edge without the section would otherwise
keep a revoked app password in its process-local cache, which also stores results of the `remote` backend:

| Password has the form | Feature | Local backends | `remote` backend | Caches |
|---|---|---|---|---|
| no | on or off | as today | as today | as today |
| yes | off | as today, checked as a main password | forwarded | skipped |
| yes | on | app password check only | forwarded | skipped |

The price is load. Each login costs at least two LDAP searches in the lookup pool, plus group searches where configured,
while many logins with the main password are answered from a cache today. Operators must size the lookup pool for it and
watch it after the start. A short-lived cache per record could follow later if measurements call for it.

### Checks

A login with an app password succeeds only if all of these hold:

1. The login is an ordinary password login. Master-user logins (`user*master`) and the browser login of the identity
   provider (service `idp`, protocols `idp`, `oidc`, `saml`) refuse app passwords before any backend is asked, so an app
   password never stands in for the first factor of a two-factor login. The refusal behaves like an unknown user: it
   produces a failed backend result without an account, so it is counted and policy sees an ordinary failure.
2. The backend finds the account through the user filter of the protocol, as for a normal login.
3. The account may log in at all (see [Backends](#backends) and [LDAP](#ldap)); a lock must not be bypassed.
4. One stored record has the same hash (constant-time comparison), has not expired, and names an area that contains the
   protocol of the request. An unknown record version or area grants nothing.

The refusal reason goes to the log, not to the client. A failed check counts for brute-force protection like a wrong
password, and repeated use of the same revoked password benefits from the same tolerance as a repeated wrong password.
With the feature on, a well-formed app password never reaches a local LDAP bind, so it cannot trigger a lockout in the
directory. Where the password history is active and the account is known, it keeps a digest of the failed password in
Redis as today; with 100 random bits it cannot be reversed.

Environment sources, subject sources and actions see the request as today, including the submitted password. Scripts
that store or send a hash of it keep doing so, which is harmless for a random password.

The final log line says which kind of password was used and, on success, the record ID. A metric counts logins by kind
and result, without the record ID. Neither contains the password or its hash.

### Several protocols in one check

A proxy in front of several products sees one password for a request that may concern mail and calendars alike. It names
the protocols of the other products in `further_protocols` (gRPC, JSON and CBOR; at most eight) next to `protocol`. The
check succeeds if the password is good for at least one of them, and `accepted_protocols` lists those it is good for.
This works for the main password as well.

1. Every named protocol runs its identity lookup without the password. For an app password the lookup finds the account
   only if a stored record passes the checks above for that protocol; the lookup itself never authenticates. These
   lookups do not read the password cache in Redis, which does not know by which protocol it found an account.
2. The first protocol with a match decides. The ordinary login runs once with it, so brute-force protection, policy and
   history see one attempt, and it supplies account and attributes. A person without a mailbox can log in this way
   although the first protocol finds nobody. Without a match the first named protocol answers, which gives the ordinary
   failure.
3. After a success, a further protocol is accepted only if its lookup found the same account with the same unique user
   ID. A backend without that ID never yields more than one accepted protocol.

The checks that belong to a password follow the protocol that decides the login: brute-force buckets, their list of
protocols and `filter_by_protocol`, and policy rules and Lua filters for the authentication. A rule that refuses a further
protocol at the authentication only is not asked. Therefore name every protocol of the products in the brute-force list,
and refuse a protocol for an account through its search or through a rule that also holds for lookups.

A lookup that fails for the moment is not an absence: the whole check ends as a temporary failure. Every named protocol
costs one more lookup, and one more search for an app password.

`no_store` tells the caller that a successful answer must not be kept. It is set for every password with the form, because
such a password can be revoked at any time. gRPC always carries it. JSON and CBOR carry both new fields only if the request
named further protocols, because older callers may refuse fields they do not know.

An edge with the `remote` backend cannot look up which protocols an app password is good for, because the lookup never
carries the password. There an app password works for the first named protocol only. Ask the authority directly instead.

### Remote backend

An edge with the `remote` backend forwards the password unchanged, and the authority runs the step. The edge needs no
stored records and no feature switch for logins; it only skips its caches, as described above. The authority sees the
service `grpc`, so it recognizes a browser login by the protocols `idp`, `oidc` and `saml`. An edge that knows the
feature refuses the browser login itself as well. The record ID appears in the log of the authority only.

## Stored record

One record per app password, as JSON:

```json
{"v":1,"id":"k3f9…","name":"Phone","hash":"<64 hex digits>","areas":["mail"],"created":1798543935,"expires":0}
```

- `hash` is SHA-256 over a domain string, the record ID and the app password. The password has 100 random bits, so a
  slow password hash adds nothing; the ID acts as salt.
- `id` is random and not secret. It names the record in the API, on the page and in logs.
- `expires` is a Unix time; `0` means no expiry.
- Records are read separately and are never placed in the backend result or the user attributes. They cannot reach
  response headers, Lua subjects, policy facts, claims or caches. The configuration check rejects the record attribute
  in every `attribute` list, as a group attribute and in every other mapping, because values read there are copied to
  these places. Lua code with its own LDAP access is trusted, as with TOTP secrets.

The last use of an app password is not stored in this version, because it would mean a write for each login.

## Backends

The core owns the form, the hash, the checks and the record. A backend only stores opaque records through one narrow
interface: list the records of an account, add one, delete one by ID or all. A backend without this interface has no app
passwords: a login with one fails there, and management answers that the backend does not support them.

Skipping the backend's own password check also skips any account check hidden in it. For Lua and plugins the contract
therefore says: the list for a login contains records only if the account may log in. By implementing the interface a
backend takes on that duty.

The limit per account is checked before adding and counts usable records only. Two simultaneous creations can exceed it by one; no lock across backends
is worth preventing that. IDs have 128 random bits. Adding a record that already exists succeeds without a change, so a
retry over gRPC is safe.

| Backend | Records |
|---------|---------|
| LDAP | multi-valued attribute of the user entry |
| Lua | three new optional functions next to the WebAuthn functions |
| Go plugin | new optional interface in `pluginapi/v1`; existing plugins stay source-compatible |
| `remote` | three new RPCs of `IdentityBackendService`, answered by the authority's backend |
| `test` | in memory, for tests and the end-to-end stack |

A new password is generated where the request is served. Only the finished record travels to the backend, so neither the
gRPC interface nor a script or plugin ever sees the plain app password during creation. The authority validates every
record again (version, limits, known areas). It cannot check that the user presented a second factor: the edge is
trusted for that, exactly as it is for storing WebAuthn credentials today.

The bundled Lua proxy backend forwards passwords to another Nauthilus over HTTP. An instance that uses it leaves the
feature off, so the password reaches the other side unchanged; app passwords are managed there.

### Lua

A Lua backend script supports app passwords if it defines these functions. A script without them reports that the
backend does not support app passwords.

| Function | Request fields | Result |
|----------|----------------|--------|
| `nauthilus_backend_get_app_passwords(request)` | `username`, `account`, `unique_user_id`, `app_password_login` | list of records |
| `nauthilus_backend_add_app_password(request)` | the same and `app_password` | nothing |
| `nauthilus_backend_delete_app_password(request)` | the same and `app_password` | nothing |

`app_password` is the whole record. `app_password_login` is `true` while a login is checked; the script then returns
records only if the account may log in. The bundled `server/lua-plugins.d/backend/backend.lua` stores records in the SQL
table `nauthilus_app_password`; its definition stands in that file.

### Go plugins

A backend plugin implements `pluginapi.AppPasswordBackend` with `ListAppPasswords`, `AddAppPassword` and
`DeleteAppPasswords`. The `Login` field of the list request corresponds to `app_password_login`.

### LDAP

The password check of the LDAP backend is replaced as follows:

1. The existing user search runs without the identity cache and yields the DN that today's bind would use.
2. Instead of the bind, one base-scope search reads exactly that entry: the attributes of the protocol, the record
   attribute, and the filter `filter.app_password`. The records are taken out of the answer at once.
3. The identity of the login, groups included, is built from the second answer only.

Reading by DN matters: a user filter can match several entries, for example a catch-all address, and the search result
merges their attributes. Records or an account name taken from it could belong to someone else.

A directory lock often shows only in the bind. The filter `filter.app_password` closes that gap: if the entry does not
match it, the login fails. Which attribute means "locked", "disabled" or "expired" differs between directories, so the
filter is mandatory for every LDAP search that serves an area. For OpenLDAP with the password policy overlay,
`(!(pwdAccountLockedTime=000001010000Z))` refuses accounts locked by an administrator. An operator whose user filter
already covers everything writes `(objectClass=*)` and thereby says so.

New schema elements, next to the existing WebAuthn ones in `contrib/ldap/nauthilus.schema` and `nauthilus.ldif`:

```text
attributetype ( 1.3.6.1.4.1.31612.1.6.1.2 NAME 'nauthilusAppPassword'
  DESC 'Serialized app password record (JSON, hash only)'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )

objectclass ( 1.3.6.1.4.1.31612.1.6.2.2 NAME 'nauthilusAppPasswordAccount'
  DESC 'Account with app passwords'
  SUP top AUXILIARY
  MAY ( nauthilusAppPassword ) )
```

The last search result can be empty for up to the negative LDAP cache time after an administrator unlocks an account;
the login then works at most `negative_cache_ttl` later (20 seconds by default).

The directory ACL must allow only the Nauthilus bind identity to read and write the attribute. In particular the user
must not write it, because that would bypass the second factor.

Management first resolves the entry with the search of protocol `idp`, then reads and writes by DN. If the filter matches
several entries, it takes the one whose `unique_user_id_field` carries the unique user ID of the session. The
administrator API knows no such ID and refuses a name that matches several entries. The object class is added together
with the first record. Adding writes one value; deleting removes the exact stored value. Concurrent changes to other
records do not conflict.

## Configuration

Off by default. Without the section only one thing changes: a password that has the form is not cached.

```yaml
auth:
  app_passwords:
    enabled: true
    max_per_account: 20      # default 20
    max_lifetime: 0s         # 0s: no forced expiry
    areas:
      - name: mail
        label: "Mail"
        protocols: [imap, imaps, pop3, pop3s, sieve, smtp, smtps, submission, jmap]
      - name: calendar
        label: "Calendars and contacts"
        protocols: [caldav, carddav]
  backends:
    ldap:
      search:
        - protocol: [imap, imaps]
          filter:
            app_password: "(!(pwdAccountLockedTime=000001010000Z))"
          mapping:
            app_password_field: nauthilusAppPassword
            app_password_object_class: nauthilusAppPasswordAccount
```

Users choose areas, not protocols, because nobody should have to know the difference between `imap` and `imaps`. An
operator can add a protocol to an area later without new app passwords.

Management uses the search of protocol `idp`; logins use the search of their own protocol. Both need the mapping and
must lead to the same entry, which only the operator can ensure: if they do not, the new password does not work. The
configuration check rejects

- areas without protocols, duplicate names, and the protocols `idp`, `oidc`, `saml` and `account-provider` in an area,
- the record attribute anywhere but in `app_password_field`,
- an LDAP search with the mapping but without `filter.app_password`,
- an area protocol whose LDAP search names a different record attribute than the `idp` search.

It warns when a protocol of an area has an LDAP search without the mapping. Named tenants inherit the section; backends
stay tenant-specific.

## Management

One service in the core implements list, create and delete with all limits. The API and the page are thin callers of it.
Every change is written to the log with account, record ID, actor and result.

### Administrator API

Described in `server/openapi/openapi.yaml`. Accounts are named in the body, not in the path, so they do not appear in
access logs.

| Request | Purpose |
|---------|---------|
| `POST /api/v1/app-passwords/list` | list the records of an account, without hashes |
| `POST /api/v1/app-passwords` | create one; the answer contains the password, once |
| `DELETE /api/v1/app-passwords` | delete one by ID, or all of an account |

Two new scopes, `nauthilus:app_password_read` and `nauthilus:app_password_write`; `nauthilus:admin` includes both. The
answers of the API and of the page carry `Cache-Control: no-store`. The backend is found by looking up the account; the
caller does not name it, unlike in the existing MFA API. A name that matches several entries is refused. Creating a
password for someone means being able to log in as them in the chosen areas, so the write scope must be given out as
sparingly as the scopes that change second factors.

### Self-service

A new page `/mfa/app-passwords`, linked from the self-service home, lists the user's app passwords and creates and
deletes them. It follows the rules of the existing pages: canonical session, CSRF protection, all languages.

- Creating and deleting need a fresh second factor, through the step-up that already protects deleting a factor and
  generating recovery codes. Both become new step-up operations. A user without a second factor sees a page that points
  to the registration.
- Creation also checks that a second factor is registered at that moment. A fresh step-up alone is not enough, because
  the factor may have been removed since.
- Every operation is bound to the tenant, the backend and the unique user ID of the session, not to the login name
  alone.
- The page belongs to the protected self-service group, so the refusal of master-user sessions covers it.
- The new password is shown once, in the answer to the creation request. It is not stored in the session or in Redis.
- A step-up interrupts the creation form. The user returns to the page and submits the form after it, so no form content
  is kept. Submitting the form twice creates two passwords; both appear in the list and can be deleted.

The existing pages are rendered by the server and do not call the HTTP API. The new page does the same. It shares the
service, not the HTTP route, with the administrator API.

## What stays outside

- Changing or resetting the main password does not revoke app passwords, because Nauthilus does not perform that change.
  This matters after a theft: registering the first second factor needs only the main password, so a thief could
  register one and then create app passwords that outlive the reset. **A tool that resets passwords must call the
  delete-all request.** The handbook says so.
- The page does not show when an app password was last used.
- No notification mail on creation.
- Logging in to the self-service page with an app password is impossible by design.
- A user-level HTTP API for programs acting for a user.

## Upgrade

With the feature off, the only effect of the new version is that a password of this form is not cached.

An edge that manages app passwords needs `app_password_read` and `app_password_write` in `allowed_operations`, and its
service token the scopes `nauthilus:app_password_read` and `nauthilus:app_password_write`. Existing backend references
expire and are issued again with the new permissions. Edge and authority name the same areas.

Order of an upgrade: the authority first, then the edge configuration, then the edges. Create no app passwords before
every edge runs the new version, because an older edge caches them like normal passwords. The same holds for a rollback.

## Tests

Unit tests cover the form (including a normal password with the prefix, the wrong length or a wrong checksum), each
check, all cache interactions, backend outage against wrong password, several LDAP entries for one login name, limits,
and records of an unknown version. Contract tests cover OpenAPI, protobuf, Lua and plugin interfaces.

The end-to-end stack (`contrib/identity-proxy-e2e`) runs through an edge and the authority:

- A user with a second factor creates app passwords on the page of `edge-a`; each is shown once, and `edge-b` lists them.
- Creation without a fresh second factor leads to the step-up.
- The app password logs in for a protocol of its area, not for another protocol, and not in the browser login.
- The main password and a second app password keep working next to it.
- With the process-local cache on, a login through each edge fails right after deletion.
- An administrator lists, creates and deletes over the API; a token without the scope is refused.

The `test` backend adopts the first password it sees for a new user as the main password. The scenarios therefore use a
user whose main password is already set.

The stack has a `test` backend, no `cache` backend and no LDAP. Skipping the Redis password cache is a unit test. The
LDAP path is covered by unit tests and checked against a real OpenLDAP with the new schema before a release.
