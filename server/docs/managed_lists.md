# Managed Lists

A managed list is a named list of strings, networks or domains that is created and changed through the
management API while Nauthilus runs. It lives in the [managed resource store](managed_resource_store.md), like a
[managed OIDC client](managed_oidc_clients.md), and the API, the revisions, the history and the documents work
the same way. The policy, the brute-force allowlists and the static relay domains reference a list by its name,
so an operator changes what they admit without a reload. This page describes what is particular to lists.

Managed lists are opt-in. An instance without `auth.controls.managed_lists.enabled` has none, the routes of the
list API answer `404`, and nothing on this page affects it.

## What a managed list is

A list has a name, a type, an optional description and its elements:

- **Its name references it.** A name starts with a lower-case letter and holds at most 64 lower-case letters
  and digits, joined by single underscores (`relay_domains`, `vip_users_2`). A name is no secret: audit lines
  name a list by it, and name a refused name `(invalid)` instead of repeating it.
- **Its type is fixed.** `strings` holds exact strings of 1 to 255 bytes without control characters, compared
  exactly, including case. `networks` holds IPv4 and IPv6 addresses and networks. `domains` holds domain names
  of at least two labels, compared without regard to case and a final dot. The type is set when the list is
  created; a replace that names another type is refused, and a replace that names none keeps it. To change the
  type, delete the list and create it anew under another name, or under the same name after its grace period.
- **Its elements are stored in canonical form.** A network is stored as its masked prefix (`10.1.2.3/8` becomes
  `10.0.0.0/8`), an address in its standard form, a domain in lower case without a final dot. An IPv4-mapped
  IPv6 address or network is stored as the IPv4 one it maps (`::ffff:192.0.2.0/120` becomes `192.0.2.0/24`),
  because a client address is compared that way. The API brings every element to this form before it checks
  and stores it, so two spellings of one element in one write are a duplicate and refused, and a list never
  holds two spellings. A network with a zone is refused. The operator client compares elements in this form
  when it adds or removes them, and sends them as they were given.
- **Its size is bounded.** A list holds at most `max_elements` elements, 10000 by default and at most 20000,
  and its record with its history has to fit one value of the store, 1 MiB. A list of long elements meets that
  limit earlier and is refused with `invalid-list`.
- **It is global.** Lists belong to the default tenant, like the controls that read them. A request that names
  another tenant, or arrives on a listener pinned to one, answers `404 managed-lists-disabled`. The configuration file holds no lists, so every list is
  managed and no name is owned by the file.

## Configuration

```yaml
storage:
  etcd:
    endpoints: ["etcd-0:2379", "etcd-1:2379", "etcd-2:2379"]

auth:
  controls:
    managed_lists:
      enabled: true
      # max_elements: 10000
      # deletion_grace_period: 15m
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Switches managed lists on. Needs `storage.etcd.endpoints`. |
| `max_elements` | `10000` | The most elements one list holds, 1 to 20000. |
| `deletion_grace_period` | `15m` | How long the name of a deleted list stays unusable. |

The three keys take effect at the next start: a reload that changes them is refused and reports the class
`managed lists`. While managed lists are off and stay off, a change of `max_elements` or
`deletion_grace_period` changes nothing and is not refused. A configuration that references a list while managed lists are off is refused at load and at
reload, because the reference would read an empty list for good.

## Referencing a list

Every reference takes the form `@list.<name>`. A reference does not need the list to exist: the file is loaded
and reloaded without it, and each consumer reads the list from the copy of the store whenever it needs it. A
change of a list reaches every instance as soon as its copy applies the change, usually within a second, without
a reload.

### Policy

`in` and `not_in` take a `strings` list, `cidr_contains` takes a `networks` list. The fact is a string fact in
each case.

```yaml
policy:
  namespaces:
    mail:
      policy_sets:
        default:
          rules:
            - name: deny_unlisted_country
              checkpoint: final_decision
              if: {attribute: environment.mail.country, not_in: "@list.allowed_countries"}
              then: {decision: deny}
            - name: permit_office
              checkpoint: final_decision
              if: {attribute: auth.client.ip, cidr_contains: "@list.office_networks"}
              then: {decision: permit}
```

A rule whose condition references a list that is missing or of another type cannot be decided. Rule selection
stops at that rule and the decision is `indeterminate` with the status `evaluation_failed`, whatever the logic of
the condition says: neither `not_in` nor `not` turns a missing list into a match, another branch of `any` that
matches does not decide the rule either, and no later rule wins over it. A scheduler guard or a named condition
over such a list is unknown, as for a missing fact. Observe-only policy sets record no rule then. All rules and
guards of one decision read one state of a list: a change of the list in the middle of a decision reaches the
next decision.

### Brute-force allowlists

`auth.controls.brute_force.ip_allowlist` and the account allowlists under `auth.controls.brute_force.allowlist`
take references to `networks` lists beside addresses and networks:

```yaml
auth:
  controls:
    brute_force:
      ip_allowlist:
        - "192.0.2.0/24"
        - "@list.office_networks"
      allowlist:
        monitoring-account:
          - "@list.monitoring_networks"
```

A client is allowed when an address, a network or a network of a referenced list contains its address. A list
that is missing or of another type admits nobody. A hit of an address or network of the file is cached for one
second; a hit of a referenced list is not cached, so a change or a delete of the list counts from the next
login on.

### Static relay domains

`auth.controls.relay_domains.static` takes references to `domains` lists beside domain names:

```yaml
auth:
  controls:
    relay_domains:
      static:
        - example.test
        - "@list.hosted_domains"
```

The domain of a login name is known when it equals a domain name without regard to case or is an element of a
referenced list. A list that is missing or of another type knows no domain, so its logins are treated as
unknown domains.

The RBL allowlists and the relay domain allowlist take no list references.

## List API

The routes are described in `server/openapi/openapi.yaml`. Reads need `nauthilus:config_read` or
`nauthilus:config_write`, writes and the document need `nauthilus:config_write`; `nauthilus:admin` includes
both.

| Method and path | Purpose |
|---|---|
| `GET /api/v1/lists` | List the lists in pages (`after`, `limit`), each with its type, description and `element_count`, without its elements. |
| `POST /api/v1/lists` | Create a list under the `name` of the body. `201` with `Location` and `ETag`. |
| `GET /api/v1/lists/{name}` | Read one list with its elements. |
| `PUT /api/v1/lists/{name}` | Replace its settings and elements. Needs `If-Match`. A body without `name` takes the one of the path, one without `type` keeps the stored type. |
| `DELETE /api/v1/lists/{name}` | Delete it. Needs `If-Match`. |
| `GET /api/v1/lists/{name}/history` | List the versions the store keeps of it. |
| `POST /api/v1/lists/{name}/rollback` | Restore the elements of an earlier version (`{"revision": <n>}`). Needs `If-Match`. |
| `GET /api/v1/lists-export` | All lists as one document. |
| `POST /api/v1/lists-import` | Bring them to the state of a document (`prune`, `dry_run`). |

- **Bodies.** A create, a replace or a rollback takes at most 1 MiB, the size of one value of the store, so a
  list of the largest size fits one request; an import takes more, see below. A create, a replace and every
  list of an import name `elements`: an empty list is `[]`, and a write without them or with `null` is refused
  with `invalid-list`, so a forgotten field never empties a list.
- **Revisions, read your write, dry run, history and rollback** work as for managed clients; see
  [managed_oidc_clients.md](managed_oidc_clients.md#client-api). A list holds no secret, so a rollback restores
  the elements as they were. A rollback to a version of another type is refused, like a replace.
- **Documents.** The document is JSON, `{"lists": [...]}`, with the keys of the API. The import takes at most
  8 MiB and 10000 lists, refuses a document that breaks a rule anywhere with the fields by their place
  (`lists[3].elements`), refuses two entries that name one list and an entry that changes the type of a stored
  list, and reports every list by its name. Its outcomes, its time limit, pruning and repeating are those of the
  import of managed clients; see [managed_oidc_clients.md](managed_oidc_clients.md#export-and-import).
- **Problems.** An error is an RFC 9457 problem document. A problem names fields and rules and never repeats an
  element of the request; the report of an import names every list by its name.

| Problem | Status | Meaning |
|---|---|---|
| `managed-lists-disabled` | 404 | Managed lists are off, the request names another tenant, or the instance has no store. |
| `list-not-found` | 404 | No list with this name. |
| `invalid-list` | 422 | The settings break a rule or a bound; see `errors`. |
| `list-exists` | 409 | A list with this name exists. |
| `list-deleted` | 409 | The name was deleted and is not free before `free_at`. |
| `revision-required` | 428 | The write needs `If-Match`. |
| `revision-mismatch` | 412 | The list changed since the revision of `If-Match`. |
| `revision-not-applied` | 412 | The instance has not applied `min_revision` yet. |
| `store-unavailable` | 503 | etcd did not answer in time; read the list before repeating a write that is not conditional. |
| `import-incomplete` | 409, 503 | An import left lists failed or skipped. The problem carries the report. |

The operator client `contrib/client/nauthilus-admin.py` covers the API with `lists list | show | create |
replace | delete | history | rollback | export | import`, and adds or removes single elements with `lists add`
and `lists remove`: it reads the list, changes its elements and replaces it at the revision it read, and reads
it again when another caller changed it in between. See its README.

## Deleting a list

A delete ends the list on every instance as soon as its copy of the store applies the change. From then on the
consumers read it as missing: a policy rule over it is indeterminate, an allowlist over it admits nobody, and
relay domains over it know no domain. Remove the references first when that is not wanted. The name stays
unusable for `deletion_grace_period`; a create in that time answers `list-deleted`.

While etcd is away, the consumers read the lists from the copy of the instance; a write answers
`503 store-unavailable` with `Retry-After`.

## Observing

| Metric | Meaning |
|---|---|
| `managed_lists` | Managed lists in the copy of this instance. |
| `managed_list_tombstones` | Deleted lists whose name is not free yet. |
| `managed_list_writes_total{operation,outcome}` | Writes this instance handled, labelled as for managed clients. |
| `managed_list_unresolved_references_total{consumer,reason}` | Reads of a reference that found no live list (`missing`) or a list of another type (`wrong_type`), by `consumer`: `policy`, `brute_force` or `relay_domains`. |

A rising `managed_list_unresolved_references_total` means a reference reads nothing: the policy answers
`indeterminate` for its rule, an allowlist admits nobody, or relay domains reject the domains of the list.

`GET /api/v1/config/status` reports the references of the active configuration to lists that do not exist
under `managed_lists`, also while no request reads them: `missing` counts them, and a caller with
`nauthilus:config_write` reads each in `missing_references` with its place (`policy`, or the path of the auth
control, the account allowlists together as `auth.controls.brute_force.allowlist`) and the name of the list. A
reference to a list of another type shows only in the metric, because the place does not fix one type.

Every write leaves one line at level `notice` with the message `Managed list write`: the operation, the outcome,
the name of the list, the caller, the revision it expected and the revision of the store after it. An import
leaves `Managed list import`, an export `Managed list export`. A record an instance refuses shows in
`managed_store_skipped_records` and in `GET /api/v1/config/status`.

## Tests

`go test -short ./server/managedlist/...` covers the rules and the service over a store in memory,
`server/handler/api/v1` the API, `server/app/policyfx` a policy decision over a list that is missing, created
and changed, and `server/core` the brute-force allowlists and the relay domains over lists. The identity-proxy
E2E stack runs a list through the Python client against both instances; see
`contrib/identity-proxy-e2e/README.md`.
