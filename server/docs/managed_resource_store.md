# Managed Resource Store

Managed resources are configuration objects that are written through the management API while Nauthilus runs,
instead of in the configuration file. They live in etcd. This page describes the store itself: how an instance
connects to it, what it does at start and while etcd is away, and how its state is observed. The resource kinds
that use the store have pages of their own: [managed OIDC clients](managed_oidc_clients.md),
[managed SAML service providers](managed_saml_service_providers.md) and [managed lists](managed_lists.md).

The store is opt-in. An instance without `storage.etcd.endpoints` needs no etcd, starts no connection, exports no
store metrics, and is not affected by anything on this page. [Upgrading to dynamic
configuration](dynamic_configuration_upgrade.md) gives the order in which a running installation turns the store and
the resource kinds on.

## Configuration

```yaml
storage:
  etcd:
    endpoints:
      - "https://etcd-0.example.org:2379"
      - "https://etcd-1.example.org:2379"
      - "https://etcd-2.example.org:2379"
    root: "/nauthilus/"
    username: "nauthilus"
    password: "..."
    tls:
      enabled: true
      ca_file: "/etc/nauthilus/etcd/ca.pem"
      cert: "/etc/nauthilus/etcd/client.pem"
      key: "/etc/nauthilus/etcd/client.key"
    dial_timeout: 5s
    request_timeout: 5s
    start_timeout: 2m
```

| Key | Default | Meaning |
| --- | --- | --- |
| `endpoints` | none | Client addresses of the cluster members: all as `host:port`, or all as `http://host:port`, or all as `https://host:port`. A path, a user, a fragment, a missing port or a mix of the forms is refused. Setting it turns managed resources on. |
| `root` | `/nauthilus/` | Key prefix of this installation. An absolute path of segments made of letters, digits and `._~-`, without the segments `.`, `..`, `tenants` and `history`. Two installations that share one cluster need roots of which neither lies inside the other. |
| `username`, `password` | none | etcd user for password authentication. Both or neither. |
| `tls` | off | Transport settings as for the other outbound connections: `ca_file`, `cert` and `key`, minimum version, cipher suites. A client certificate and a user can be combined. TLS settings without `tls.enabled` are refused, and so is an `http://` endpoint with it. |
| `dial_timeout` | `5s` | Time budget of one connection attempt, at most one minute. |
| `request_timeout` | `5s` | Time budget of one read or write, at most one minute. |
| `start_timeout` | `2m` | How long a starting instance waits for its first complete read of the store, at most one hour. |

Any other key of the section without `endpoints` is a configuration error, so that a half-written section cannot
leave the feature off without a word.

### Transport security

The form of the endpoints and `tls.enabled` decide whether the connection is encrypted:

| Endpoints | `tls.enabled` | Connection |
| --- | --- | --- |
| `host:port` | off | Plain text. |
| `host:port` | on | TLS with the settings of `tls`. |
| `https://host:port` | off | TLS, verified against the trust anchors of the system. |
| `https://host:port` | on | TLS with the settings of `tls`. |
| `http://host:port` | off | Plain text. |

On a plain-text connection the etcd password and every record travel unencrypted. Nauthilus accepts that, because
a service mesh may encrypt below it, and logs a warning at every start when a password is set. Use TLS wherever the
network does not encrypt for you.

The section is bootstrap configuration: the process needs it to reach the store, so it is read from the file and
the environment only. Every key of it, and the content of its TLS files, belongs to the restart class
`managed resource store`. A reload that changes one of them is refused with that class, and the change takes effect
with a restart.

## Keys

Every record has one key below the root:

```
<root>tenants/<tenant>/<kind>/<identifier>
```

The default tenant uses the segment `default`. Identifiers are restricted to
`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`, so that a key never needs encoding and no identifier reaches into another
key. A record is at most 1 MiB. The revision of a record is the etcd modification revision of its key; the
revision of the store is the etcd revision.

Beside the records, the store keeps the history of each record: the newest 20 versions, written in the same
transaction as the record, below

```
<root>history/tenants/<tenant>/<kind>/<identifier>/.<revision the write replaced, 20 digits>
```

No instance follows these keys or loads them into its copy. A write reads the keys of the history it changes
and commits only if none of them changed since; the history routes of the management API read the entries. A delete of a
record removes its history, and so does a new record under the same key. A write that finds the history changed
under it starts over; after three attempts it fails with `503 store-unavailable`. A root must therefore have neither a
segment `tenants` nor a segment `history`.

Each instance needs read and write access to the prefixes `<root>tenants/` and `<root>history/` and nothing
else. With etcd role-based access control, grant the role of the Nauthilus user exactly those two prefixes. A
role without `<root>history/` makes every write of a managed OIDC client and every read of a history fail with
`503 store-unavailable`, since each such write records a history entry; the records themselves are still read,
followed and served.

## Start

With managed resources on, an instance does not serve without them:

1. It opens the connection and reads the complete prefix at one revision.
2. Until that read has completed it opens no listener: neither HTTP nor gRPC answer.
3. While etcd does not answer it tries again with a growing pause, up to `start_timeout`. A cold start in which
   etcd and Nauthilus come up together therefore succeeds.
4. Without a complete read within `start_timeout` the process exits with code 1 and names the last failure of the
   store. With `username` and `password` the wait can last one `dial_timeout` longer.
5. A cluster that refuses the user or the password ends the start at once: waiting does not mend it.

Runs that only check or print the configuration need no etcd.

The process installs its signal handlers after this wait. A reload signal (`SIGHUP`) that arrives while an instance
still waits for etcd therefore ends the process instead of reloading it.

Give the startup probe of a pod at least `start_timeout` plus the usual start time; a probe that gives up earlier
restarts a pod that is still waiting for etcd.

## While etcd is away

At runtime the instance is fail-static:

- It keeps the last complete copy and answers from it. It never ends itself because etcd is gone.
- It follows the store through one watch that requires a leader, so a member that lost its quorum ends the watch
  instead of leaving it silent. After a failure the instance reads the complete prefix again and swaps its copy in
  one step.
- The store answers a healthy watch at least every 15 seconds. A watch that stays silent for 45 seconds, or that
  etcd does not acknowledge within that time, is replaced by a full read, and that read tells whether etcd still
  answers. An outage therefore shows as `managed_store_connected 0` within about a minute.
- A full read also runs every ten minutes as a safety net. A record the copy should have held and did not is
  counted as a divergence and logged as an error. The count is a lower bound: a lost delete shows only when
  nothing else was written in between.
- A store whose revision went back, for example after a restore from a snapshot or a rebuilt cluster, is taken
  as it is: the instance replaces its copy with what the store holds now and counts one divergence.
- While etcd is away the instance tries again with a pause that grows to five seconds.
- `/healthz` reports the check `managed_store` as `degraded` and stays HTTP `200`, so the instance is not taken out
  of rotation; that would turn a disturbance of etcd into an outage.

Accepted property: a resource that was deleted while an instance is cut off stays valid on that instance until it
reaches the store again. `managed_store_age_seconds` bounds this window; alert on it.

## Invalid records

etcd content is not trusted input. A record is refused, on the first read, on a later full read and on the watch
alike, when

- its key is no resource key (unknown layout, invalid tenant, kind or identifier),
- its kind is not known to this instance,
- it is larger than 1 MiB or is not a JSON envelope with `schema_version` and `resource`,
- its schema version is missing or newer than this instance understands,
- the validation of its kind fails.

A refused record is not in the copy: a previously valid resource whose record becomes invalid is gone on every
instance in the same way, so two instances never answer differently for it. Each refused record is logged once per
revision and listed in the status; the list holds at most 100 records and cuts a location to 256 bytes, while the
count is complete. For rolling upgrades this means that a new schema version may be written only after every
instance understands it.

The envelope is read strictly: `schema_version` and `resource` are matched by their exact names, no name may occur
twice, and nothing may follow the object. Other names in the envelope are passed over.

## Observing the state

### Metrics

| Metric | Type | Meaning |
| --- | --- | --- |
| `managed_store_synchronized` | gauge | `1` once the first complete read has completed. |
| `managed_store_connected` | gauge | `1` while the latest attempt to reach the store succeeded. |
| `managed_store_applied_revision` | gauge | Store revision up to which the copy is complete. Instances with the same value answer alike. |
| `managed_store_age_seconds` | gauge | Seconds since the store last answered. The store answers at least every 15 seconds while it is reachable. |
| `managed_store_records` | gauge | Valid resources in the copy. |
| `managed_store_skipped_records` | gauge | Refused records. |
| `managed_store_full_reads_total` | counter | Completed full reads. |
| `managed_store_divergences_total` | counter | Full reads that found the copy to lack or differ in a record it should have held. |
| `managed_store_failures_total` | counter | Attempts that ended because the store could not be read or followed. |

The metrics exist only on instances with managed resources on. A scrape configuration that keeps metrics by name
has to admit the family `managed_store_.*`. Suggested alerts: `managed_store_age_seconds > 120`,
`managed_store_skipped_records > 0`, and any increase of `managed_store_divergences_total`.

Instances converge when they report the same `managed_store_applied_revision`. The difference
`max(managed_store_applied_revision) - min(managed_store_applied_revision)` over all instances is `0` at rest,
rises for a moment with a write, and names a stuck instance when it stays above `0`. The dashboard
`contrib/grafana/nauthilus.json` shows it in the row `Managed resource store`, with the distance of each
instance to the newest one, the age of each copy, and the counters above.

### Status

`GET /api/v1/config/status` carries the object `managed_store` with the same numbers, `last_contact`, and, for a
caller that holds `nauthilus:config_write` or `nauthilus:admin`, `last_error` and the list `skipped` with the
location, revision and reason of each refused record. The object is absent while managed resources are off. The
answer contains no content of a resource: a reason names a rule or a field, and where a record stopped being JSON,
never text of the record.

### Log

| Level | Message | When |
| --- | --- | --- |
| INFO | `Waiting for the first complete read of the managed resource store` | At every start with managed resources on. |
| INFO | `Managed resource store synchronized` | The first complete read is in place; the listeners open next. |
| WARN | `The etcd password of the managed resource store travels over a connection without TLS` | At every start with a password and a plain-text connection. |
| WARN | `The managed resource store cannot be opened yet; trying again` | A starting instance with a password cannot reach etcd yet. |
| ERROR | `The managed resource store cannot be followed; the last known state stays in use` | Once per outage, not once per attempt. The status carries the latest failure. |
| ERROR | `The managed resource store cannot be read; the instance has no state of it yet` | The same before the first complete read, while the instance waits to start. |
| ERROR | `The index of managed resources differed from the store and was replaced` | A full read found a divergence. |
| WARN | `A managed resource is invalid and not in the index` | Once per refused record and revision. |
| INFO | `A managed resource is valid again and back in the index` | A refused record was repaired. |
| INFO | `Managed resources are read again because ...` | The watch went silent or its revision was compacted; no failure. |

## Operating etcd

- Use a dedicated cluster of three or five members, not the etcd of a Kubernetes control plane.
- The store is tested against etcd 3.7. Nauthilus asks the server for watch progress on its own, which older
  servers answered incorrectly; use etcd 3.5.8 or later.
- With `username` and `password` the etcd client authenticates when the connection is created. A starting
  instance therefore already needs etcd to open the connection, and tries again within `start_timeout`.
- TLS and password authentication are covered by the integration tests (see [Tests](#tests)). A client
  certificate and a cluster of several members are not: check those in your environment.

The commands below are those of the etcd operations guide for the version this store is tested against. Run
them with the endpoints and credentials of your cluster, and check them against the guide of the version you
run.

### Space: compaction, defragmentation and the quota

etcd keeps every revision of every key until it is compacted, and the file of its database never shrinks by
itself. The data of Nauthilus is small, a record and up to 20 versions of it per managed resource, but every
write adds a revision, so a cluster that is never maintained fills up over time.

- **Compaction** removes old revisions. Turn it on at the server:
  `--auto-compaction-mode=periodic --auto-compaction-retention=1h` keeps about one hour of history;
  `--auto-compaction-mode=revision --auto-compaction-retention=1000` keeps the last thousand revisions.
  Nauthilus needs no old revisions: it reads the latest state and follows it, and keeps the versions of its
  history as keys of their own. A watch that fell behind a compaction
  is replaced by a full read and logged at INFO (`Managed resources are read again because ...`), which is no
  failure. To compact by hand, read the current revision from
  `etcdctl endpoint status --write-out=json` and run `etcdctl compact <revision>`.
- **Defragmentation** gives the space that compaction freed back to the file system. `etcdctl defrag` works on
  the member it is sent to, and that member neither reads nor writes while it runs. Defragment one member
  after the other and the leader last; `etcdctl defrag --cluster` goes through all members by itself. An
  instance of Nauthilus that is connected to the member under work sees a pause, keeps answering from its copy
  and carries on afterwards: `managed_store_age_seconds` rises meanwhile, and a pause of more than 45 seconds
  makes the instance read the store again, which it logs at INFO. `managed_store_connected` turns `0` only
  when that read fails as well. Schedule it, for example weekly, at a quiet hour.
- **The quota** (`--quota-backend-bytes`) bounds the size of the database file. When a member exceeds it,
  etcd raises the alarm `NOSPACE` for the whole cluster and accepts only reads and deletes from then on. For
  Nauthilus that is an outage of writes only: every instance keeps serving from its copy and follows the
  store, the management API answers a write with `503 store-unavailable`, and deletes of expired tombstones
  still pass. The alarm does not end by itself. To recover:

  ```sh
  etcdctl alarm list                                  # alarm:NOSPACE
  etcdctl endpoint status --write-out=table           # DB SIZE per member
  etcdctl compact <current revision>
  etcdctl defrag --cluster
  etcdctl alarm disarm
  ```

  Then send a write through the management API, for example a dry run followed by a real change, and check
  that every instance reports the new `managed_store_applied_revision`.
- **Watch the size.** `etcd_mvcc_db_total_size_in_bytes` is the size of the file, including space that waits
  for a defragmentation; `etcd_mvcc_db_total_size_in_use_in_bytes` is what the data needs after compaction.
  Alert well before the file reaches the quota, and treat a growing gap between the two as a missing
  defragmentation. `etcd_server_has_leader`, `etcd_server_proposals_failed_total`,
  `etcd_disk_wal_fsync_duration_seconds` and `etcd_disk_backend_commit_duration_seconds` tell whether the
  cluster itself is healthy; Nauthilus shows only what it sees of it (`managed_store_connected`,
  `managed_store_age_seconds`, `managed_store_failures_total`).

### Backup and restore

Managed resources exist in etcd only. Two backups complement each other:

- **A snapshot of etcd** (`etcdctl snapshot save <file>`, checked with `etcdutl snapshot status <file>`) holds
  every record as it is, creation times and tombstones included. It is the backup for a lost cluster: after
  `etcdutl snapshot restore` on every member, from the same file, the clients are the same clients, and what
  was issued to them is still accepted. Take it on a schedule and keep it like the configuration; it contains
  the digests of the client secrets.
- **An export** (`nauthilus-admin.py oidc clients export`, see `managed_oidc_clients.md`) is a document that
  can be read, compared and kept in a repository. An import of it brings the clients back as new clients: the
  secrets work, the users sign in again (import only two minutes after the loss or later, see
  `managed_oidc_clients.md`). It needs no access to etcd and also moves clients to another cluster. Managed
  service providers have an export of their own (`nauthilus-admin.py saml service-providers export`, see
  `managed_saml_service_providers.md`), and so have managed lists (`nauthilus-admin.py lists export`, see
  `managed_lists.md`).

A restore starts a new logical cluster whose revisions begin where the snapshot ended, so the revision the
instances of Nauthilus saw last is higher than what the store answers now. A running instance then waits for
changes at a revision the store has not reached yet and hears nothing. It notices the silence after 45
seconds, reads the store again, replaces its copy and counts one divergence (see above). Until it has done
so it serves the state from before the restore, does not see what is written, and answers a read with
`min_revision` as if it had caught up. Close that window in one of two ways:

- Restore with `etcdutl snapshot restore ... --bump-revision <n> --mark-compacted`, with a number above the
  writes that happened since the snapshot (etcd 3.5.10 or later). The revisions then continue above everything
  an instance has seen, every watch ends as compacted, and each instance reads the store again at once.
- Or restart the instances of Nauthilus after the restore. A starting instance reads the store before it
  serves.

Either way, write through the management API only when every instance reports the revision of the restored
store.

After a restore, check on every instance that `managed_store_synchronized` and `managed_store_connected` are
`1`, that `managed_store_applied_revision` is the same everywhere, and that `managed_store_records` is what
you expect. What was written after the snapshot is gone: a client created since no longer exists, a client
deleted since exists again, and a secret rotated since is the old one. Repeat those changes, or import an
export that is newer than the snapshot with `--prune`: without it a client deleted since the snapshot stays.
The import brings back settings and secrets; a client it deletes or creates counts from the time of the
import, not from the time of the original change.

## Tests

`make managed-store-etcd-check` starts two throwaway etcd containers. Against the plain one it runs the
repository contract, the synchronizer and an outage behind a TCP proxy. The second one has TLS with a certificate
of a throwaway CA and password authentication whose tokens expire after two seconds. Against it the tests run the
repository contract as a user whose role holds only `<root>tenants/` and `<root>history/`. They also check that an
instance keeps following an idle store for longer than etcd keeps an unused token, without a failure or a second
full read, and still reads and writes afterwards; that a wrong password is refused as a setting and not as an
outage; and that a role without `<root>history/` still reads and follows while a write with history is denied.
`go test -short ./...` needs no etcd.
