# Managed Resource Store

Managed resources are configuration objects that are written through the management API while Nauthilus runs,
instead of in the configuration file. They live in etcd. This page describes the store itself: how an instance
connects to it, what it does at start and while etcd is away, and how its state is observed. The resource kinds
that use the store have pages of their own: [managed OIDC clients](managed_oidc_clients.md).

The store is opt-in. An instance without `storage.etcd.endpoints` needs no etcd, starts no connection, exports no
store metrics, and is not affected by anything on this page.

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
| `root` | `/nauthilus/` | Key prefix of this installation. An absolute path of segments made of letters, digits and `._~-`, without the segments `.`, `..` and `tenants`. Two installations that share one cluster need roots of which neither lies inside the other. |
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

Each instance needs read and write access to the prefix `<root>tenants/` and nothing else. With etcd role-based
access control, grant the role of the Nauthilus user exactly that prefix.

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
- Password authentication and TLS are not part of the automated tests yet; they run against a cluster without
  both. Check them in your environment before you rely on them.
- Turn on automatic compaction and defragment regularly; watch the database size against the backend quota.
  Without that the database grows until etcd raises a space alarm and rejects writes, while reads and watches
  continue.
- Nauthilus recovers from compaction by itself: a watch that fell behind the compacted revision is replaced by a
  full read.

## Tests

`make managed-store-etcd-check` starts a throwaway etcd container and runs the repository contract, the
synchronizer and an outage behind a TCP proxy against it. `go test -short ./...` needs no etcd.
