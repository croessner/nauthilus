# GeoIP/ASN Reference Plugin

This native plugin registers configuration-compiled `DecisionFactProvider` components. Each `decision_bindings`
entry selects exact targets and one admitted IP input. The authentication example explicitly registers
`authn/plugin.geoip.environment`; other namespaces use the same local lookup implementation. Scalar bindings expose
31 bounded facts under `plugin.geoip.*`. Record bindings emit one closed correlated collection. No binding is implicit.

Runtime debug output is controlled with `server.log.debug_modules`. The module-level selector `plugin.geoip` is
registered automatically; the plugin currently does not declare additional local debug selectors.

The JSON reference database format is intentionally tiny so tests and examples stay license-free:

```json
{
  "records": [
    {
      "cidr": "203.0.113.0/24",
      "country_iso": "DE",
      "country_name": "Germany",
      "city_name": "Berlin",
      "asn": 64500,
      "asn_org": "Example Access GmbH"
    }
  ]
}
```

Production deployments should point `database_path` at a real MaxMind DB, such as GeoLite2 City or GeoLite2 Country.
When `asn_database_path` points at GeoLite2 ASN, the plugin keeps the location lookup and ASN organization lookup local
without replacing the primary city or country data. ASN routing facts can also be resolved from a local routing-prefix
snapshot that is refreshed by a supervised background job. The test fixture `testdata/geoip-test.mmdb` is deliberately
not a real MaxMind database; it exists only so unit tests can verify `.mmdb` path handling without committing licensed
database contents.

MaxMind databases are read completely during plugin initialization or reload and opened with
`maxminddb.FromBytes`. The request path therefore reads a process-owned memory buffer instead of an mmap-backed file,
avoiding demand paging from the database volume during authentication. Operators should budget approximately the
combined primary and ASN MMDB file sizes per Nauthilus process. A reload temporarily holds the current and replacement
database buffers until the atomic swap completes and the previous readers are released.

A SIGHUP reload applies changes to the plugin `config` except `decision_bindings`. Before the reload is committed the
plugin only decodes and validates the candidate; it loads the databases and privacy sources after the commit. If that
load fails, the plugin keeps its previous databases and settings, the reload is reported as `failed` for the module, and
the next reload retries it. The refresh workers restart with the new settings, and a periodic refresh that loaded data
for the previous settings discards its result instead of publishing it.

## Build

```sh
make build
```

The target embeds the native artifact identity and compiles with the server PGO profile through
`scripts/native-pgo-flag.sh`, as the release image does; a plugin built without that profile is refused by a PGO-built
server. The `build/` directory and local `.so` artifacts are ignored by Git.

## Configuration

The plugin-owned config subtree accepts:

- `decision_bindings`: required list of 1–32 immutable bindings, each with `component`, exact same-namespace `targets`,
  `input.fact`, `input.category`, and `output_schema: geoip.facts.v1`. Component names and target/output ownership must
  be unique. Changes require restart; reload cannot replace a captured input or target contract, and a SIGHUP reload that
  changes them is rejected as restart-bound.
- Record bindings use `input.records.ip_field`, optional exact string `match` predicates, optional
  `correlation_fields`, `output_schema: geoip.records.v1`, and one `output_fact`. At most eight input records are
  evaluated; caller network/ASN records do not match the IP selector. Correlation fields cannot overwrite geographic
  outputs. Required input fields must be visible to the exact provider and have compatible types at activation.
- `freshness.max_age`: source age before a matching result becomes `stale`, default `1080h` (45 days).
- `freshness.max_stale_age`: absolute maximum usable age, default `2160h` (90 days), at most one year and at least
  `max_age`. JSON snapshots retain the opened file's modification time. MMDB snapshots use the earlier of that time
  and the embedded database build time. Contributing ASN routing/registry snapshots retain their own confirmation
  times, and the oldest contributing timestamp governs the result. Reloading unchanged data does not reset its age.
- `database_path`: absolute path to a local JSON fixture or MaxMind `.mmdb` database.
- `database_format`: optional `auto`, `json`, or `mmdb`; `auto` is the default and selects `mmdb` for `.mmdb` paths.
- `asn_database_path`: optional absolute path to a local JSON fixture or MaxMind ASN `.mmdb` database. When set, ASN and
  autonomous-system organization facts are filled from this secondary database without replacing the primary location
  data.
- `asn_database_format`: optional `auto`, `json`, or `mmdb`; `auto` is the default and selects `mmdb` for `.mmdb` paths.
- `refresh_interval`: optional duration for periodic local database reloads, for example `1h`.
- `lookup_timeout`: optional request-time lookup bound, default `50ms`.
- `asn_lookup.enabled`: optional boolean. When true, ASN data is resolved from a local routing-prefix snapshot.
- `asn_lookup.refresh_interval`: optional routing snapshot refresh interval, default `720h` (30 days).
- `asn_lookup.timeout`: optional per-source fetch timeout, default `30s`.
- `asn_lookup.source_urls`: optional list of HTTP(S) routing snapshot sources. Direct `.pfx2as`/`.pfx2as.gz` files and
  CAIDA RouteViews `pfx2as-creation.log` files are supported; when omitted with lookup enabled, the plugin uses the
  CAIDA IPv4 and IPv6 RouteViews creation logs.
- `asn_registry.enabled`: optional boolean. When true, a supervised background job fetches delegated ASN registry data
  from the worldwide RIR feeds to enrich resolved ASNs with allocation metadata.
- `asn_registry.refresh_interval`: optional registry refresh interval, default `720h` (30 days).
- `asn_registry.timeout`: optional per-feed fetch timeout, default `30s`.
- `asn_registry.source_urls`: optional list of HTTP(S) delegated stats feeds. When omitted and
  `asn_registry.enabled` is true, the plugin uses the AfriNIC, APNIC, ARIN, LACNIC, and RIPE NCC extended delegated stats
  feeds.

### Free network privacy intelligence

`privacy_intelligence` is disabled by default. When enabled, it extends the same internal lookup used by the generic
provider with local, immutable evidence about Tor exits, known VPN exits, community VPN exits, public proxies, privacy
relays, shared public egress, and hosting networks. It does not make authentication decisions, and it does not perform
network or file I/O while evaluating a request. Policy remains the only decision authority.

VPN coverage is necessarily incomplete. A negative result means that the address was not present in the configured,
valid snapshots; it is not proof that the client is not using a VPN. Likewise, a hosting or cloud match is only network
classification. Hosting evidence never implies a VPN match and should not be treated as proof of abuse.

The `shared_egress` class is reserved for operator-approved public prefixes known to represent carrier-grade or managed
corporate NAT gateways. The plugin does not infer this class from a complete ASN or organization name because those
signals are too broad to prove address sharing. RFC 6598 `100.64.0.0/10` is provider-internal shared space and normally
is not the public source observed by an Internet-facing Nauthilus deployment.

The complete example in
[server/docs/examples/go_plugin_geoip.yml](../../../server/docs/examples/go_plugin_geoip.yml) shows every config group.
The main settings are:

- `enabled`: enables the optional subsystem; default `false`.
- `lookup_timeout`: bounds the in-memory privacy lookup and may not exceed the parent `lookup_timeout`; default `10ms`.
- `max_snapshot_entries`: bounds entries accepted from one source; default `1000000`.
- `max_download_bytes`: bounds one remote response and persistent-cache load; default 32 MiB.
- `refresh.cache_dir`: optional absolute directory for atomically written mode-0600 remote-source caches.
- `refresh.max_concurrent_downloads`: shared remote download bound, default `2`, maximum `8`.
- `refresh.startup_jitter`: initial worker jitter, default `30s`.
- `refresh.default_refresh_interval`, `default_min_refresh_interval`, and `default_max_refresh_backoff`: generic source
  defaults of `6h`, `1h`, and `24h`.
- `sources`: official, operator, community, or derived sources. A source configures exactly one absolute `path` or
  credential-free HTTPS `url`. Generic `cidr_list` and `cidr_csv` sources also configure `provider`, `classes`, and
  CSV column/header options where applicable.
- `hosting`: optional derived classification from configured CIDRs, ASNs, and disabled-by-default organization
  patterns. Its confidence is capped at 60.
- `overrides`: operator-owned prefix additions or suppressions with optional expiry. Official evidence can be suppressed
  only with the explicit `suppress_official: true` flag.

Remote sources share one refresh implementation. It uses the host HTTP facade, conditional `ETag` and `Last-Modified`
requests, `Cache-Control` and `Expires` lower bounds, `Retry-After`, bounded jitter, exponential failure backoff,
per-source refresh coalescing, and a global download semaphore. A response is parsed and validated completely before an
atomic snapshot swap. A failed refresh retains the last known good snapshot. A validated persistent cache can satisfy
startup; an expired cache remains usable only as explicitly stale evidence.

Privacy refreshes build their replacement immutable index before a short publication lock, so request lookup continues
against the last complete state during construction. Exact IPv4 and IPv6 addresses use a direct address index, while
broader networks use terminating prefix tries. Database reloads likewise publish a new database owner immediately;
in-flight requests retain a short-lived lease on the previous in-memory readers until their lookup completes.

Tor sources use `kind: tor_exit_list`, `authority: official`, and support complete bare-address lists,
TorDNSEL/CollecTor 1.0 exit records, and bounded Onionoo details responses containing running relays with the `Exit`
flag. The plugin never sends the request client address to Tor. Destination-dependent Tor bulk queries are not built by
this source contract; normalize such data outside Nauthilus or use a complete TorDNSEL, CollecTor, or Onionoo snapshot.

Operator, provider, community, proxy, relay, and hosting feeds can use one of three vendor-independent contracts:

- `kind: normalized_json` for the versioned metadata and entry schema below;
- `kind: cidr_list` for one public prefix per line, with blank lines and `#` comments allowed;
- `kind: cidr_csv` for RFC 4180-style records, using zero-based `cidr_column` and optional `has_header`.

The two generic CIDR formats require configured `provider` and `classes`. Their prefixes are validated, deduplicated,
and losslessly collapsed before class expansion, which avoids retaining source-specific location segmentation when the
classification coverage is identical. For example:

```yaml
- id: official_privacy_relay
  kind: cidr_csv
  authority: official
  url: https://provider.example.invalid/egress-prefixes.csv
  provider: example_relay
  classes:
    - privacy_relay
    - shared_egress
  cidr_column: 0
  has_header: true
  confidence: 100
```

Normalized JSON remains the richer contract when source timestamps and per-entry provider or confidence values are
required:

```json
{
  "schema_version": 1,
  "source": {
    "id": "community_vpn",
    "description": "Operator-approved community VPN snapshot",
    "authority": "community",
    "license": "CC-BY-4.0",
    "license_url": "https://feeds.example.invalid/license",
    "generated_at": "2026-07-11T10:00:00Z",
    "valid_until": "2026-07-12T10:00:00Z"
  },
  "entries": [
    {
      "network": "203.0.113.7/32",
      "classes": ["community_vpn_exit"],
      "provider": "example",
      "confidence": 70
    }
  ]
}
```

Schema version, source ID and authority, timestamps, classes, CIDRs, confidence caps, entry count, and payload size are
validated atomically. Community sources always require `license` and `license_url` in operator config; normalized
community JSON must also contain license metadata.
No third-party data is bundled. Operators must review each feed's current license, attribution, automation terms, and
redistribution limits before enabling it, retain required notices outside public request logs, and remove a source when
its terms are incompatible. No commercial source, including MaxMind GeoIP Anonymous IP, is required.

Lookup state preserves tri-state semantics:

- `evaluated`: one or more valid snapshots were evaluated; explicit false classification facts are meaningful.
- `stale`: data was evaluated but at least one contributing or required source exceeded `max_age`.
- `unavailable`: configured sources have no valid snapshot; no negative classifications are fabricated.
- `no_sources`: there is no usable configured source state.
- `invalid_ip`: the request client address was invalid; classification booleans are omitted.

See [server/docs/go_plugins.md](../../../server/docs/go_plugins.md) for operations guidance and
[server/docs/examples/go_plugin_geoip.yml](../../../server/docs/examples/go_plugin_geoip.yml) for a complete loader and
policy example.

## Generic Policy facts

- `plugin.geoip.lookup_state` (`fresh`, `stale`, `not_found`, or `unavailable`)
- `plugin.geoip.data_age_seconds`
- `plugin.geoip.data_stale`
- `plugin.geoip.ip` (the exact canonical input IP)
- `plugin.geoip.network` (the matching database prefix)
- `plugin.geoip.matched`
- `plugin.geoip.country_iso`
- `plugin.geoip.country_name`
- `plugin.geoip.city_name`
- `plugin.geoip.asn`
- `plugin.geoip.asn_org`
- `plugin.geoip.asn_prefix`
- `plugin.geoip.asn_registry`
- `plugin.geoip.asn_country_iso`
- `plugin.geoip.asn_allocated`
- `plugin.geoip.asn_status`
- `plugin.geoip.privacy_lookup_state`
- `plugin.geoip.privacy_detected`
- `plugin.geoip.privacy_classes`
- `plugin.geoip.privacy_primary_class`
- `plugin.geoip.privacy_confidence`
- `plugin.geoip.privacy_source_authorities`
- `plugin.geoip.privacy_data_stale`
- `plugin.geoip.privacy_data_age_seconds`
- `plugin.geoip.is_tor_exit_node`
- `plugin.geoip.is_known_vpn_exit`
- `plugin.geoip.is_community_vpn_exit`
- `plugin.geoip.is_public_proxy`
- `plugin.geoip.is_privacy_relay`
- `plugin.geoip.is_hosting_network`
- `plugin.geoip.is_shared_egress`

Every scalar output declares the plugin API provenance `server_observed` when the binding input is
`nauthilus.request.client.ip`: all outputs are functions of that address and of the server's own GeoIP, ASN, and privacy
databases, and none carries client-supplied text. With any other input fact, and for record bindings, the outputs make
no provenance claim, because the plugin cannot see whether that input is client-influenced. Host features that key a
security boundary on a fact value, such as the brute-force account affinity on `plugin.geoip.asn`, accept only
`server_observed` facts.

The authentication example selects the host-normalized `nauthilus.request.client.ip` for `authn/authenticate` and
`authn/lookup_identity`. It carries the caller-supplied client address when one was sent (labelled untrusted unless it
matches the transport peer) and otherwise the transport peer that scheduler guards also see, for example the gRPC peer
of a backchannel identity lookup without `client_ip`. The caller-asserted `input.auth.client_ip` is only present when
the transport adapter received a client address: HTTP falls back to the connection peer, gRPC does not. Binding it lets
the loopback exemption guard and GeoIP disagree about the same request, and a gRPC call without `client_ip` from a
non-exempt peer then fails the required input.

A request without any parseable client address, for example over a Unix socket, has no input fact. The provider
reports `invalid_input`, and the configured provider `failure` mode applies, so a required GeoIP provider fails
closed. A plan that treats such requests as not applicable skips the provider explicitly with a scheduler guard such as
`{attribute: nauthilus.request.client.ip.present, is: false}` in `skip_if`.
A mail-flow current-peer binding can instead select a caller environment fact such as
`environment.rspamd.smtp_client_ip` for an operator-declared target. Neither identity is embedded in lookup code. Current-peer output is never attached
to a historical hop. The optional [observation fragment](../../../server/docs/examples/reputation_geoip_observation.yml)
selects only IP records from admitted `resource.reputation.subjects` and retains their role alongside the canonical IP.

Too-old or undated snapshots emit `unavailable` without ASN, geographic location, network, or a fabricated negative
match. A valid database miss emits `not_found` with its known age. Database/service failures remain technical provider
failures with no ASN. Privacy evidence retains its independent state; expired geographic records do not feed derived
hosting classifications. All lookups use immutable local memory; network downloads remain lifecycle/background work.

The provider receives no credential, raw transport, response, or scheduling authority. Candidate preparation checks
exact input kinds, visible record fields, upstream ownership/dependencies where declared, and selected output capabilities.

The generic result contract carries facts and a safe error class only. It does not expose the old plugin-owned request
log fields or runtime delta; policy diagnostics and request logging remain host-owned surfaces.

The internal lookup preserves the existing redacted GeoIP value contract, but it is invoked only by the generic
provider. No `plugin.environment.geoip.*` source and no `plugin.exchange.geoip` execution path is registered. Native
analytics consumers project the already collected `plugin.geoip.*` facts into their typed GeoIP view. Their fallback
recognition of the older `plugin.environment.geoip.*` and `plugin.exchange.geoip` shapes is consumer-side projection of
the two public plugin API contracts, not a runtime alias, fact synthesis, or second GeoIP execution authority.

Before deploying plugin artifacts that emit privacy values, apply the additive `geoip_privacy_*` and `geoip_is_*`
columns from `contrib/clickhouse-kubernetes/schema.sql`; see
[the Kubernetes ClickHouse guide](../../clickhouse-kubernetes/README.md) for schema-first ordering and verification SQL.

## Request-Time Tracing

The plugin adds child spans below `geoip.environment.evaluate` so lookup costs can be attributed without exposing
request values:

- `geoip.database.primary.lookup`
- `geoip.asn.routing.lookup`
- `geoip.database.asn.lookup`
- `geoip.asn.registry.lookup`
- `geoip.privacy.lookup`

Each executed child span sets `geoip.lookup.result` to `matched`, `miss`, or `error`. Optional child spans are
absent when their corresponding lookup source is not configured, and a primary database miss ends location enrichment
before the ASN steps.

## Operational telemetry

The host-scoped `freshness_total` counter uses only the closed `state` values
`fresh`, `stale`, `not_found`, and `unavailable`. It records the actual lookup
result without an IP, ASN, country, database path or caller label. Missing or
stale evidence retains its existing Policy semantics; telemetry does not make
it usable. Exporter failures cannot change a lookup result.

Database failures are reduced to a fixed unavailable error before reaching
ordinary logs, local spans or the parent Policy collector. Cancellation and
deadline errors retain their control-flow identity. No raw database error is
exported, since it can contain queried addresses or private paths.

A failed request-time lookup logs one WARN record `geoip lookup failed` with
the closed fields `stage` (`config`: no database published yet, `database`:
the GeoIP/ASN read, `privacy`: the privacy intelligence lookup) and
`error_class` (`timeout`, `canceled`, or `unavailable`), plus the request
`session` the host adds; a `canceled` lookup (the request ended first, typically
a client disconnect) is only a DEBUG record. A `privacy` `timeout` means the privacy
`lookup_timeout` ran out; it fails the fact call like any other lookup error.

### ASN download recovery

Routing and registry downloads retain the last completely validated snapshot when
any source fails. Both workers retry after 30–60 seconds, exponentially increasing
the delay to at most 15 minutes with jitter across replicas. A shorter configured
refresh interval also caps the retry delay. Retries continue until recovery or
worker shutdown; a successful refresh resets backoff and resumes the configured
regular interval. A pod with no successful initial snapshot has no ASN enrichment
for that source until a retry succeeds; the primary GeoIP database remains usable.

A failed download is logged as `geoip ASN routing refresh failed` or
`geoip ASN registry refresh failed` with `consecutive_failures` and `retry_in`.
The first two consecutive failures are WARN records, because a transient
failure, for example while several replicas start at once, usually recovers on
its retry; from the third consecutive failure on, the record is an ERROR.
`geoip ASN registry loaded` or `geoip ASN routing loaded` marks the recovery.

Refresh failure records carry only bounded fields. Every record (ASN
downloads, the database refresh and privacy sources) has `error_class`:
`timeout` (including network timeouts such as a TLS handshake timeout),
`canceled`, or `unavailable`. ASN download and privacy source failures name
the failure more precisely and the source:

- `error_class`: also `request`, `transport`, `http_status`, `read`,
  `size_limit` or `parse` (privacy sources: `request`, `transport`,
  `http_status`, `size_limit`, `parse`, and `cache` when a valid snapshot
  could not be written to its `cache_path`);
- `source_index`: the zero-based position of the failed URL in `source_urls`
  (ASN downloads only);
- `source_host`: the host of that URL only, left out when the URL carries user
  info or the host exceeds 253 characters;
- `source_followed`: `true` when the snapshot a CAIDA creation log points to
  failed; `source_host` then names the host of that snapshot URL;
- `http_status`: the response status of an `http_status` failure, for a
  privacy source also `304` when it answers not-modified before the plugin
  holds a snapshot of it.

Privacy source failures name their configured source ID in `privacy_source`;
`source` stays the code location of the server log. Neither
the URL path, query and user info nor raw error text are logged, because
source URLs may embed license keys or tokens. A refresh that ends because the
plugin stops or reconfigures is not logged as a failure.
