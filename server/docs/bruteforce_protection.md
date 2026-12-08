# Brute-Force Protection System: Developer Guide

This document provides a detailed overview of the brute-force protection system in Nauthilus. It is designed for
developers who need to understand, maintain, or extend the system.

## 1. High-Level Architecture

The Nauthilus brute-force protection system uses a multi-tier approach to ensure maximal performance and horizontal
scalability.

* **L1 Cache (In-Memory, Local):** A high-speed, thread-safe local cache (`server/bruteforce/l1`) that stores recent "
  Block" or "Allow" decisions. This allows for immediate rejection of known attackers without any network round-trip.
* **L2 Store (Redis, Distributed):** The source of truth. It stores sliding window counters, failed password hashes, and
  reputation data.
* **Global Synchronization (Redis Pub/Sub):** When an instance triggers a block, it broadcasts the event via Redis
  Pub/Sub. All other instances receive this and update their local L1 cache instantly.
* **Atomic Logic (Redis Lua):** All complex operations (rate limiting, reputation scaling, RWP detection) are
  implemented as Lua scripts to ensure atomicity and reduce latency.

## 2. The Authentication Pipeline Integration

Brute-force protection is integrated into the authentication pipeline at two main points:

1. **Pre-Authentication Check (`CheckBruteForce`):** Evaluates if the current request should be blocked before hitting
   any authentication backends. Only an active ban blocks; a bucket over its limit without a ban sends the request to
   credential verification (see [8](#8-ban-lifecycle)).
2. **Post-Authentication Update (`UpdateBruteForceBucketsCounter`):** Updates counters and state after an authentication
   failure. Only credential evidence counts: a password the backend rejected, or an unverified request whose rejecting
   control is listed in `brute_force.learning`. A request rejected because of an active ban never counts, whatever
   `brute_force.learning` says. The counted failure that leaves a bucket over its limit writes the ban and seals that
   bucket until the ban ends (see [8](#8-ban-lifecycle)).

### 2.1 Processing Flow (Pre-Auth)

The following flowchart illustrates the decision process during `CheckBruteForce`:

```mermaid
flowchart TD
    A[Request Start] --> B{Protocol Enabled?}
    B -- No --> C[Allow Request]
    B -- Yes --> D[Filter Active Rules]
    D --> E[Prepare Netcalc]
    E --> PF{L1 Engine Block?}
    PF -- Yes --> RWP_EARLY
    PF -- No --> PF_PIPE[PrefetchPreAuthState: one pipeline with RWP check, ban EXISTS and reputation ZCOUNT]
    PF_PIPE --> RWP_EARLY[ShouldEnforceBucketUpdate]

    subgraph RWP_Cache [Early RWP Check]
        RWP_EARLY --> RWP_STORE[Keep RWP candidate on the request]
    end

    RWP_STORE --> F[CheckRepeatingBruteForcer]
    
    subgraph L1_L2_Check [L1 & L2 Cached Block Check]
        F --> F1{L1 Engine Hit?}
        F1 -- Block --> F2[Active Ban]
        F1 -- Allow --> F3[Proceed to Buckets]
        F1 -- Miss --> F4{Redis Pre-Result Hit?}
        F4 -- Yes --> F2
        F4 -- No --> F3
    end

    F2 --> AF{Affinity pass-through admits the login?}
    AF -- Yes --> H
    AF -- No or disabled --> I3

    F3 --> G[CheckBucketOverLimit]

    subgraph Sliding_Window [Sliding Window Evaluation]
        G --> G1[Execute Lua: SlidingWindowCounter]
        G1 --> G2{Total > Effective Limit?}
        G2 -- No --> H[Proceed with Auth]
        G2 -- Yes --> G3{Is Tolerated?}
        G3 -- Yes --> H
        G3 -- No --> G4{Verification lease of the network free?}
        G4 -- Yes --> H
        G4 -- No --> I3
    end

    subgraph Enforcement [Ban Hit Side Effects]
        I3[Block Request] --> I4[Record affected account and blocked password hash]
        I3 --> I5[Cache Block in L1]
    end

    H --> J[Authentication Backend]
```

### 2.2 Processing Flow (Post-Auth Update)

The following flowchart illustrates the decision process during `UpdateBruteForceBucketsCounter`, which is called
after an authentication failure to update the sliding window counters:

```mermaid
flowchart TD
    U_START[Auth Failure] --> U_FEAT{Feature Enabled?}
    U_FEAT -- No --> U_DONE[Done]
    U_FEAT -- Yes --> U_PROTO{Protocol Enabled?}
    U_PROTO -- No --> U_DONE
    U_PROTO -- Yes --> U_WL{IP Whitelisted?}
    U_WL -- Yes --> U_DONE
    U_WL -- No --> U_EV{Credential evidence?}
    U_EV -- Correct password --> U_DONE
    U_EV -- Unverified, no learning or rejected by an active ban --> U_DONE
    U_EV -- Wrong password or learning --> U_BM[Create BucketManager]
    U_BM --> U_COMMIT[Atomically classify and commit failed hash]
    U_COMMIT --> U_REPEAT{Previously recorded repeat?}
    U_REPEAT -- Yes --> U_SKIP[Process password history without bucket increment]
    U_REPEAT -- No or storage error --> U_UPDATE

U_UPDATE[Select Bucket Counters]
U_UPDATE --> U_RULE_LOOP

subgraph Bucket_Update [Per-Rule Counter Selection]
U_RULE_LOOP[For each matching rule] --> U_PERIOD{Period >= matched?}
U_PERIOD -- Yes --> U_SELECT[Select rule]
U_PERIOD -- No --> U_NEXT[Next Rule]
U_SELECT --> U_NEXT
end

U_NEXT --> U_SAVE[SaveBruteForceBucketCountersToRedis: one reputation ZCOUNT, one SlidingWindowCounter pipeline with a normal +1 increment per rule; a sealed bucket skips it]
U_SAVE --> U_EXC{First bucket left over its limit, no ban on this request, not tolerated?}
U_EXC -- Yes --> U_BAN[SET ban NX PX, seal the triggering bucket, index, broadcast]
U_EXC -- No --> U_DONE
U_BAN --> U_DONE
U_SKIP --> U_DONE
```

## 3. Core Components

### 3.1 BucketManager (`bruteforce.BucketManager`)

The `BucketManager` is the central engine of the system. It handles the evaluation of rules and interaction with Redis.

* `CheckRepeatingBruteForcer`: Checks L1 and L2 for existing block decisions.
* `CheckBucketOverLimit`: Executes the Sliding Window Lua script to evaluate rate limits.
* `ProcessBruteForce`: Applies the side effects of a request that hits an active ban. A bucket over its limit without a
  ban only admits the request to credential verification (or reports a tolerated threshold); it never writes a ban.
* `SaveBruteForceBucketCountersToRedis`: Increments the counters of a counted failure and writes the ban of the first
  bucket the failure leaves over its limit.

### 3.2 L1 Cache Engine (`server/bruteforce/l1`)

The L1 engine uses two types of keys for internal caching:

* **Burst Key:** A hash of `(IP, Protocol, Account, OIDC_CID)`. Used to absorb immediate bursts for the exact same
  request. The account is tenant-qualified (`<tenant>\x1f<account>`), so equal account names of different tenants
  never share a burst gate or its cached decision; the default tenant keeps the plain account and its historic key.
* **Network Key:** The CIDR string (e.g., `192.168.1.0/24`). Used to store broader network-wide block decisions received
  via Pub/Sub.

### 3.3 Sliding Window Counter

Nauthilus uses a sliding window counter approximation for accurate rate limiting without the "cliff effect" of fixed
windows.

* **Logic:**
  `EstimatedCount = current_window_count + (previous_window_count * (1 - fraction_of_current_window_elapsed))`.
* **Lua Implementation:** Encapsulated in the `SlidingWindowCounter` script within `server/rediscli/lua_scripts.go`. It
  also handles **Adaptive Toleration** by scaling the `base_limit` based on the IP's reputation. It returns
  `{total, exceeded, effective_limit, current_window_count, previous_window_count, sealed}`; the two window counts feed
  the diagnostic brute-force events (`contrib/plugins/clickhouse/DIAGNOSTIC_CONTRACT.md` section 13). Counter writes
  pass the bucket's seal key as a third key; while it exists the script applies no increment and creates or re-expires
  no window counter, and `sealed` is 1.
* **Toleration accounting:** every authenticate request whose answered result is backed by a host-verified credential
  outcome records one positive (success) or negative (rejected credential) toleration observation for the client IP.
  Positives count distinct accounts, negatives count failed attempts regardless of the account, both within
  `tolerate_ttl`. A repeating wrong password (see 3.4) is not a negative observation. Tempfails, pre-auth rejections,
  identity lookups, and no-auth requests are not recorded. See `adaptive_toleration.md` for the counting semantics.

### 3.4 Repeating Wrong Password (RWP)

RWP is an allowance that prevents a client repeatedly retrying the same stale password from inflating broader
brute-force buckets. It does not block by itself; password spraying and other distinct-password attacks continue
through normal brute-force enforcement.

* **Data Structure:** Redis Sorted Set `bf:rwp:allow:<scoped_ip>:<login_identity>` (the account-mapping field of the
  typed login; the account name for requests without a username).
* **Configuration:**
    * `brute_force.rwp_allowed_unique_hashes`: The maximum number of remembered wrong password hashes within the
      window (default: 3).
    * `brute_force.rwp_window`: The sliding window duration (default: 15 minutes).
    * `brute_force.affected_accounts.retention` (default: 24h) and `brute_force.affected_accounts.cleanup_enabled`
      (default: true) control the affected-account lifecycle, see [8.1](#81-affected-account-lifecycle).
* **Key identity:** The key segment is the account-mapping field of the typed login (username, protocol, OIDC client),
  so the window is addressable before authentication. A commit without a resolved account is written, but its verdict
  is always "not a repeat".
* **Credential evidence:** Only a password the backend rejected is committed and counted. A request rejected before
  its credentials were checked by RBL, a relay-domain or a Lua environment control is committed and counted only when
  `brute_force.learning` lists the rejecting control; the window then damps a client that retries one password. A
  request rejected because of an active ban is never committed or counted: its password may be correct. The builtin
  brute-force deny rule therefore carries no bucket update, and the `brute_force` value of `brute_force.learning` is
  retired: it is still accepted, has no effect, and logs a deprecation warning at load time. A login that an account affinity lets through a ban is verified and counts like any other
  request, except into the sealed bucket whose ban it passed. A password the backend accepted is never committed or counted,
  even when a later environment rule denies the request. Skipped updates show up as
  `bruteforce_rwp_decisions_total{verdict="skipped_unverified"}` and `{verdict="skipped_authenticated"}`; a request
  rejected by an active ban runs no update and shows up in neither, unless a custom policy attaches a
  `brute_force_update` obligation to it.
* **Logic:** Uses two Lua scripts: `RWPSlidingWindowCheck` (check) and `RWPSlidingWindowCommit` (commit). The check
  never records the password hash, but it trims expired window entries with `ZREMRANGEBYSCORE` and therefore runs on
  the write handle.
  The check runs early in `CheckBruteForce` and produces an allowance candidate, but does **not** record the hash
  or yet know whether the password is wrong. Successful authentication clears that candidate. After a genuine
  authentication failure, `UpdateBruteForceBucketsCounter` logs the active allowance and commits the hash even when
  bucket increments are skipped. Rejections where the password was never verified follow the credential-evidence rule
  above.
  Only a hash already recorded for this account and scoped IP qualifies as a repeat. Every newly encountered
  failed password increments the matching aggregate buckets, including the first failure for a known account.
  The commit atomically classifies the hash against current Redis state, then records it. A pre-authentication
  observation cannot exempt a distinct failure after another request changes that state. Repeated hashes refresh
  their timestamps; the configured hash count bounds retained history, not free password guesses.
  The former catch-up floor is disabled because distinct failures are counted from their first occurrence.
* **Unavailable protection:** Redis failures during the pre-authentication check produce a temporary authentication
  failure and the policy error fact. An unavailable repeat check never grants an allowance.

### 3.5 Redis Round Trips

Brute-force protection sits on the hot authentication path, so data-independent Redis commands share one pipeline
instead of running as sequential single-command round trips. Every pipeline increments
`bruteforce_redis_roundtrips_total` with its own `kind` label, and each command is evaluated on its own result
because a pipeline only reports its first error.

* **Password history (`pipeline_pw_hist_load`):** `SCARD` of the account-scoped set, `SISMEMBER` of the current full
  password hash in that set, and `SCARD` of the IP-scoped set run as one pipeline on the read handle. Account-less
  requests skip the account reads; a password-less request skips the membership read. The pipeline never carries
  Lua, so a cluster keeps routing it to read replicas.
* **Pre-authentication check (`pipeline_preauth_check`):** `PrefetchPreAuthState` queues the
  `RWPSlidingWindowCheck` script, `EXISTS` of every candidate ban key and the windowed `ZCOUNT` of the reputation
  `positive` set into one pipeline; the count is skipped when tolerations are disabled for the address. With the RWP script the pipeline runs on the write handle, because the script trims its
  window and `EVALSHA` is routed to masters anyway; account-less requests keep it on the read handle. The following
  checks consume these values, so a normal check needs this pipeline plus the bucket-counter pipeline
  (`pipeline_eval_bucket_counter`) instead of four sequential round trips. The reputation value is a request-scoped
  snapshot that later bucket evaluations of the same request reuse. A cached L1 block decision does not skip the
  prefetch: the policy-fact collection after the L1 hit reads the same ban keys and the same reputation counter and
  consumes the prefetched values, so an L1 block also needs two round trips instead of four. Every read happens
  before the first write of the request. A script that is missing on a node is re-uploaded and only the failed
  script calls run again (`rediscli.ScriptPipeline`).
* **Ban-key fallbacks:** `pipeline_exists_ban_preresult` and `pipeline_exists_ban_policy_facts` now count only
  dedicated `EXISTS` pipelines that run when no matching prefetch exists, for example when a caller evaluates a
  different rule list or uses a bucket manager without `PrefetchPreAuthState`. On the regular authentication path
  these labels stay flat; the reads are counted as `pipeline_preauth_check`. `pipeline_exists_ban_is_blocked` is
  unchanged.
* **Failed-login counters (`pipeline_eval_bucket_counter_save`):** after the RWP commit has classified a failure as
  counted, `SaveBruteForceBucketCountersToRedis` reads the reputation once and increments every selected rule with
  one `SlidingWindowCounter` pipeline on the write handle. A failed login therefore needs the RWP commit plus two
  round trips, independent of the number of rules. Each rule still logs its own failure. The
  `bf_update_loop_total` function-duration task observes this batch write once per failed login; it used to observe
  every rule iteration.
* **Blocked requests:** the matched rule's counter is reused from the same request's bucket evaluation instead of
  running `SlidingWindowCounter` again. The affected account is written with one `ZADD GT` + `SADD` + `ZADD NX`
  pipeline (`pipeline_affected_account`) without a membership read: `ZADD GT` moves the retention deadline forward
  (see [8.1](#81-affected-account-lifecycle)) and `ZADD NX` keeps the first-seen timestamp of an indexed account. The failed password hash is stored in the account-scoped and the IP-scoped history set with one
  `AddToSetAndExpireLimit` pipeline (`pipeline_pw_hist_save`). The burst gate stays a separate round trip because
  only the burst leader records the hash. The `SISMEMBER` before learning a `pw_hist_ips` entry also stays: it
  decides whether the set TTL is refreshed.
* **Write accounting:** `redis_write_total` counts every script executed through `rediscli.ScriptPipeline` exactly
  once, including a NOSCRIPT retry of that call. Callers no longer add a second increment per script, so the
  counter matches `rediscli.ExecuteScript` and failed-login writes no longer count twice.

| `kind` label | Pipeline |
|---|---|
| `pipeline_pw_hist_load` | Password-history reads (`SCARD`/`SISMEMBER`) |
| `pipeline_preauth_check` | RWP check, candidate ban keys and reputation before authentication |
| `pipeline_eval_bucket_counter` | Read-side `SlidingWindowCounter` evaluation of all matched buckets |
| `pipeline_eval_bucket_counter_save` | Counter increments of a counted failed login |
| `pipeline_affected_account` | `ZADD GT` + `SADD` + `ZADD NX` of the affected account (failed login or blocked request) |
| `pipeline_affected_account_history` | Management listing: one pipeline execution per bounded batch of `SMEMBERS pw_hist_ips:*` (≤ 256 accounts; a cluster fans it out to one round trip per owning node) |
| `pipeline_pw_hist_save` | `AddToSetAndExpireLimit` into the account and IP history sets |
| `pipeline_exists_ban_preresult` | Fallback ban-key read of the repeating check without prefetch |
| `pipeline_exists_ban_policy_facts` | Fallback ban-key read of the policy facts without prefetch |
| `pipeline_exists_ban_is_blocked` | Ban-key read of `IsIPAddressBlocked` |
| `lua_increment_and_expire` | Burst gate of the blocked path (single script, not a pipeline) |

These pipelines are explicit caller pipelines and do not rely on the optional client-side batching hook
(`storage.redis.batching`); the hook passes explicit pipelines through unchanged. Keep the hook disabled unless a
measurement shows a gain: it drains its queue with a single flush worker per Redis client, so all single commands of
that client are serialized, and under concurrent load callers wait in its queue. A load test measured waits of up to
1.7 s per command and authentication timeouts at about 40 logins/s across 3 pods with batching enabled.

## 4. Sequence Diagram

This diagram shows the interaction between components when a counted failure activates a ban and the next request is
blocked.

```mermaid
sequenceDiagram
    participant C as Auth Pipeline
    participant BM as BucketManager
    participant L1 as L1 Engine
    participant R as Redis (L2)
    participant PS as Redis Pub/Sub

    C->>BM: CheckBruteForce()
    BM->>L1: Get(BurstKey)
    L1-->>BM: Miss
    Note over BM, R: One pre-authentication pipeline
    BM ->> R: EVALSHA (RWPSlidingWindowCheck) + EXISTS (Ban Keys) + ZCOUNT (Reputation)
    R -->> BM: Enforce=true, 0 (no active ban), positive
    Note over BM, R: Rule evaluation reuses the prefetched values
    BM->>R: EVALSHA (SlidingWindowCounter via Pipeline)
    R-->>BM: Total <= Limit
    BM-->>C: Allowed (verify credentials)
    Note over C, R: Post-Auth update (verified wrong password)
    C ->> BM: UpdateBruteForceBucketsCounter()
    BM ->> R: EVAL (RWPSlidingWindowCommit)
    R -->> BM: distinct failure (enforce)
    BM ->> R: ZCOUNT (Reputation)
    BM ->> R: EVALSHA (SlidingWindowCounter, increment=1, one per selected rule via Pipeline)
    R -->> BM: Total > Limit (exceeded)
    BM ->> R: SET banKey NX EX (Ban with TTL)
    BM ->> R: ZADD NX (Ban Index ZSET Shard)
    BM->>PS: PUBLISH (bf:blocks, block_msg)
    Note over C, R: Next request from the network
    C->>BM: CheckBruteForce()
    BM ->> R: EXISTS (Ban Keys)
    R -->> BM: 1 (active ban)
    BM->>L1: Set(BurstKey, Blocked)
    BM-->>C: Blocked
```

## 5. Redis Key Reference

All keys are prefixed with the configured Redis prefix.

| Pattern                               | Type   | Description                                                                                                       |
|:--------------------------------------|:-------|:------------------------------------------------------------------------------------------------------------------|
| `bf:cnt:{rule}:{net}:win:{timestamp}` | String | Sliding window counter for a specific rule and network.                                                           |
| `bf:{tag}:…:seal`                     | String | Seal of the bucket that triggered the active ban: same base key and hash tag as its window counters. Value and expiry = the ban's end (Unix ms, `PEXPIREAT`). |
| `bf:ban:{network}`                    | String | Per-network ban key. Value = bucket name. Has TTL = `ban_time` (default 8h). Written with `SET NX PX` (`BruteForceBanActivate`). |
| `bf:bans:X` (X = 0–F)                 | ZSet   | Sharded ban index (16 shards). Member = network, Score = Unix timestamp.                                          |
| `bf:rwp:allow:{scoped_ip}:{login}`    | ZSet   | Stores hashes of unique wrong passwords with timestamps for RWP detection; `login` is the account-mapping field.  |
| `bf:aff:{login}`                      | ZSet   | Known networks of one login (affinity pass-through). Member = network, score = last verified success.          |
| `bf:aff:facts:{login}:<fact>`         | ZSet   | Known values of one affinity fact for one login. Member = value hash (32 hex characters), score = last verified success. |
| `bf:aff:fail:{username}`              | ZSet   | Pass-through failure budget of one username. Member = password hash, score = reservation time; `budget_window`. |
| `bf:aff:net:{network}`                | ZSet   | Pass-through failure budget of one known network. Member = username and password hash; `budget_window`.        |
| `bf:aff:fact:{<fact>:<hash>}`         | ZSet   | Pass-through failure budget of one known fact value. Member = username and password hash; `budget_window`.     |
| `bf:aff:fail:{username}:holders`, `bf:aff:net:{network}:holders`, `bf:aff:fact:{<fact>:<hash>}:holders` | Hash | Requests holding each uncommitted budget member; same slot as the budget set. |
| `bf:verify:<network>`                 | String | Verification lease of a network whose bucket is over its limit without a ban. `verification_lease_ttl` (default 5 s), released at request end. |
| `bf:tr:{ip}:P`                        | ZSet   | Distinct accounts with a success, scored by time.                                                                 |
| `bf:tr:{ip}:N`                        | ZSet   | One member per counted failed attempt, scored by time.                                                            |
| `affected_accounts`                   | Set    | Accounts with a counted failed login or a blocked request. No key TTL; members age out per account (8.1). |
| `affected_accounts:index`             | ZSet   | Same members, score = first-seen Unix timestamp; used for paged listings.                                         |
| `<prefix>{<prefix>affected_accounts}:retention` | ZSet | Same slot as the set (hash tag = full set key). Score = retain-until Unix timestamp per account. |
| `<prefix>{<prefix>affected_accounts}:maintenance` | Hash | Same slot as the set. Maintenance heartbeat (TTL 10 min) and scan cursors; `...:maintenance:lease` is the tick lease (45 s). |
| `pw_hist:{account}:{ip}`              | Set    | Failed password hashes for a specific account and IP.                                                             |
| `pw_hist_ips:{account}`               | Set    | List of IPs that have attempted logins for an account (used for cache flush).                                     |

## 6. Global Synchronization Service (`BruteForceSyncService`)

Located in `server/app/loopsfx/bruteforce_sync_service.go`, this service runs as a background loop.

1. Subscribes to `definitions.RedisBFBlocksChannel`.
2. On message, unmarshals `bruteforce.BlockMessage`.
3. Calls `l1.GetEngine().Set(key, decision, 0)` to update the local memory.
4. This ensures that if Node A triggers a block, Node B is aware of it within milliseconds.

## 7. Configuration: `ban_time`

Each brute force rule can optionally specify a `ban_time` duration. If not set, the default of **8 hours** is used.
`ban_time` bounds the ban and the quota of the bucket that triggered it: the window counters of that bucket end with
the ban, so after the ban the bucket starts over with a fresh quota, even when its `period` is much longer than
`ban_time`. Other buckets keep their own windows. A bucket that is still over its limit without an active ban, for
example another bucket that filled up during the ban, is verified request by request (see [8](#8-ban-lifecycle)).

```yaml
brute_force:
  buckets:
    - name: login_rule
      period: 10m
      ban_time: 4h        # Optional: how long a banned network stays blocked
      cidr: 24
      failed_requests: 5
```

## 8. Ban Lifecycle

1. **Trigger:** When a counted failure leaves a bucket over its limit (and no active toleration applies), the
   counting path writes:
    - `SET bf:ban:{network} {bucket_name} NX PX {ban_time_ms}` — only if no ban exists yet (`NX`). The
      `BruteForceBanActivate` script returns whether it created the ban and the ban's end in Redis time. An existing
      ban is never extended.
    - **Bucket seal** (right after the ban write, when the active ban carries this request's bucket name; that also
      covers a retried activation whose first reply was lost and a concurrent crossing of the same rule): the
      `BruteForceBucketSeal` script writes the bucket's seal key with the ban's end and moves the expiry of the
      bucket's window counters (the windows before, at and after the window of the crossing write) to that end when
      they would outlive it. Sealing is idempotent for one ban end; a ban of another bucket name never seals it. Counters that expire earlier keep their shorter
      lifetime. While the seal exists, `SlidingWindowCounter` neither increments the bucket nor creates or re-expires
      a window counter, so concurrent requests, affinity pass-throughs and window changes cannot refill it. The seal
      only covers the triggering bucket; rules with identical bucket parameters share that bucket and therefore its
      seal. A seal write error, or an unconfirmed ban write whose end is unknown, is logged and counted but does not
      undo the ban; the bucket then keeps its counters. Delete bans through the Flush API or `DeleteIPBruteForceRedis`,
      which also remove the seal: a seal left behind by a manual `DEL` keeps the bucket frozen until the deleted ban
      would have ended.
    - `ZADD NX bf:bans:{shard} {unix_timestamp} {network}` — best-effort index update.
   A request that only meets a full bucket without an active ban never writes a ban: it is verified, and only its
   own verified failure activates the ban. One verification lease per network (`bf:verify:<network>`, `SET NX`,
   `verification_lease_ttl`, default 5 s, released when the request ends; a backend check slower than the lease lets
   the next request in) keeps a single
   credential check in flight, so a burst of parallel guesses gets one verified guess before the ban returns. The other requests are rejected, but they met no ban and were not verified: no ban write, no ban-hit event,
   no L1 block, no affected account, no password history, and no count. Busy shared
   addresses therefore still see some rejections while their bucket stays full.
2. **Check:** `CheckRepeatingBruteForcer` and `IsIPAddressBlocked` pipeline `EXISTS bf:ban:{network}` per candidate.
3. **Expiry:** Redis TTL auto-expires the ban key and, at the same instant, the seal and the bounded window counters
   of the triggering bucket. The ZSET index entry is lazily cleaned on next listing.
4. **Manual Flush:** The Flush API deletes the ban key (`DEL`) and removes the ZSET entry (`ZREM`), together with
   the bucket windows and seals, the toleration sets, the verification lease, and the affinity network budget of the
   address.
5. **Listing:** The `/api/v1/bruteforce/list` endpoint pipelines `ZRANGE WITHSCORES` across all 16 ZSET shards,
   then pipelines `GET` + `TTL` on each ban key to build the response with `network`, `bucket`, `ban_time`, `ttl`,
   and `banned_at`.

### 8.1 Affected-Account Lifecycle

`affected_accounts` and its index are management metadata: they list accounts that had a counted failed login or a
blocked/triggered request (`updateAffectedAccount` from `ProcessPWHist` and `processTriggeredBruteForce`). RWP-only
failures write the password-history IPs but do not mark an account as affected. No authentication, ban, counter,
RWP, reputation, or toleration decision reads these keys, so aging them out does not change the protection.

Earlier releases kept every member until an explicit user flush ("intentionally no TTL … preserves the signal path").
That intent is **retracted**: the set grew without bound. An account is now listed while it had activity within the
retention R or while it still has a `pw_hist_ips` history:

* **R** = max(`auth.controls.brute_force.affected_accounts.retention` (default 24h), `negative_cache_ttl`,
  `rwp_window`, max(`ban_time`) + 2 × max(`period`), `tolerate_ttl`, max(custom `tolerate_ttl`)). R is a visibility
  policy. Bans, counters, and toleration are IP/network keyed and cannot be mapped back to an account once the IP
  history is gone, so they are not checked per account; the cleanup never touches them.
* **Writer:** every counted or blocked request writes `ZADD GT retention now+R` before `SADD`, independent of
  `cleanup_enabled`, so enabling cleanup later never sees stale deadlines.
* **Maintenance** (`AffectedAccountsMaintenanceService`, every minute, one instance per tick via a best-effort 45 s
  lease, never in the authentication path), each step bounded by 256 members. Every Redis call has the configured
  write timeout and is counted in `redis_read_total`/`redis_write_total`; all reads go to the primary. The steps run
  independently, so a failing step does not block the others, and the heartbeat is refreshed before any step:
  1. *Remove:* due deadlines (`ZRANGE … BYSCORE LIMIT 0 256`). The history TTL is read from the primary. Accounts
     with history get the deadline moved to the end of that history (`ZADD XX GT`); the others are removed by a
     Lua script that atomically re-checks the deadline and removes the member from the set and the retention ZSET
     (same slot). A concurrent writer's `ZADD GT` therefore always wins. The index entry is removed afterwards, and
     restored at once for a member that a writer re-added in between.
  2. *Adopt and backfill:* `SSCAN` of the set; a Lua script gives members without a deadline `now+R` only while they
     are still in the set (a concurrent flush is never undone); missing index entries are added with the repair time
     as score (existing first-seen scores are never changed) and re-checked for orphans.
  3. *Index repair:* `ZSCAN` of the index and `SMISMEMBER` against the set; entries without a member are removed.
* **Re-arm:** when the maintenance heartbeat is missing (first rollout, cleanup disabled, downgrade, or no leased tick
  for more than 10 minutes), a full re-arm pass gives every member a deadline of at least `now+R` (`ZADD GT`) before
  anything is removed again. Legacy members from earlier releases are handled the same way: their last activity is
  unknown, so they stay listed for at least R after the rollout. Names are never used as a criterion.
* **Explicit flush:** one write pipeline `SREM` set, `ZREM` retention, `ZREM` index.
* **Consistency:** the index is derived and repaired; races between flush, writer, and repair converge on the next
  pass or the next writer call. A later failure normally starts a new episode with a new first-seen score.
* **Operations:** `cleanup_enabled: false` stops the maintenance (writers keep refreshing deadlines). Metrics:
  `bruteforce_affected_accounts_maintenance_total{action}`, `bruteforce_affected_accounts_maintenance_errors_total{step}`
  (`refused` = the Redis prefix contains braces that prevent a same-slot key; maintenance then deletes nothing), and
  `bruteforce_affected_accounts_members{key}` (refreshed by every instance). The new keys start with the Redis
  prefix unless the prefix itself contains `{`, so prefix-scoped ACLs keep working. Requires Redis 6.2 or newer
  (`ZADD GT/XX`, `ZRANGE … BYSCORE`, `SMISMEMBER`).
* **Metric change:** `redis_write_total` now counts each command of the affected-account write (3) and of the flush
  pipeline (3) instead of one per pipeline; dashboards show a step at the rollout.
* **Rollout:** keep old and new instances side by side for less than R; after a rollback longer than the heartbeat,
  the next upgrade re-arms automatically.

The management listing reads the password-history IPs of the selected accounts with bounded pipelines (256 accounts
per round trip, `pipeline_affected_account_history`), sequentially and with a per-batch Redis read deadline. Every
command result is checked; the first failing read ends the listing with an error.

### 8.2 Account-Affinity Pass-Through

A ban on a shared or reassigned address also blocks users who never guessed a password: neighbors behind carrier-grade
NAT, office networks, or the next customer who receives a dynamic address. The optional affinity pass-through lets a
login through an active ban to its credential check when the same login authenticated successfully from the same
network before, or, with affinity facts, with the same value of a server-observed fact such as its ASN. Every other
request stays blocked without a credential check, so the ban gives an attacker no password oracle for logins that never
succeeded from the attacker's network or fact value.

```yaml
auth:
  controls:
    brute_force:
      verification_lease_ttl: 5s      # verification lease of a full bucket, 1s..60s (default 5s)
      ip_scoping:
        affinity_ipv4_cidr: 24        # known-network prefix for IPv4, 8..32 (default 24)
        affinity_ipv6_cidr: 56        # known-network prefix for IPv6, 16..128 (default 56)
      affinity:
        enabled: true                 # default false
        retention: 1080h              # how long a verified success keeps a network or fact value known (default 45 days)
        budget_window: 24h            # window of every failure budget, 1h..720h (default 24h)
        record_interval: 1h           # per-instance write throttle per login and network or value, 1m..24h (default 1h)
        max_known_networks: 20        # known networks per login, oldest dropped first, 1..1000 (default 20)
        login_failure_budget: 3       # distinct wrong passwords per login and window through a ban (default 3)
        network_failure_budget: 10    # wrong passwords per known client network and window through bans (default 10)
        facts:                        # optional fact-keyed affinity (default none)
          - fact: plugin.geoip.asn    # a declared, server-observed integer or string fact
            when: residential_isp     # optional named condition of namespace authn
            failure_budget: 10        # wrong passwords per known value and window through bans, 1..10000 (default 10)
            max_known_values: 5       # known values of this fact per login, 1..100 (default 5)
```

Every tuning value is configurable; the defaults above apply only to keys that are not set. The known-network prefixes
live in `ip_scoping` next to the other scope contexts, so the Lua `scoped_ip("affinity", ip)` helper and the plugin
helper return the same network the affinity stores.

* **Recording:** a verified password success of a regular login stores its client network in `bf:aff:{login}` and the
  value of every configured fact whose `when` condition holds in `bf:aff:facts:{login}:<fact>` (the value is stored as
  a hash, never in clear text). One write per login and network or value per `record_interval` and instance. Cached
  positive results, master-user, no-auth, and list-accounts requests do not record.
* **Network admission:** a request that hits an active ban is admitted when its network is known for the login and one
  unit of both budgets can be reserved. Each reservation is atomic on its budget set and its holder hash
  (`AffinityReserve`); the login budget is keyed by the username across protocols and OIDC clients, the network budget
  by the known network of the client. A refused second reservation releases the first one. A client retrying one
  password reuses its reservation. Because the network budget follows the client's known network
  (`affinity_ipv4_cidr` / `affinity_ipv6_cidr`), not the banned rule network, a ban on a /16 is spread over many /24
  budgets, while all /32 bans inside one /24 share one budget.
* **Fact admission:** a ban hit from an unknown network of a login with known fact values is not rejected by the
  brute-force check. It is decided at the latest right before the first backend, which never verifies a password while
  such a ban hit is undecided or after its ban was enforced. The optional `authn/builtin/brute_force_affinity` provider
  (the affinity gate) decides it earlier, at its own slot. A configured fact with a known value (and a holding `when`
  condition) admits the login when it can reserve one unit of the login budget and of that value's budget
  `bf:aff:fact:{<fact>:<hash>}`, shared by all logins with that value; a value with an exhausted budget yields to the
  next known value. Otherwise the ban is enforced and the checkpoint ends with the brute-force rejection. A login
  without known fact values is rejected at the brute-force check as before.
* **Fact requirements:** the load (startup and reload) fails unless every configured fact is declared for every target
  that schedules the brute-force check, is an integer or string fact, is declared `server_observed`, and is visible
  where the affinity is decided: at the gate or the first backend, whichever the scheduler runs first. A host source
  must run before that point; an evaluator provider, such as a GeoIP plugin with typed outputs, must run in an earlier
  checkpoint. A gate, when scheduled, must run after `authn/builtin/brute_force`. Placement is judged by the scheduler's
  order: checkpoint order, then dependencies, then declaration order. A `when` condition must exist in namespace
  `authn` and must not read provider facts that are produced only later; host facts that the backend sets, such as
  backend results, are unknown at that point, so a condition on them never holds there. A fact whose value a client
  can choose, for example from request input, is rejected, because it would let an attacker pass bans by sending the
  value.
* **Settlement:** when the request ends, a verified wrong password commits its reservations, also members it only
  reused, and counts as a normal failure; a committed unit lasts one window after the latest failure with that
  password. A success, a temporary failure, or a request that never reached the backend (for example one a later
  pre-auth rule denied) releases its holds; an uncommitted member disappears with its last holder. A member keeps its
  slot while any request using it is still being checked, so parallel connections with the correct password leave no
  unit behind, cancelling one of two parallel requests with the same wrong password never takes back the unit of the
  other one's failure, and the budget stays a hard bound. Every hold carries a generation, so a request that took its
  hold before an administrative flush neither frees a newer hold nor re-adds its member; its failure is then not
  counted against the flushed budget.
* **Side effects:** an admitted request skips the ban-hit side effects: the ban-hit diagnostic event,
  `bruteforce_rejected_total`, the affected account, the blocked password hash, the L1 block, and the brute-force
  environment name. A ban hit whose enforcement waits for its facts gets them when it is enforced, or when the request
  ends if another control denied it first.
* **Policy facts:** `auth.brute_force.triggered` is false for an admitted request, while bucket facts and
  `auth.brute_force.repeating` still describe the banned network. A custom rule that denies on `repeating` therefore
  also denies admitted requests; deny on `triggered` instead.
* **Visibility:** the Policy attribute `auth.brute_force.pass_through` (fact
  `nauthilus.auth.brute_force.pass_through`) and the log field `bf_affinity` with the decision (`pending` while a ban
  hit waits for the gate).
* **Metrics:**
  * `bruteforce_affinity_decisions_total{verdict}`: `admitted`, `no_affinity`, `login_budget_exhausted`,
    `network_budget_exhausted`, `fact_budget_exhausted`, `error`.
  * `bruteforce_affinity_matches_total{key,family}`: admissions by `network` (family `ipv4`/`ipv6`) or by fact name
    (family `none`).
  * `bruteforce_affinity_records_total{outcome,key}`: `recorded`, `throttled`, `skipped`, `error` per `network` or
    fact name.
  * `bruteforce_affinity_budget_total{kind,outcome}`: `login`, `network`, `fact` budgets with `reserved`, `exhausted`,
    `committed`, `refunded`, `released`.
  * `bruteforce_verification_lease_total{outcome}`: `acquired`, `busy`, `error`, `released`, `release_failed`.
  * `bruteforce_ban_activations_total{bucket,kind}`: `counted` for a new ban, `verified_reactivation` for a ban
    re-activated by a verified failure on a full bucket.
  * `bruteforce_bucket_seal_total{outcome}`: `sealed` when a triggering bucket was bounded by its ban, `expired` when
    the ban had already ended on the bucket's Redis node, `error` when that seal could not be written, `suppressed` for
    every increment a sealed bucket skipped.

  A Prometheus setup that keeps only selected metric families must add these to its keep list.
* **Store errors** keep the request blocked.
* **Flush:** the user flush deletes the known networks and the known fact values of every login identity of the
  flushed username and its login budget (aliases that map to the same account are cleared only when they are flushed
  themselves), so a network or fact value an attacker authenticated from after a compromise stops passing bans. The
  brute-force flush of an address deletes its network budget. Fact-value budgets are shared by all logins with that
  value and expire with their window. The flush covers the facts configured at flush time; known values of a fact
  removed from the configuration expire with `retention` and count again if the fact is configured again within it. After a user flush, an instance re-records a known network or value of that login
  at most `record_interval` later, because each instance throttles its success writes.
* **Error paths:** a crash or a Redis error between admission and settlement can leave a held unit until the window
  ends, counted from the last hold of its member. Clients cannot cause this.
* **Known limits:** a new login, or a login right after a provider change, has no known network or value yet. The
  timing of a backend round trip versus an immediate reject reveals which logins have affinity on a shared address. A
  neighbor on the same network can spend a login's budget, and anyone with a few known logins can spend a network or
  fact-value budget and switch the pass-through off for all neighbors for the rest of the window; both leave users no
  worse off than without the pass-through. A fact such as an ASN is far coarser than a network: everyone in a known ASN
  reaches the credential check of the logins that know it, bounded by the login and fact-value budgets. Admitted
  traffic reaches the backend and its own lockout counters. `retention` must be at least 24h, the longest
  `record_interval`, because each instance re-records a known network or value at most once per interval.

### 8.3 Account Identity Resolution for Listing and Cache Flush

Brute-force state is attributed to the account that authentication stored for a login name: the user hash
`<prefix>USER:{<shard>}` holds one field `username|protocol|oidc_client_id` per login context, written as soon as a
backend finds the user (also on a wrong password). The list and the cache flush share one read-only resolver for
these mappings (`backend.AccountMappingReader`):

* **Reads only:** `HSCAN … MATCH <escaped username>|* COUNT 512` on the user-hash shard, pipelined for all requested
  names per round. Every scan step runs on the primary that owns the shard, because a scan cursor must stay on one
  node and replicas may lag behind authentication writes; with Redis Cluster the slot master's node client is used
  directly, so `route_reads_to_replicas`, `route_by_latency`, and `route_randomly` do not apply to it. It neither
  reads nor fills the in-process account cache and runs no hook. Fields are owned by a name when splitting at the
  last two separators yields that exact name, so a username containing `|` never captures another user's fields (this assumes protocol and OIDC client IDs, which
  are operator-controlled, contain no `|`). Mapped values are opaque; joined multi-value accounts are not split.
* **Cost:** proportional to the requested names; Redis iterates one shard (about 1/256 of all mappings) per name but
  returns only that name's fields. One Redis read deadline bounds the whole resolution.
* **Limits:** a mapping is a non-expiring cache, not re-verified against the backend, and can be stale after
  renames or removals. A name that was never used for a login (for example an alias address known only to LDAP)
  has no mapping. Names are compared byte-exact, as authentication does; there is no case folding. The
  affected-account membership check (`SISMEMBER`) still uses the read handle in both list modes and can lag on a
  replica, as before.

**Listing (`POST /api/v1/bruteforce/list`).** The default (`account_resolution` omitted or `none`) keeps the literal
`SISMEMBER` check. With `"account_resolution": "account_mapping"` (1–100 distinct `accounts`, otherwise HTTP 400;
also 400 without `accounts` or for unknown values), every name is checked literally *and* together with its mapped
accounts in one `SISMEMBER` pipeline. The account section then echoes `account_resolution` and adds
page-independent `resolutions` (`input`, `status`, `source`, `accounts`, `checked`, `matched`, `literal_match`,
`error`). Status values: `mapped` (one stored account), `unmapped` (none; only the literal name was checked),
`ambiguous` (several; all were checked), `error` (undecided; the listing sets `error` and returns HTTP 500).
`accounts` keeps its meaning (affected account → IP history) and paging applies to the matched union. IP filters
keep working on the separate IP section; no IP-to-account linkage is made. The configured cache-flush callback is a
general extension point and is not called by the listing; nothing is flushed, counted, invalidated, or written.

**Cache flush.** A Lua cache-flush callback that returns an account still takes precedence and skips the mapping
read. Otherwise the shared resolver supplies the mapped accounts and the owned hash fields to remove. A mapping read
failure now stops the flush before any account or brute-force cleanup with HTTP 503 `Account mapping lookup failed`
(async: the job fails) instead of silently flushing only the literal name. The identity-cache fence and the Lua
callback have already run at that point; a retry is idempotent.

## 9. CROSSSLOT & Cluster Considerations

- **Ban keys** (`bf:ban:{network}`) are individual String keys — no CROSSSLOT issues with `GET`/`SET`/`DEL`.
- **Bucket seals** share the hash tag of their bucket's window counters, so the seal script and the counter script are
  slot-local and atomic. The ban key lives in another slot: the ban and the seal are two steps, never one atomic
  write. A counter write that lands between them is still bounded by the seal; a crash between them leaves an
  unsealed bucket that keeps its counters, as before seals existed. Both scripts compare against the absolute ban end
  from the ban's own Redis node, so clock skew between Redis nodes shifts the end of the bucket bound by that skew.
- **ZSET shards** (`bf:bans:0` to `bf:bans:F`) are distributed across cluster slots. Listing uses pipelining
  instead of multi-key Lua to avoid CROSSSLOT errors.
- **Affected accounts:** the set, its retention ZSET, and the maintenance state share one slot (hash tag of the set
  key), so the lifecycle scripts are slot-local and receive their keys verbatim. The index lives in its own slot and
  is never updated atomically with them; it is repaired by the maintenance.

## 10. Developer Tips

* **Lua Debugging:** Redis Lua scripts are hard to debug. Use `redis.log(redis.LOG_NOTICE, ...)` within scripts and
  check the Redis server logs.
* **L1 Visibility:** The L1 engine is completely local. If you suspect an issue with early rejection, check the
  instance-specific metrics `nauthilus_brute_force_cache_hits_total`.
* **Cache Flush:** If a user is blocked incorrectly, use the Admin API to flush the cache for that user. This will clean
  up most `bf:*` keys associated with their IPs via `prepareRedisUserKeys` in `server/core/rest.go`.
* **Affected Accounts:** Members age out per account after the retention described in
  [8.1](#81-affected-account-lifecycle); the key itself never gets a TTL. Use the Flush API to remove an account
  immediately.

## Redis time precision

Bucket periods use whole seconds, rounded to the nearest second with a minimum of one second. Bucket keys,
window weighting and retention use this same effective period. Counter storage lasts for two effective windows,
including positive subsecond configuration values. RWP windows round retention up to whole seconds.
