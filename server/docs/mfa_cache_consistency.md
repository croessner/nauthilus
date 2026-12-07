# MFA writes and cached identity state

Canonical MFA mutations invalidate the canonical account used by the next identity
lookup, rather than a browser-supplied login alias. TOTP enrollment/deletion and
recovery-code enrollment/regeneration invalidate after the backend write succeeds.
Remote recovery generation persists at the authority, so invalidation belongs to
generation rather than the later browser acknowledgement. Authority-side writes
also invalidate their own caches. Existing WebAuthn mutation paths use the same
account invalidation and treat cache maintenance as best effort after persistence.
Cache failures are logged; they do not turn an already persisted factor into a
reported write failure.

Recovery verification never authorizes consumption from cached recovery values.
The frontend (including recovery codes submitted on the TOTP step) and gRPC
authority share `ConsumeRecoveryCode`. The TOTP step attempts recovery consumption
after unsuccessful TOTP validation, even when the code is absent from the cached
snapshot. A valid TOTP returns without consuming a recovery code. The selected
backend name is retained when resolving the manager:

- LDAP reads the current stored attribute values, decrypts them for comparison,
  compares plaintext using `subtle.ConstantTimeCompare`, and deletes all exact
  stored values matching the submitted code in one LDAP
  modify request. Undecryptable values are skipped with a fixed warning that
  contains no stored value or decryption error; other valid codes remain usable.
  The delete retains the original ciphertext. A missing value
  rejects a competing consumer; other LDAP errors fail closed. No replacement of
  the remaining set can restore codes consumed by another request.
- Backends implementing `TOTPRecoveryCodeConsumer` own atomic consumption.
- Replacement-only backends such as Lua are read directly through `PassDB`
  before consumption, which prevents sequential replay from a stale cache. The
  read, the removal of the used code and the write-back of the rest run under a
  Redis guard (`<prefix>recovery_consume:<sha256(backend, name, identity)>`,
  `SET NX`, released only by its holder). The expiry outlasts both guarded
  backend calls: twice the larger of `timeouts.lua_script` and
  `timeouts.lua_backend` plus 2 s, at least 10 s (62 s with the defaults). Queue
  waits have no bound, so the holder renews the guard with its token right
  before the write-back; a guard that expired meanwhile fails the consumption
  closed without writing. The release confirms the guard once more: if it
  expired during the write-back, another request may have accepted the same
  code, so this one is refused although its code is used up; the positive cache
  is purged after such a refusal as after any other failure. An empty backend
  name and `default` share one key.
  A replacement write that stalls past the guard expiry can still land after a
  later request consumed another code and so restore that code; the release
  check refuses the stalled request but cannot undo its write. Only atomic
  consumption in the backend (`TOTPRecoveryCodeConsumer`) closes this.
  Every instance shares Redis, so a code used concurrently is accepted once
  across processes. A request waits up to 5 s for a concurrent holder and then
  fails closed; after a holder died, recovery-code logins of that identity fail
  until its guard expires. The
  guard does not cover writes that bypass Nauthilus; a backend that needs that
  implements `TOTPRecoveryCodeConsumer`. The key names the backend and the
  identity but not the tenant, because tenants that share a backend share its
  codes.

A successful consume also invalidates the account cache. `PurgeCacheFor` evicts
in-process positive backend authentication snapshots by identity as well as the
existing account and host-service caches. Login aliases and canonical accounts
indexed on those snapshots invalidate the associated variants. LDAP replay rejection
still holds when that invalidation fails or an old snapshot is served afterward.
The remaining-code count is informational and may race with consumption of other
codes; validity is decided by the atomic delete result.

Regression tests exercise canonical required-factor checks before and after
writes, independent stale cache snapshots, encrypted duplicate values, concurrent
consumption through both recovery and TOTP entry points, undecryptable LDAP values,
positive backend snapshot eviction by login and canonical account, remote write
success/failure, and legacy fresh-read failure handling. Constant-time comparison
is enforced by the standard-library primitive; functional tests cover matching,
nonmatching, and duplicate values rather than making timing assertions.
The LDAP queue fixture is a hermetic test double, not a production LDAP rollout
or browser acceptance proof.
