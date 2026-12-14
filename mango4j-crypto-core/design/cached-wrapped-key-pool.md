# Design: Key pool feeding the current key of `CachedWrappedKeyEncryptionService`

| | |
|---|---|
| Status | Proposal, not yet implemented (revision 3) |
| Branch | `cached-key-pool` (from `jdk25-migration`) |
| Module | `mango4j-crypto-core` |
| Touches | `CachedWrappedKeyEncryptionService`, `CachedWrappedKeyHolder`, new `WrappedKeyPool`, small fixes in `LingeringCloseCache` |
| Related review findings | #4, #7, #10, #12, #13, #14, #15, #16 in `review.md` |

Revision 3 keeps `LingeringCloseCache` and its "current key" and lingering close behaviour, and generalises the single
current slot to **one current slot per encryption key (tenant)**. A pool per slot supplies the next key when the present
one expires. Decrypt stays keyed by the data key id found in the stored ciphertext.

## 1. Problem

Encryption uses one cached "current" data encryption key (DEK) in `LingeringCloseCache` (default TTL 1 day).

1. **Expiry stalls encryption.** When the current key is gone, the next `encrypt` creates a new key inside
   `synchronized (CACHE)`, including a wrap call to the key encryption key (for AWS KMS, a network round trip). All
   threads wait behind it (finding #7).
2. **No usage limit.** Nothing counts uses per DEK. AES-GCM with random 96-bit IVs has a safe limit per key
   (NIST SP 800-38D: 2^32 invocations). Age is the only bound.
3. **Keys created together expire together** if a pool were built naively with creation-time expiry.

## 2. Goals and non-goals

Goals

- In steady state, replacing the current key is an in-memory swap: the next key is already created and unwrapped.
- Current key retires by **age or use count**, whichever comes first. Both limits are configurable, because corporate
  policy often sets much lower limits than any library default.
- **A separate current key per tenant** (per encryption `CryptoKey`), for encrypt only. Decrypt needs no tenant: it uses
  the key information stored in the ciphertext.
- Only **two** pool keys are unwrapped at any time (current and standby). Deeper keys are wrapped-only.
- Keep `LingeringCloseCache` semantics: a key that leaves service stays usable for threads that already hold it.
- Tenant isolation in the cache, and a decrypt-time tenant check (section 16). The check is a library-wide fix, not specific to this delegate.

Non-goals

- Round-robin across several active keys. Encryption always uses the current key.
- Strengthening `InMemoryKeyVault` (finding #5).

## 3. Overview

### 3.1 How the right current key is selected

No thread context is needed. `CryptoShield` (static) calls `EncryptionService.encrypt(CryptoKey, data)`, where the
`CryptoKey` comes from the application's `CryptoKeyProvider.getCurrentEncryptionKey()` (the tenant's current key). The
delegate receives that `CryptoKey` as an argument, so the service selects the pool and the cache slot from it:

```
slotId = cryptoKey.getId()        // id of the tenant's encryption CryptoKey (carries tenantId and configuration)
```

Rekeying creates a new `CryptoKey` with a new id, so it naturally gets a new slot. Decryption starts from the stored
container, which carries the data key id (`DATA_ENCRYPTION_KEY_ID`) and the wrapped key, and never needs the slot.

### 3.2 Flow

```
 encrypt(cryptoKey, data)
   |   slotId = cryptoKey.getId()
   v
 cache.getCurrent(slotId) --- usable (age ok, uses ok)? ---> encrypt with it
   |  null / exhausted
   v
 rotate (lock of that slot's pool):                         pool for slotId (feeder)
   next = pool.takeNext()  <------------------------------  [ STANDBY ]  [ COLD ] [ COLD ] ...
   cache.putCurrent(slotId, next)                            unwrapped    wrapped only
     previous current -> demoted to keyed entry              ^
   pool.scheduleRefill()                                     |  daemon: unwrap first cold -> standby,
                                                             |          create new key -> cold tail
 decrypt: cache.get(dataKeyId) -> hit (keyed entry or any current slot) / miss -> unwrap -> cache.put
```

### 3.3 Pieces

- **Cache:** one `LingeringCloseCache` per service instance. It owns every current key (one slot per tenant key) and
  every keyed decrypt entry. Details in section 8.
- **Pools:** `ConcurrentHashMap<slotId, WrappedKeyPool>`, created lazily on a tenant's first encrypt. A pool owns its
  standby and cold keys until `takeNext()`; the cache owns a key from `putCurrent` on.
- **Service:** counts uses, decides when to rotate, wires the two together.

## 4. Pool

### 4.1 Contents

`poolSize` counts the current key as well: **minimum and default 3** = current (in the cache) + standby + one cold key.
A smaller value is rejected (`IllegalArgumentException`). A larger value adds cold entries only; the unwrapped count
stays at two.

| Slot | Where | Unwrapped | Role |
|---|---|---|---|
| Current | `LingeringCloseCache` current slot | yes | serves encryption |
| Standby | pool | yes (holder in `InMemoryKeyVault`) | handed to `putCurrent` on rotation |
| Cold (1..N) | pool | **no**, `CiphertextContainer` only | reserve; unwrapped when it becomes standby |

A pool entry is `{ keyId, wrappedContainer, holder or null }`. Cold entries have `holder == null`.

### 4.2 Operations

- `takeNext()`: removes and returns the standby entry. If there is none (refill behind or failing), degraded path:
  unwrap the first cold entry synchronously; if the pool is empty, create a new key synchronously. This is the only
  remote call on the encrypt path and only happens when the pool has failed to keep up.
- `refill()` (daemon, single-flight via an `AtomicBoolean`):
  1. Standby empty: promote the first cold entry by unwrapping it (`encryptionService.decrypt`), or if no cold entry
     exists create a new key and keep its plaintext.
  2. Fewer than `poolSize - 1` entries: create a new key, wrap it, **zero the plaintext**, append as cold.
- Remote calls run **outside** the pool lock; the result is installed under the lock only if the slot is still wanted.
- Failure: logged at `WARN`, existing entries keep serving, retry after the fixed `refillBackoff`. Keys are valid for hours, so a fixed interval gives many retries well inside one key's life and exponential backoff is unnecessary. A failure never throws into
  `encrypt` unless the degraded path is also needed.

### 4.3 Standby idle demotion

The cache expires an aged current key (demoting it, section 6) even when nobody encrypts, but the standby has no such bound: it would sit unwrapped
for as long as the process is idle. So the periodic task **demotes** a standby that has waited longer than
`standbyMaxIdle` (default equal to `keyMaxAge`): it closes the holder and keeps the wrapped container as a cold entry.
This is cheap because the container already exists. The next refill unwraps it again if needed.

Together with the cache's own expiry of an aged current key, unwrapped pool material is bounded by time even in an
idle process, and an idle process does not consume keys.

### 4.4 First use

With nothing current and an empty pool, `encrypt` creates one key synchronously, installs it as current, and schedules a
refill. Startup costs one wrap call on the first request; the daemon completes standby and cold in the background.

### 4.5 Many tenants

Each active tenant key has its own pool, so the cost scales with the number of tenants encrypting:

- Unwrapped pool keys: two per active tenant (current, standby), plus keyed decrypt entries.
- Key service calls: about three at a tenant's first encrypt (one synchronous, two in the background) and then one wrap
  and one unwrap per tenant per rotation.
- A single refill thread serialises the background work, which also smooths a start-up burst. It is not rate limited
  beyond that.
- A pool whose tenant has not encrypted for `poolIdleTimeout` (default `3 * keyMaxAge`) is dropped: standby closed,
  cold containers discarded. The tenant's current key is not affected (the cache expires it as usual). A later encrypt
  rebuilds the pool as in section 4.4.

## 5. Rotation

### 5.1 Triggers

| Trigger | Mechanism |
|---|---|
| Age | Existing: the cache eviction task removes the current key from its slot (demoting it to a keyed entry) when `currentEntryTTL` has elapsed. The TTL starts at `putCurrent`, so it **starts when the key becomes current**, which solves the same-expiry problem without any offset arithmetic. Expiry is detected on the eviction period (default 1 min), as today. |
| Uses | New: `CachedWrappedKeyHolder` gets an `AtomicLong uses`. `encrypt` increments it per call; when it exceeds `keyMaxUses` the service rotates. |

### 5.2 Algorithm

```
currentForEncrypt(config):
    pool = pools.computeIfAbsent(cryptoKey.getId(), ...)
    h = cache.getCurrent(pool.slotId)
    if h != null and h.tryUse(maxUses): return h          // fast path, no lock
    synchronized (pool.rotationLock):
        h2 = cache.getCurrent(pool.slotId)
        if h2 != null and h2 != h and h2.tryUse(maxUses): return h2   // another thread already rotated
        next = pool.takeNext()
        cache.putCurrent(pool.slotId, next.keyId, next.holder)   // previous current -> keyed entry
        pool.scheduleRefill()
        next.holder.tryUse(maxUses)
        return next.holder
```

`tryUse` increments and returns false once the limit is exceeded. A small overshoot under contention is harmless
given the margin below 2^32.

The lock covers an in-memory swap in the normal case. It is per pool (per tenant key), not a global lock, so one tenant's
slow degraded rotation never blocks another's, and decrypt does not take it (section 7).

## 6. Retired keys and lingering close

Two safety nets, both required:

1. **Retired keys stay in the decrypt cache.** When a current key is replaced (rotation) or expires, it is **demoted to a
   keyed entry** rather than evicted. Data written moments ago therefore decrypts with no key service call. Once demoted
   it follows the normal keyed rules: sliding expiry (`cacheEntryTTL`), so it stays while it is being used to decrypt
   and disappears when idle.
2. **Lingering close on the way out.** When a keyed entry finally expires, is replaced or the cache is cleared, it moves
   to the evicted set and is closed only after `cacheGracePeriod`. A thread that obtained the key just before is still safe.

Combined, a key being used by an in-flight `encrypt` when it is rotated is covered twice: it is still an open keyed entry
(at least `cacheEntryTTL`), and even after that it lingers for the grace period.

Ownership: **the pool owns a key until `takeNext()` returns it; the cache owns it from `putCurrent` on.** The pool never
closes a key it has handed over. Pool entries never handed over (demotion, pool drop, shutdown, an unused result of a
failed refill) are closed directly; no caller can hold them.

`encrypt` and `decrypt` keep their `KeyAlreadyDestroyedException` retry, which re-acquires the key. The guarantee covers
operations shorter than the grace period once a key is idle.

## 7. Decrypt path

Unchanged: `cache.get(keyId)`, then on a miss unwrap and `cache.put`. Standby and cold keys are never used for
encryption before they become current, so no stored ciphertext can reference them and decrypt never needs to consult the
pool. A current key is found through the cache's id index of current entries (section 8), and a retired one is a keyed entry.

The decrypt miss path currently runs under the global `synchronized (CACHE)` and holds it across the unwrap call
(finding #7). Optional improvement, separable from the pool: replace it with single-flight per `keyId`
(`ConcurrentHashMap<String, CompletableFuture<CachedWrappedKeyHolder>>`) so unrelated keys do not block each other.

## 8. Changes to `LingeringCloseCache`

### 8.1 Named current slots

| Change | Detail |
|---|---|
| Slots | `putCurrent(slotId, key, value)` and `getCurrent(slotId)` over a `ConcurrentHashMap<slotId, entry>`. Each slot has its own expiry. |
| Id index | `ConcurrentHashMap<key, entry>` of all current entries so `get(key)` can fall back to a current key in O(1) regardless of the number of tenants. |
| Demotion | Replacing or expiring a current entry puts it into the keyed map (fresh sliding TTL) instead of moving it to the evicted set. |
| API break | The single-slot `putCurrent(key, value)`, `getCurrent()` and `setCurrentEntryTTL`/`getCurrentEntryTTL` are **removed**; callers must name a slot. The only user in this repository is `CachedWrappedKeyEncryptionService`. Record as a breaking change in the release notes. |

### 8.2 Race and leak fixes (required)

Rotation by use count calls `putCurrent` far more often than expiry ever did, and there are now many slots, so these must
be fixed as part of this work:

| Finding | Fix | Why it is needed now |
|---|---|---|
| #13 | `putCurrent` swaps with `getAndSet`/`put` returning the previous entry, which is demoted | concurrent rotations must not lose a key without scheduling its close |
| #14 | The expiry task removes a slot only with `remove(slotId, expectedEntry)` | otherwise it can evict a key that `putCurrent` has just installed |
| #12 | `put` schedules close of the value it replaces | the same data key id can be loaded twice (decrypt miss, later pool promotion) |
| #15 | `clear()` uses per-entry `remove(key, value)` instead of snapshot then clear | no lost entries |
| #16 | TTL and grace fields `volatile` | published setters |

The cache grows without bound only as far as active tenants and keys do (same as keyed entries today). Idle current
slots expire like any other current entry.

## 9. Instance state and static callers

`CryptoShield` is static but it holds an `EncryptionService` built by the application, which holds the delegate
instances. The cache, pools and daemon belong to the **delegate instance**, not to a static field of the class:

- Replaces the static cache and the non-static-looking constructor that rewrites its TTLs (finding #10). Each instance
  has its own settings and cannot disturb another.
- The executor gets a daemon `ThreadFactory` (named `mango4j-key-pool`) so it cannot keep the JVM alive.
- The service becomes `AutoCloseable`: stops the daemon, closes pool-owned keys and calls `cache.shutdown()`. Spring
  `@Bean` definitions pick `close()` up as the destroy method.
- A deployment with one `EncryptionService` (the normal case) behaves exactly as with the static cache. Two instances no
  longer share decrypted keys.

## 10. Configuration

All limits are configurable. Defaults are conservative library values; corporate policy can set them lower.

| Setting | Default | Notes |
|---|---|---|
| `currentEntryTTL` (`keyMaxAge`) | 4 hours | existing constructor argument, same meaning; age limit of a current key. **Default changes from 1 day (`CURRENT_KEY_TTL`) to 4 hours**, so existing users who rely on the default will rotate more often; release-note it |
| `keyMaxUses` | 2,000,000 | **new, configurable**; maximum encryptions per data key. Validation allows 1 up to 2^32 - 1 (the NIST GCM ceiling for random IVs) |
| `entryTTL` | 15 min | existing, sliding decrypt TTL (also governs how long retired keys stay) |
| `cacheGracePeriod` | 5 s | existing |
| `poolSize` | 3 | new, minimum 3, includes the current key; size above 3 adds cold keys only |
| `standbyMaxIdle` | `keyMaxAge` | new, section 4.3 |
| `poolIdleTimeout` | `3 * keyMaxAge` | new, section 4.5 |
| `refillBackoff` | 30 s fixed | new |

Guidance for tuning: choose `keyMaxAge` and `keyMaxUses` so that a key lasts at least a few hours of expected load, since
the pool's retry window (section 11) and the cost of rotation are both measured against key lifetime. With a very low
`keyMaxUses` and high throughput, keys rotate quickly and the daemon must keep up: size the limit so the standby
is consumed no faster than a refill takes.

The defaults are sized for this example (100 encryptions per second per tenant, 4 hour keys): `keyMaxAge = 4h`,
`keyMaxUses = 2,000,000`. Expected use per key is 1,440,000, so age is the normal limit and the use count only catches bursts (above about 139 per
second sustained). Per active tenant that is 6 rotations a day, about 12 key service calls a day, and 4 to 8 hours of
tolerance for a key service outage.

Existing constructors keep working and use the new defaults. A new overload (or config record) takes the new settings.

## 11. Failure behaviour

| Situation | Behaviour |
|---|---|
| Key service slow | Encrypt unaffected while a standby exists; refill runs in the background. |
| Key service down, pool full | Current key keeps serving, then the standby (already unwrapped). A cold key cannot help: unwrapping it is itself a key service call. Tolerance is therefore the current key's remaining life plus one full `keyMaxAge` (between 1 and 2 `keyMaxAge`; 4 to 8 hours with 4 hour keys, shorter if keys rotate by use). |
| Key service down, pool empty | Degraded path fails with `NonTransientCryptoException`, as today. |
| Refill throws | Logged and retried with backoff; wrapped in the existing `guarded` pattern so the scheduler is not cancelled. |
| Restart | Pools are memory only: first `encrypt` creates a key, daemon refills; stored data decrypts through the unwrap path. |
| Idle process | Aged current is demoted and then expires from the cache; standby demoted to cold after `standbyMaxIdle`; the pool is dropped after `poolIdleTimeout`; no keys are consumed. |

## 12. Security notes

- Unwrapped pool keys: at most two per pool (current, standby), plus keyed decrypt entries as today.
- Cold keys have no plaintext after creation; the buffer is zeroed immediately (existing `destroyKeyBytes` pattern).
- The use limit is a new bound that does not exist today.
- Key service load: one wrap per new key (as today) plus one unwrap per promotion, about one extra decrypt call per
  `keyMaxAge` per active tenant at defaults.
- Retired keys now remain unwrapped in the decrypt cache as long as they are used for decrypt (sliding TTL), which matches
  how decrypt keys already behave.
- Findings #1 to #3 are unrelated and out of scope.

## 13. Implementation plan

Each step compiles and passes tests on its own; PIT thresholds (98/99) apply.

1. **Cache:** named current slots with id index and demotion on replace and expiry (section 8.1); fixes #12 to #16 (section 8.2); tests including races, using the injectable `Clock` and executor.
2. **Holder use counter:** `AtomicLong uses` and `tryUse(max)` on `CachedWrappedKeyHolder`.
3. **`WrappedKeyPool`:** standby and cold handling, `takeNext`, `refill`, standby demotion, idle drop; package-private hooks so tests call
   `refill()` and the periodic task directly (no sleeping).
4. **Wire into the service:** `currentForEncrypt` with a pool per `cryptoKey.getId()`, per-instance cache, pools and daemon thread factory, new settings, minimum
   size validation, `AutoCloseable`.
5. **Optional:** per-key single-flight on the decrypt miss path (section 7).
6. **Tenant isolation:** section 16 (the library-wide check is its own change and can land before or after the pool).
7. **Docs:** `core-delegates.md` and `encryption.md`, update statuses in `review.md`.

## 14. Test plan

Tenant isolation tests are listed in section 16.5.

Unit (fake `Clock`, manual scheduler):

- Pool: initial fill; sizes below 3 rejected; larger sizes add cold entries only; never more than two unwrapped holders.
- Age rotation: after `currentEntryTTL` the next key comes from standby; its clock starts at `putCurrent`.
- Use rotation: after `keyMaxUses` one rotation happens even with many concurrent encrypts.
- Rotation path makes no key service call when a standby exists (verify with a mock).
- Refill failure: current keeps serving, backoff honoured, scheduler survives, recovery on next run.
- Degraded path: no standby triggers a synchronous unwrap; empty pool creates a key.
- Standby idle demotion: holder closed, container kept, re-promoted later.
- Lingering close: a key retired by rotation is still usable by a thread holding it until the grace period ends.
- Cache races (#12 to #14) with targeted tests.
- Tenant isolation: two `CryptoKey`s with different ids never share a data key; each rotates independently; rekey (new id) starts a new slot.
- Demotion: a rotated or expired current key is still returned by `get(keyId)`, stays open while used, closes only after sliding TTL plus grace.
- Idle pool drop and rebuild.
- Compatibility: ciphertext from the current implementation decrypts with the new one and vice versa.

Concurrency stress: many encrypt and decrypt threads with tiny TTL and `keyMaxUses`; assert no
`KeyAlreadyDestroyedException` reaches a caller and every ciphertext decrypts.

## 15. Decisions

1. Two unwrapped keys per active tenant (current and standby) is acceptable; the standby is unwrapped eagerly.
2. Retired keys stay unwrapped in the decrypt cache while they are used to decrypt (sliding TTL).
3. `keyMaxAge` defaults to **4 hours** and `keyMaxUses` to **2,000,000** (sized for about 100 encryptions per second per
   tenant). Both are configurable; `keyMaxUses` is validated between 1 and 2^32 - 1.
4. `poolIdleTimeout` defaults to `3 * keyMaxAge` and is configurable.
5. The single-slot cache methods are removed (section 8.1) and called out as a breaking change.
6. Fixed 30 s refill backoff.
7. Minimum pool size 3 (current, standby, one cold).

Consequence of the defaults: a tenant needs about 139 encryptions per second sustained to reach 2,000,000 uses within
4 hours. Below that rate keys rotate by age and the pool tolerates 4 to 8 hours of key service outage (the current key's
remaining life plus the standby). Above it, keys rotate by use and tolerance shrinks in proportion (at 1,000 per second a
key lasts about 33 minutes, so roughly 33 to 66 minutes). Anyone with a different corporate limit configures it. Raising
`poolSize` does not extend outage tolerance, because cold keys are wrapped only; only longer keys or an unwrapped deeper
standby would (deliberately not done, to keep two unwrapped keys per tenant).

## 16. Tenant isolation

### 16.1 The flaw is general, not specific to the cached wrapped key delegate

The library never checks that the tenant making a decrypt call is the tenant that owns the data.
`EncryptionService.decrypt(String)` takes only the stored ciphertext; `CiphertextFormatter.parse` resolves the
`CryptoKey` named by the `cryptoKeyId` in that ciphertext through `CryptoKeyProvider.getById(...)`. Nothing compares that
key's `tenantId` with the caller's. `tenantId` is used only by `RekeyScheduler` to group keys.

This affects **every** delegate (PBKDF2, wrapped, cached wrapped, AWS KMS, test delegates) and every caller of
`CryptoShield.decrypt`. Application code that passes tenant A's ciphertext in tenant B's request context gets plaintext,
as long as the key service allows the wrapping key to be used. The cached delegate makes it a little worse, because a key
already cached for tenant A is served without any key service call that could have denied it, but removing the cache
would not fix it.

It should be recorded in `review.md` as its own finding and fixed in the library core (`CryptoKeyProvider` and
`EncryptionService`), independent of this design.

### 16.2 What carries the tenant

A wrapped data key has no tenant and no owner: its `DATA_ENCRYPTION_KEY_ID` is a random UUID. The tenant belongs to the
`CryptoKey`s:

| Object | Tenant source |
|---|---|
| Stored ciphertext | its `cryptoKeyId` names the `CryptoKey` (for this delegate, type `CACHED_WRAPPED`) which has a `tenantId` |
| Wrapping key (key encryption key) | the `CryptoKey` whose id is in that key's configuration (`keyEncryptionKey`), resolved by `getWrappingKey(...)` through `getById` |
| Data key (DEK) | none; an opaque id inside the tenant's partition |

`CryptoKey` ids are required to be **unique across tenants** in the application's key store. A stored `cryptoKeyId`
therefore identifies its tenant, and **no change to the ciphertext format is needed**. Existing ciphertext keeps working.
This must be documented as a requirement on `CryptoKeyProvider` implementations.

### 16.3 Library-wide fix (not delegate specific)

1. **Tenant-scoped lookup.** Add to the `CryptoKeyProvider` SPI
   `default CryptoKey getById(String tenantId, String cryptoKeyId)`. The default calls `getById(cryptoKeyId)` and
   verifies `key.getTenantId()` equals `tenantId`, throwing `TenantMismatchException` (or the existing not-found
   behaviour, as configured) otherwise. Existing providers keep working; providers can override it to enforce tenancy in
   their own queries.
2. **Caller tenant.** `callerTenant` = the explicit tenant argument if given, otherwise
   `getCurrentEncryptionKey().getTenantId()` (the application's request context). Null equals null, so applications
   without tenants are unaffected.
3. **Decrypt:** `CiphertextFormatter.parse` resolves the ciphertext's key with `getById(callerTenant, cryptoKeyId)`, so
   a ciphertext from another tenant fails before any cache lookup, unwrap or decryption. The message must not reveal
   key ids or tenants beyond what the caller already holds.
4. **Wrapping key:** delegates resolve their wrapping key the same way. For the cached delegate `getWrappingKey(...)`
   uses `getById(callerTenant, keyEncryptionKey)`, so a tenant cannot wrap or unwrap with another tenant's key encryption
   key. A key encryption key shared by several tenants must be modelled explicitly: a null `tenantId` on the key means
   shared, and the default method accepts it. This rule applies to key encryption keys only, not to the ciphertext's own key.
5. **Cross-tenant callers.** `RekeyScheduler` and batch jobs use an explicit overload, `decrypt(cipherText, tenantId)`.
   The scheduler already iterates per tenant and passes its `tenantId`. The overload is the only way to act for another
   tenant and is a deliberate, visible call. The list and batch variants behave the same way.
6. **Rollout:** a `tenantCheck` setting with values `ENFORCE`, `WARN` (log the mismatch and continue) and `OFF`, so existing
   deployments that legitimately mix tenants can find them before enforcing. The default for existing deployments is a
   release decision.

Not proposed here: binding the tenant into the GCM additional authenticated data so that a moved ciphertext also fails
cryptographically. It needs an incompatible format change and is a separate follow-up.

### 16.4 Cached wrapped key delegate: partitioned caches

Defence in depth for this delegate, on top of the library-wide check:

- The decrypt cache and the current slots are partitioned by tenant using composite keys:
  `(tenantId, dataKeyId)` for keyed entries and `(tenantId, cryptoKeyId)` for current slots. `tenantId` is taken from
  the ciphertext's `CryptoKey` (section 16.2), not from the data key. The existing slot per `cryptoKey.getId()` already
  implies a tenant.
- Decrypt looks in the partition of the **caller's** tenant, never one implied by the ciphertext. With the check on,
  the two are the same. With the check on `WARN` or `OFF`, a call for the wrong tenant still cannot be served another
  tenant's cached plaintext key: it falls through to the key service unwrap, where the key policy can also refuse it.
- One `LingeringCloseCache` with one scheduler serves all tenants. A cache instance per tenant is rejected: it would add
  two periodic tasks and a scheduler reference per tenant. Partitions with no entries and no pool are dropped after
  `poolIdleTimeout`.
- Applications without tenants use a single partition with a null tenant.
- Demoting a retired current key into the keyed map (section 6) puts it in the same tenant's partition. Lingering close
  and sliding expiry are unchanged and apply per entry.

### 16.5 Tests

- Decrypt with the wrong tenant throws `TenantMismatchException` for each delegate, with no cache lookup and no key service
  call (verify with mocks).
- Same tenant: succeeds. Null tenant on both sides: succeeds.
- Wrapping key belonging to another tenant is rejected; a shared (null tenant) key encryption key is accepted.
- The default `getById(tenantId, id)` accepts a matching tenant and rejects others; an overriding provider is honoured.
- Explicit `decrypt(cipherText, tenantId)`: succeeds for the matching tenant and fails otherwise; `RekeyScheduler` still
  works across tenants.
- `WARN` logs and continues; `OFF` skips the check.
- Cached delegate with the check set to `OFF`: tenant B cannot get a plaintext key cached for tenant A; it triggers an unwrap.
- Partitions: two tenants do not share entries; idle partitions are dropped.
- Stored ciphertext from before this change decrypts unchanged.

### 16.6 Open questions

1. Default of `tenantCheck` for existing deployments (`WARN` first, or `ENFORCE`)?
2. Exception type and whether it extends the existing non-transient crypto exception.
3. Should the batch and list decrypt variants require the explicit overload when the list spans tenants?
