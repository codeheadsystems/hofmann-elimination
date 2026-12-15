# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

> **Security release, with one substantial feature.** Fixes three critical and nine high-severity
> findings from an August 2026 review, plus six follow-ups found while verifying those fixes. Two
> are exploitable by a malicious or compromised server against its own clients, and one lets a
> session survive the password change meant to revoke it — so upgrading is strongly recommended for
> anyone running OPAQUE or the standalone OPRF in production.
>
> It also adds RFC 9497 VOPRF and POPRF across the whole stack — library, HTTP endpoints, and
> the Java, TypeScript and Rust clients. That part is additive: base mode is unchanged, and no
> existing caller needs to do anything. See *Added* below.
>
> **This release contains breaking changes and is versioned 3.1.0, not 3.0.1.** Most deployments
> need no code changes; the exceptions are listed under *Breaking changes* below. There is no
> wire-format change and existing registration records remain valid, with one narrow exception
> noted under *Upgrade notes*.

### Added

- **RFC 9497 VOPRF (mode 0x01) and POPRF (mode 0x02), end to end.** VOPRF lets a client verify
  the server evaluated with the key it publicly committed to; POPRF adds a public input, agreed
  by both parties, that separates evaluations. Both are available on all four cipher suites and
  batch under a single proof. See `hofmann-rfc/OPRF.md`.

  Available in every layer this project ships:

  - **`hofmann-rfc`** — the managers, the DLEQ proof layer, and the wire models.
  - **HTTP endpoints** — `POST /oprf/verifiable` and `POST /oprf/partially-oblivious` on both
    the Dropwizard and Spring Boot adapters, answering `404` when the deployment has no key for
    that mode.
  - **`hofmann-client`** — `HofmannOprfClientManager.performVerifiableHash` and
    `performPartiallyObliviousHash`, batch-first with single-input convenience overloads.
  - **TypeScript** — `OprfHttpClient.evaluateVerifiable` / `evaluatePartiallyOblivious`, plus
    `VoprfClient` and `PoprfClient` for callers supplying their own transport.
  - **Rust** — `VoprfClient`/`VoprfServer` and `PoprfClient`/`PoprfServer`. Crypto only, by
    design: the crate still has no HTTP dependency and wire encoding stays the caller's.

  Base mode is unchanged and remains the default, so OPAQUE and every existing caller keep
  byte-identical behaviour. In TypeScript that is enforced rather than hoped for — the four
  exported suite constants are still built in mode 0x00 and `getCipherSuite` returns those same
  objects by reference, which a test asserts, because OPAQUE imports them directly.

  Two requirements the verifiable modes place on callers, both of which the protocol cannot
  enforce: the server public key must be **authenticated** out of band, since an attacker able to
  substitute it can run a distinct key per client and still produce verifying proofs (RFC 9497
  §7.3); and one secret must not serve two modes, because the static Diffie-Hellman budget of
  §7.2.3 is per-key and POPRF exposes an inversion oracle where the other modes expose a
  multiplication oracle. `VerifiableProcessorDetail.deriveFromSeed` makes the second
  self-enforcing.

  Conformance is pinned against the RFC's own Appendix A vectors — key derivation for all twelve
  (suite, mode) pairs, the DLEQ proof bytes, and full end-to-end exchanges at batch sizes 1 and 2.
  All three languages read **one** vectors file rather than transcribing it, because
  re-transcribing is how a port ends up testing a subset and passing. On top of that, the
  Java↔TypeScript cross-client harness now exchanges a verified batch in both modes on all four
  suites: TypeScript pins the key, POSTs its own batch to the Java server, and verifies the
  proof. That harness was confirmed able to fail by swapping the POPRF element lists into
  VOPRF's order — the classic port mistake, and one that round-trips against itself.

- **`GET /oprf/config` advertises the enabled verifiable modes** and their public keys, so a
  client can cross-check the key it pinned. **This is a diagnostic, not a trust source.** The
  response is unauthenticated, so the check has only two outcomes — proceed with the pinned key,
  or refuse — and never a third where it adopts one. What it buys is that a rotated key or a
  mistyped pin fails once at startup saying what disagreed, rather than as an unexplained run of
  `SecurityException: proof did not verify`.

  The `modes` field is **omitted entirely** when no verifiable mode is configured, rather than
  emitted as an empty list. Every caller in tree builds the client's `ObjectMapper` bare, which
  leaves `FAIL_ON_UNKNOWN_PROPERTIES` on, so an already-released client would reject a document
  carrying a field it has never seen. A base-mode deployment therefore emits the byte-identical
  document it always has.

- `allowEphemeralKeys` (Dropwizard) / `hofmann.allow-ephemeral-keys` (Spring Boot), and the
  removal of committed key fallbacks from the demo and testserver configs. See the ninth
  high-severity entry below. `make up` generates throwaway keys into a gitignored `.env`.
- `FixedCapacityRateLimiter`, which pre-allocates its buckets and hashes keys into them, so an
  attacker-controlled key space cannot exhaust it. It backs the origin limiter, now enabled by
  default at 600/min — viable because origins are aggregated to an IPv6 /64 rather than keyed on
  a full address, of which one subscriber line holds 2^64.
- Optional pinning of the OPAQUE `context`: callers may supply the expected value and have the
  server's verified against it rather than adopting whatever arrives. `USAGE.md` specifies the
  context is shared out-of-band, and it is the only deployment-distinguishing value in the
  preamble when identities are absent.

### Fixed

- **`HofmannOprfAccessor.getOprfConfig` requested the wrong path.** It built
  `endpoint().resolve(endpoint().getPath() + "/oprf/config")`, which for the
  `http://host:port/oprf` base that every caller in this repository configures resolved to
  `/oprf/oprf/config`. Nothing caught it because every one of those callers also passes a config
  override, so the auto-fetch path never ran against a live server — the bug was only reachable
  by the documented auto-configuring constructor, which no test exercised end to end.

  All four OPRF paths now share one resolver that accepts both conventions in the wild: the
  server root, which `HofmannOpaqueAccessor` assumes, and the OPRF base itself. Two behaviour
  changes fall out, both fixes: `getOprfConfig` against a `.../oprf` base now hits the right
  path, and `handleRequest` against a root endpoint now POSTs to `/oprf` rather than `/`.

  **One narrow case needs attention on upgrade.** A deployment that mounts the OPRF resource at
  a path *not* ending in `/oprf` and points `endpoint()` straight at it will now have `/oprf`
  appended. The new `ServerConnectionInfo(URI, String oprfBasePath)` component is the escape
  hatch; the single-argument constructor is unchanged and keeps inferring.

- **The base-mode OPRF client API forced the caller's secret into a `String`.**
  `OprfClientManager.hashingContext` and `HofmannOprfClientManager.performHash` now take `byte[]`,
  and that is the entry point to prefer; the `String` overloads remain and delegate.

  A `String` holding a secret cannot be erased — it is immutable, so the value stays on the heap
  until the collector reclaims it, and any interning or substring on the way has already made
  copies nobody holds a reference to. Every other secret in this library is a `byte[]` for that
  reason, including OPAQUE's password and the verifiable modes' inputs; base mode was the last
  place the API forced a caller to give that up. The `String` overloads are kept rather than
  deprecated because a caller who already holds one has taken the damage before the call, and
  refusing it would only move the conversion.

  Half a fix would have been to accept `byte[]` and copy it somewhere the caller cannot reach, so
  `ClientHashingContext`, `VoprfClientContext` and `PoprfClientContext` are now `AutoCloseable` and
  zero their copy of the input on close. `HofmannOprfClientManager.performHash` closes the context
  in a `try`-with-resources, which matters most on the failing path: the caller never receives the
  context, so if that method does not clear it nobody can. The verifiable contexts already took
  `byte[]` and already copied — what they lacked was any way to clear the copy, and fixing base
  mode alone would have left two modes out of three holding an unerasable secret.

  What this does not do: `blindingFactor` and `blinds` are `BigInteger` and cannot be zeroed at the
  Java level. A blind together with its blinded element still recovers the input's OPRF output, so
  closing a context shortens a window rather than emptying it — the same caveat, for the same
  reason, that `ClientAuthState` carries on the OPAQUE side.
- **`authStart` leaked account existence through the credential store's answer time**, on every
  deployment using a persistent store — which is every production deployment. `authStart` now runs
  the lookup and everything after it under a 25 ms constant-time floor, capped at 128 concurrent
  requests.

  The manufactured KE2 made the response *body* identical, and `generateKE2ForRecordOrFake` made
  the *protocol work* identical — measured at AUC 0.5015 over 18,000 interleaved samples, no
  signal. That measurement was taken against `InMemoryCredentialStore`, and that is why the
  residual survived it: a `ConcurrentHashMap` answers a hit and a miss in the same few hundred
  nanoseconds, so the in-memory store cannot exhibit what leaks. On the JDBC- or Redis-backed
  `CredentialStore` the documentation recommends, an index probe that finds a row returns it and
  one that does not returns early — commonly 0.2–5 ms, an order of magnitude more than the ~130 µs
  the protocol equalisation closed, and remotely measurable.

  Previously recorded as out of this library's control, on the grounds that closing it meant the
  store answering in constant time. That is true of the store and false of the endpoint: a floor at
  the layer that calls the store absorbs the difference without the store's cooperation, which is
  what the `registrationFinish` floor already does for the same store on the write path. Requiring
  every `CredentialStore` implementor to build a constant-time database lookup would have been a
  contract almost none of them could satisfy.

  Measured on a store built to answer a hit slower than a miss, 150–200 interleaved samples per
  branch, three repetitions: at gaps of 1, 5, 10 and 15 ms the Mann-Whitney AUC lands between 0.47
  and 0.58, median difference within about ±6 µs, with no direction surviving across repetitions.
  With the floor removed a 3 ms gap gives AUC 1.0000 and separates the branches by 4 ms, a
  one-probe distinguisher.

  **Read the first of those as "no signal was detected", not "there is no signal".** Every timing
  figure in this entry came from one ordinary shared development machine, not from a host prepared
  for timing work; absolute offsets moved by an order of magnitude between runs of the same
  harness. That biases in one direction: noise widens both distributions and pulls AUC toward 0.5,
  so it makes a leak harder to see and makes this change look better than it may be. The null
  results are the weakest claims here and are worth re-running on a quiet host. The positive ones —
  the 3 ms distinguisher, and the degeneracy noted below — survive noise, since noise does not
  manufacture separation.

  The concurrency ceiling is not optional and is not new caution: a floor that parks a request
  thread is a thread-exhaustion vector, which is exactly the finding raised against
  `recoveryVerify`'s floor in this same release. Excess is refused rather than queued, since
  queueing holds the resource being protected. 128 slots against a 25 ms floor sustain about
  5,120 authentications/second, above the ~3,166/s this endpoint reaches without the floor, so the
  ceiling is a backstop rather than the binding constraint.

  **Three costs, stated rather than implied.**

  - Every login takes at least 25 ms server-side.
  - **Enough simultaneous connections to fill the ceiling deny every login for as long as the flood
    lasts**, where before they would have degraded it partially. That is a deliberate narrowing:
    the alternative to a global ceiling is an unbounded one, and the measured consequence there is
    the whole application going down rather than one endpoint. Turn on the origin-keyed rate
    limiter — off by default — if you are exposed to this. Ceiling refusals are charged to nobody:
    the limiter token is consumed *after* the ceiling check, so a flood cannot drain a legitimate
    user's burst and lock them out past the end of it.
  - **The floor stops working before its nominal 25 ms.** `authStart`'s own work is about 2 ms and
    is spent inside the floor. A 20 ms store gap already leaks a little (AUC 0.37–0.48, leaning one
    way); past roughly 22–23 ms the oracle returns in full, and there the new wait strategy
    measures AUC 0.82–0.84 — its settling phase degenerates once a branch arrives with less than
    the settle window left, which is structural and readable in the code rather than a statistical
    artefact. Whether that is also *worse* than the single long sleep it replaced is one
    measurement against an erratic baseline and is not established. Raise the floor if your store
    is anywhere near it; tracked in TODO.md.
  - **The regression test for the gross failure is currently disabled.**
    `AuthStartStoreTimingTest.theStoresHitMissGapDoesNotReachTheCaller` — the one that would catch
    the floor being removed, mis-scoped, or started after the lookup — was commented out as flaky
    shortly before this release. The floor itself is unchanged and the other four tests in that
    class still run; what is not running is the check that the store's millisecond-scale gap stays
    off the wire. Its own javadoc anticipated exactly this outcome, noting that "an intermittent
    red is read as flakiness and muted". Re-enabling it needs a threshold that reports the code
    rather than the machine, or a harness that is not a shared CI box.

  `sleepUntil` now ends every floor with a settling phase of fixed shape — one coarse sleep, then
  steps of 100 µs — instead of one long sleep. `Thread.sleep` does not exit exactly on time, and
  how late it exits depends on the length of the sleep and on what the thread did beforehand; a
  floor sleeps for whatever the branch *left over*, so that exit behaviour carried the branch
  through the floor meant to hide it. Measured on a harness reproducing `authStart`'s shape with
  both strategies and both branches fully interleaved sample by sample — which is what makes a
  comparison survive a machine this noisy, and the first attempt at this fix was measured *without*
  it, reported no signal, and was wrong. One long sleep gives AUC 0.34–0.53 with an unstable
  direction; **uniform 1 ms slices, tried first, give AUC 0.48–0.74 with a stably positive
  direction — worse than doing nothing**, not because the offset is larger but because it is
  consistent, and the *number* of slices differs by branch even though their size does not; the
  fixed settling phase gives AUC 0.42–0.55 with no stable direction, and beats the single sleep at
  every store gap from 1 to 21 ms. It costs about ten timer wakeups per floored request (min 4,
  median 10, max 14) and does not scale with the floor, so `recoveryVerify`'s 250 ms floor pays the
  same ten, where uniform slicing would have paid 250.

  A caller driving `Server.generateKE2ForRecordOrFake` without this manager gets the protocol
  equalisation only and must add its own floor; see `hofmann-rfc/OPAQUE.md`.
- `Ristretto255GroupSpec.serializeScalar` had no range check, and its little-endian encoder copies
  at most 32 bytes and silently drops the rest — so a scalar at or above 2^256 was truncated into a
  different, valid-looking scalar rather than rejected. Unreachable from any in-tree call path, since no
  `src/main` code calls it and OPAQUE serializes scalars by a different route — and an external
  caller would have to supply its own out-of-range `BigInteger`, which nothing this library
  produces ever is. It would, however, have made the new proof encodings malleable. The Weierstrass implementation has always checked.
- Malformed hex reached callers as `IllegalStateException`, because BouncyCastle's
  `DecoderException` extends it rather than `IllegalArgumentException`. On the server that turned a
  client's bad input into a 5xx under the HTTP adapters' convention, letting any caller manufacture
  500s; on the client it let a server choose which exception type the application saw. Both
  directions are now typed by whose fault the failure is, in all three modes.
- A junk recovery bearer token drained the victim's recovery rate limit at
  `registration/finish`. That path is keyed on the token now, so guesses burn the attacker's own
  budget. `recovery/start` and `recovery/verify` still key on the credential identifier, so a
  targeted lockout of those two remains possible — see known limitations.
- `recoveryVerify`'s constant-time floor held a request thread for 250 ms with no ceiling on
  concurrency, so a few hundred sources — well under one IPv6 /64 — could exhaust the servlet
  pool and take down the whole application, not just recovery. Concurrency is capped, with excess
  refused rather than queued.
- `OpaqueHttpClient`'s constructor defaulted to `identityKsf`, so hand-constructing it silently
  disabled password stretching. It requires an explicit KSF now.

### Security

#### Critical

- **A closed client context or state answered wrongly instead of failing**, across all six
  `AutoCloseable` types in the library. Each zeroes its copy of the caller's secret on `close()`
  and none refused use afterwards, so a context used after closing derived from a run of zeroes and
  returned a well-formed value computed from the wrong input.

  **The verifiable OPRF modes hid it best.** `eliminationRequest` returns the blinded elements the
  context already holds rather than recomputing them, so against a closed context the server
  received correct elements, evaluated them correctly, and returned a DLEQ proof that *verified*.
  The check that exists to catch a misbehaving server was silent, because the server had not
  misbehaved. Only the final hash was wrong, and it arrived a full round trip after the mistake.

  **OPAQUE registration was the worst case, and it was not on the original finding's list of
  four.** `finalizeRegistration` reads the password and blind to derive `randomizedPwd`, and
  registration has no envelope MAC to fail against: nothing rejects an all-zero OPRF input, so a
  closed state produced a complete, valid registration record that the client uploaded. The
  resulting account **can never be logged into by anyone** — the evaluated element was computed
  from `blind · H(realPassword)` before the close while `Finalize` consumed zeroes, so the envelope
  is keyed to a value no client can reproduce. Because `changePassword` runs the same code, the bug
  on a rotation path destroyed a working account while the server's atomic record replacement made
  it look like a successful rotation. (An earlier analysis called this an account-takeover
  primitive on the reasoning that the account became registered under the publicly-known all-zero
  password. That is wrong — the two halves of the OPRF disagree — and `ClosedStateRefusalTest`
  reproduces the real outcome.)

  On OPAQUE authentication the failure at least surfaced, but as
  `SecurityException("Authentication failed")` — indistinguishable from a wrong password, so the
  user was told their password was bad when the fault was a lifetime bug in the caller.

  Every accessor returning protocol state now throws `ClosedContextException`. That covers
  `blindedElements()` and `info()`, not just the fields `close()` zeroes: guarding only the zeroed
  field would leave the verifiable-mode case fully intact and merely move the failure to after the
  network call. Nothing in-tree was hitting this — every caller already scopes its
  try-with-resources to the whole exchange — and an asynchronous round trip is the shape that
  would. See *Breaking changes*.

- **`ClientAuthState`, `ClientRegistrationState` and `OpaqueCipherSuite.AkeKeyPair` printed private
  scalars in full decimal from their generated `toString()`.** Found while converting the first two
  to classes, which forced a hand-written `toString` and made the omission visible.

  `ClientRegistrationState` was the clearest: it printed `blind`, and `blindedElement = blind ·
  H(password)` sat one field away in the same object, so both halves of a password verifier landed
  in one log line — enough to recover `H(password)` and mount an offline dictionary attack without
  the server. `ClientAuthState` printed `blind` *and* `clientAkePrivateKey`; its blinded element is
  a field deeper and did not render, but the element is on the wire and in the server's hands, so a
  log holder generally has the other half.

  `OpaqueCipherSuite.AkeKeyPair` has the widest reach of the three — a public nested record on a
  public class, returned by `deriveAkeKeyPair` for the client's ephemeral AKE key **and the
  server's**. `OpaqueEnvelope.RecoverResult`, which printed the client's long-term private key, is
  package-private and was fixed alongside. All five now redact.

  The three OPRF client contexts have redacted their blinds for exactly this reason since they were
  written; these were simply missed.

- **The Java OPRF client accepted the identity element as the server's evaluated element**
  (`hofmann-rfc`). RFC 9497 §2.1 requires `DeserializeElement` to reject the group identity. For
  ristretto255 the identity is the canonical all-zero encoding, so every RFC 9496 decode check
  passed for it; `blindInv · O = O`, and the OPRF output collapsed to a function of the input
  alone — independent of both the blind and the server key. A malicious, breached, or MITM'd
  server returning 32 zero bytes silently turned the OPRF into an unkeyed, unsalted hash, and
  mode `0x00` has no verifiability proof for the client to detect it with. This affected the
  standalone OPRF product as well as OPAQUE. The Rust and TypeScript ports already rejected it;
  Java was the only affected implementation. Also closed a matching hole where a blind congruent
  to zero mod n produced the same collapse from the caller's side, on all four suites.

- **Session revocation was bypassable, so password change and account deletion did not terminate
  an attacker's session** (`hofmann-server`). The credential store keyed on decoded bytes while
  the JWT subject, the session index and every rate-limiter bucket keyed on the raw base64
  string. `Base64.getDecoder()` ignores padding and the unused trailing bits of the final
  character, so one identifier had up to 32 accepted spellings — 1 for `len%3==0`, 8 for
  `len%3==2`, 32 for `len%3==1`. A session opened under one spelling survived a password change
  or deletion performed under another. The same aliasing multiplied every per-account rate limit
  by the same factor, including the gate on recovery-code guessing.

- **Both clients accepted key-stretching parameters from the server** (`hofmann-client`,
  `hofmann-typescript`). In OPAQUE the KSF runs entirely on the client, so these parameters
  decide how expensive an offline dictionary attack is against the record the server stores.
  A server answering `GET /opaque/config` with `argon2MemoryKib: 0` selected the identity KSF and
  the client stored a record derived from an unstretched password — and since the server kept
  serving the same config, authentication continued to work and nothing looked wrong from either
  side. Clients now enforce a floor of 19456 KiB / 2 iterations (the OWASP Argon2id minimum at
  t=2, p=1) and type-check the parameters before comparing them, because a non-numeric value
  yields `NaN` in JavaScript and every comparison with `NaN` is false.

- **Spring Boot 4.1.1 ships `tomcat-embed-core` 11.0.24, one patch behind three critical Tomcat
  advisories** (`hofmann-springboot`): GHSA-h3x4-894j-xpx5 (FORM authentication incorrect
  authorization), GHSA-9xv2-5v5q-p794 (DIGEST authenticator authentication bypass by
  capture-replay), and GHSA-gcx9-497g-6cp6 (improper access control), all fixed in 11.0.25. No
  newer 4.1.x Spring Boot release exists yet to pick this up on its own. A Gradle dependency
  constraint now floors `tomcat-embed-core`, `-el` and `-websocket` to 11.0.25 — the same
  mechanism already used here for the Jetty and Logback advisories — without declaring Tomcat as
  a direct dependency of this module, so a later Spring Boot release that ships a newer Tomcat
  still wins and this constraint becomes a no-op.

#### High

- **`POST /opaque/registration/finish` was an unauthenticated, unthrottled enumeration oracle.**
  The rate limiter was consumed only on the recovery path, and the endpoint returned 400 for an
  existing credential and 204 for a new one — defeating the enumeration resistance `authStart`
  provides by manufacturing a KE2 for unknown credentials. Both branches now return 204, under a
  rate-limit token consumed before the existence lookup and a 25 ms floor that covers the write
  the not-exists branch performs.
- **Client-uploaded registration records were stored without validation.** No length check
  against Npk/Nh/Nn/Nm, and the client public key was never validated as a group element. A
  poisoned record made `/auth/start` fail for that identifier while an unknown one received a
  fake KE2 — a second enumeration oracle and a permanent per-identifier denial of service.
  Validated on all three write paths, including `changePasswordFinish`.
- **The server OPRF key was accepted from configuration unvalidated.** `oprfMasterKeyHex: "00"`
  on ristretto255 made every evaluation return the identity element while the deployment appeared
  healthy. Keys congruent to zero mod n are now rejected at startup and per request.
- **Scalar multiplication on the NIST curves was not constant-time.** BouncyCastle resolves the
  default multiplier to window-NAF for P-256/384/521, which leaks through the add/double
  sequence, secret-indexed table lookups, and a window size taken from the bit length. Measured
  17–19% timing separation between scalars of equal bit length and different Hamming weight, on
  a path where the attacker chooses the point and can request unlimited evaluations against a
  long-lived key. Replaced with a Montgomery ladder over a fixed-width scalar; the signal is now
  within noise on every axis measured.
- **Rate limiters and the pending-session store denied all new entries when full**, turning a
  cheap flood of attacker-chosen keys into a total outage. Both now reclaim expired entries
  before refusing. Also fixed a keying bug that made the OPAQUE origin limiter and the
  pre-existing OPRF limiter *global* rather than per-client: `@Context` field injection into a
  singleton JAX-RS resource yields null, so every caller shared one bucket.
- **The Spring Boot security chain competed with the host application's.** It was unconditional
  and matched every URL, so a consumer with their own chain hit
  `UnreachableFilterChainException` at startup on Spring Security 6.2+. It is now registered only
  when the application defines no chain of its own.
- **Spring Boot rewrote every error status to 401.** The ERROR dispatch was not permitted, so
  400, 429 and 503 all reached clients as "unauthorized" — a throttled client would re-prompt for
  a password instead of backing off.
- **Key material was generated at startup when unset, behind only a warning.** `jwtSecretHex`,
  `serverKeySeedHex` and `oprfSeedHex` each fell back to a freshly generated value, while
  `oprfMasterKeyHex` and `allowIdentityKsf` failed startup outright — the same class of
  misconfiguration treated two ways. The generated key is random per process, so this was never
  a key-disclosure risk in library code; the failure is availability and consistency, surfacing
  as intermittent authentication failures long after deployment. Where it did bite is deployment:
  the demo and testserver configs shipped working `${VAR:-<committed>}` fallbacks — including a
  real HMAC signing key — and both Dockerfiles copy those files into the published images, so an
  operator running an image without the environment variables set inherited a key that is public
  in git history. Both halves are fixed together, because emptying the defaults alone would have
  traded a known key for a silently random one.
- **The release pipeline ran unpinned third-party actions alongside the signing key.** Both
  release workflows imported the GPG key and wrote the passphrase to disk, then ran actions
  referenced by mutable tags in the same job. All actions are now pinned by commit SHA, signing
  material is scrubbed after publish, and the manual release refuses to publish from a ref that
  is not an ancestor of `main`.
- **`dropwizard-testing` pulled two vulnerable Apache HttpComponents Core advisories, test-scope
  only** (`hofmann-dropwizard`): its `jersey-apache5-connector` dependency resolved
  `httpcore5`/`httpcore5-h2` 5.4, one patch behind GHSA-hf6x-8p5f-cgmf (HTTP/1 header parsing
  memory-exhaustion DoS) and GHSA-v3jc-474w-2wm6 (HPackDecoder unlimited header list size before
  SETTINGS ACK), both fixed in 5.4.3. Floored via a `testImplementation` constraint rather than
  `api`, since these never appear outside this module's own test classpath — nothing published
  from this module depends on them.
- **`vite` pulled a vulnerable `source-map-js`, dev-only** (`hofmann-typescript`): its `postcss`
  dependency resolved `source-map-js` 1.2.1, one patch behind GHSA-68fv-2mgg-jv7q (event-loop
  DoS through indexed source-map section offsets), fixed in 1.2.2. Raised in the lockfile only;
  the package is a build-time dependency and is not bundled into the published library.

#### Medium

- **The same `jersey-apache5-connector` dependency chain also resolved `httpclient5` 5.6.1**,
  one patch behind GHSA-hjcp-jmpx-g3qm (connection leak on a Content-Encoding decode error leads
  to pool-exhaustion DoS), fixed in 5.6.3. Floored alongside the two entries above, same
  `testImplementation` scope and reasoning.
- **`buildSrc`'s `kotlin-dsl` plugin resolved `kotlin-gradle-plugin` 2.4.0 onto its own
  plugin-resolution classpath**, three minor versions behind GHSA-r937-wjx7-w2jp (unsafe
  deserialization in the Kotlin build cache enables code execution), first fixed in the
  2.4.20-Beta1 pre-release; floored to the stable 2.4.20 instead. This dependency compiles the
  convention plugin scripts under `buildSrc/src/main` and never reaches a published artifact.
  Because it is resolved during plugin application rather than through the project's own
  `dependencies {}` block, the floor is declared on `buildscript.configurations.classpath`
  instead of the `constraints` block used for every other entry in this section — the only
  mechanism Gradle exposes for constraining a plugin's own transitive dependency.
- **`hofmann-rust`'s `Cargo.lock` pinned `crypto-bigint` 0.7.5 and `ctutils` 0.4.2**, both
  reached through the `p256`/`p384`/`p521` curve crates. RUSTSEC-2026-0387 (timing variability
  in `crypto-bigint` operations intended to be constant-time, fixed in 0.7.6; 0.7.5 is also
  yanked) and RUSTSEC-2026-0385 (non-constant-time mask generation and `u128` comparisons in
  `ctutils`, fixed in 0.4.4) failed the `cargo audit` CI step. The lockfile now resolves
  `crypto-bigint` 0.7.10 and `ctutils` 0.4.6. A library's lockfile does not travel to its
  consumers, so downstream crates should run `cargo update -p crypto-bigint -p ctutils` too.
- **`hofmann-rust` resolved `curve25519-dalek` 5.0.0**, affected by RUSTSEC-2026-0620 (scalar
  multiplication arithmetic bug in the AVX-512 backend), fixed in 5.1.0. The advisory failed the
  `cargo audit` CI step on every open pull request. Unlike the entry above, this is a direct
  dependency, so the requirement in `Cargo.toml` is raised from `5` to `5.1` and downstream
  crates pick up the fixed version without a manual `cargo update`.
- **`hofmann-rust`'s `Cargo.lock` pinned `serde_json` 1.0.154**, affected by RUSTSEC-2026-0650
  (parsing a `Value` from untrusted input can overflow the stack), RUSTSEC-2026-0649
  (deserializing `RawValue` from a map skips JSON validation), both fixed in 1.0.157, and
  RUSTSEC-2026-0659 (a `bool` map key can produce a non-UTF-8 error message), fixed in 1.0.156.
  The advisories failed the `cargo audit` CI step on every open pull request. `serde_json` is a
  dev-dependency used only by the test suite, so it never reaches the published crate; the
  lockfile now resolves 1.0.157 and `Cargo.toml` is unchanged.
- **`hofmann-rust`'s `Cargo.lock` pinned `ecdsa` 0.17.0 and `p521` 0.14.0**, affected by
  RUSTSEC-2026-0675 (P-521 prehash signing reuses the RFC 6979 nonce and discloses the private
  key) and RUSTSEC-2026-0662 (`p521` digest/prehash signing can leak private keys), fixed in
  0.17.1 and 0.14.1. Both old versions are also yanked, as are `serde`, `serde_core` and
  `serde_derive` 1.0.229; together these failed the `cargo audit` CI step on open pull requests.
  This crate does no ECDSA signing. The lockfile now resolves the fixed versions and
  `serde` 1.0.230. `Cargo.toml` is unchanged, so downstream crates that sign with P-521 should
  run `cargo update -p ecdsa -p p521` too.

### Breaking changes

- **Rust: `GroupSpec` gained eight required methods**, so any downstream implementation of that
  trait stops compiling until it supplies them: `generator`, `validate_element`,
  `deserialize_scalar`, `linear_combination`, `scalar_add`, `scalar_sub`, `scalar_mul` and
  `scalar_is_zero`. The DLEQ layer needs all eight and the trait had none of them.

  **Required rather than defaulted, deliberately.** A default implementation would have to guess
  at the encoding conventions the trait exists to own — big-endian scalars on the NIST curves,
  little-endian on ristretto255; an identity element that has no compressed encoding on three
  curves and a perfectly valid all-zero one on the fourth. A group that inherited those defaults
  would compile and compute the wrong answer. A missing method is a compile error, which is the
  outcome to prefer.

  Only implementors of the trait are affected; callers of `WeierstrassGroupSpec`,
  `Ristretto255GroupSpec`, `OprfCipherSuite`, `OpaqueClient` and `OpaqueServer` are not. As in
  3.0.0, this is a Rust-crate-only break: the Java artifacts and the TypeScript package are
  unaffected by it.

- **Three Java records gained components.** `ServerConnectionInfo`, `OprfClientConfig` and
  `OprfClientConfigResponse` each kept a secondary constructor with the old signature, so
  ordinary construction still compiles unchanged:

  | Record | Was | Now |
  |---|---|---|
  | `ServerConnectionInfo` | `(URI endpoint)` | `(URI endpoint, String oprfBasePath)` |
  | `OprfClientConfig` | `(OprfCipherSuite suite)` | `(OprfCipherSuite, String voprfServerPublicKeyHex, String poprfServerPublicKeyHex)` |
  | `OprfClientConfigResponse` | `(String cipherSuite)` | `(String cipherSuite, List<OprfModeInfo> modes)` |

  What does break is anything depending on the *canonical* shape: a record deconstruction pattern,
  reflective component enumeration, or a subclass-style copy that rebuilds one positionally.
  Nothing in tree does any of those — the addition was checked against every call site — but a
  consumer might. `equals`/`hashCode` also now consider the new components, which for two configs
  differing only in a pinned key is the correct answer rather than a change of behaviour.

- **The OPRF client contexts are `AutoCloseable` and copy their input.** `ClientHashingContext`,
  `VoprfClientContext` and `PoprfClientContext` gained `close()`, and `ClientHashingContext` now
  copies the `input` array in its canonical constructor rather than aliasing the caller's — the
  other two already did. See *Fixed* for why. Four things can break, and an earlier draft of this
  entry claimed none could:

  - **A `null` literal no longer compiles.** `hashingContext(null)` and `performHash(null, id)` are
    now ambiguous between the `byte[]` and `String` overloads. Cast at the call site.
  - **`equals` changed.** Records compare `byte[]` components by reference, so two
    `ClientHashingContext` built from the *same* array used to be equal and now are not. Anything
    keying a collection on a context, or asserting equality in a test, is affected.
  - **Mutating the array you passed no longer changes a context you already built**, which is the
    point of the copy but is a visible difference for a caller that relied on it.
  - **`ClientHashingContext` rejects a null input at construction** rather than failing later
    inside `hashToGroup`.

  Behaviour of the protocol itself is unchanged — the RFC 9497 vectors and the Java↔TypeScript
  cross-implementation tests pass untouched.

  **`close()` is now guarded — see the next entry, which supersedes this one.** These contexts
  shipped unguarded in an earlier state of this release, where a closed context answered wrongly
  rather than failing.

- **Six client-side `AutoCloseable` types are now final classes rather than records**, and a
  closed one refuses to be used instead of answering wrongly. `ClientHashingContext`,
  `VoprfClientContext`, `PoprfClientContext`, `ClientAuthState`, `ClientRegistrationState` and
  `AuthResult` are affected. See *Security* for what the old behaviour cost.

  Constructor signatures and every accessor name are unchanged, so ordinary calling code compiles
  and runs untouched. Three things can break:

  - **`equals` and `hashCode` are now identity-based**, since these are no longer records. Note the
    generated ones compared `byte[]` components by *reference* and were already close to useless
    here. Value equality was deliberately not re-implemented: a content-based `equals` over a
    secret is a variable-time comparison of secret material, which is a worse thing to hand a
    caller than no `equals` at all.
  - **Record patterns no longer deconstruct them.** `case ClientAuthState(var blind, ...)` does not
    compile; call the accessors.
  - **Reading any of them after `close()` now throws** `ClosedContextException`, where it
    previously returned a value derived from zeroes. If you have code doing that, it was already
    producing wrong answers.

  `requestId()`, `size()`, `isClosed()` and `toString()` stay available on a closed instance, as
  does `AuthResult.ke3()` — `close()` does not zero it and it is a MAC over a transcript already
  sent.

  `ClosedContextException` extends `IllegalStateException`, so a broad catch still works. It is a
  subclass rather than the bare type because BouncyCastle's `DecoderException` is also an
  `IllegalStateException`, and this library wraps that into `SecurityException` specifically so a
  hostile server cannot choose the exception type an application sees; a local lifetime bug filed
  under the same type would undo that.

  **What was considered and not done:** replacing the `BigInteger` blinds with a zeroable scalar
  holder. They remain unclearable, which the types have always documented as the larger residual
  exposure, and this refactor is the one that would make the change cheap. It was left out because
  the values are consumed as `BigInteger` by `OpaqueAke` and `OpaqueCredentials`, which is separate
  work.

- **The Spring Boot default security chain bean is renamed** from `securityFilterChain` to
  `hofmannSecurityFilterChain`. Nothing needs to change unless you referenced it *by name* — a
  `@Qualifier("securityFilterChain")`, an injection by that bean name, or an override that relied
  on matching it. Referencing a library's chain bean by name was never something this project
  invited, so the expected impact is nil, but it shipped under the old name in 3.0.0 and is
  therefore a visible change rather than an internal one.

  The reason is a startup failure it removes. `securityFilterChain` is the name Spring Boot's own
  reference documentation uses, so a consumer whose *auto-configuration* defined a bean of that
  name did not get the documented back-off — they got `BeanDefinitionOverrideException` and an
  application that would not start. That collision happens at bean-definition registration, which
  is earlier than any condition or post-processor can intervene, so a distinct name is the only
  fix. The same argument was already made for `hofmannCorsConfigurationSource` and simply had not
  been applied to the chain.

- **`OpaqueClientConfig.fromServerConfig(cfg)` and `OpaqueHttpClient.create(url)` now throw**
  against a server offering the identity KSF or parameters below the floor. Warning and
  proceeding was considered and rejected: a warning that the attacker's own payload triggers does
  not stop the client writing an unstretched record. To opt in locally — for a dev server
  deliberately configured with `allowIdentityKsf` — use `fromServerConfig(cfg, true)` in Java or
  `create(url, { allowWeakServerKsf: true })` in TypeScript, or pin an `OpaqueClientConfig`
  through the client manager's overrides map, which does not consult the server at all.
- **The Spring CORS bean is renamed** from `corsConfigurationSource` to
  `hofmannCorsConfigurationSource` and is now `@ConditionalOnMissingBean`. The old name collided
  with any application that declared its own bean of that name — failing startup — and silently
  overrode applications configuring CORS through `WebMvcConfigurer`, because Spring Security
  prefers a bean of that exact name. Override the new name to customise it.
- **`POST /opaque/registration/finish` returns 204 for an already-registered credential**
  instead of 400. The record is still never overwritten; only the signal changed. A client using
  this endpoint to detect existing accounts must stop.
- **JAX-RS resource method signatures changed.** `OpaqueResource`'s six unauthenticated endpoints
  and `OprfResource.evaluate` take an additional `HttpServletRequest` parameter, needed to key
  rate limits by origin. This affects callers invoking the resource classes directly; it is
  transparent to HTTP clients.
- **OPAQUE server private keys now use the cipher suite's canonical scalar encoding.** Unchanged
  on P-256/P-384/P-521. On **ristretto255** the encoding is now little-endian per RFC 9496, where
  it was previously big-endian — so a raw private key produced by the old code is byte-reversed
  relative to what `Server`'s constructor now expects. Java previously disagreed with both the Rust
  and TypeScript ports on this; it now matches them.

  Deployments configure *seeds* (`serverKeySeedHex`), not raw private keys, so every framework
  path is unaffected. The exposed case is a consumer that persisted raw `sk` bytes and calls
  `new Server(...)` directly — for instance through the documented KMS-backed
  `opaqueServerKeyDetailSupplier` override. **That failure is always loud and always at startup**:
  the constructor checks the supplied public key against the one the private key derives, so a
  stale-encoding key fails to boot rather than degrading. Measured on 200 fresh ristretto keypairs
  in the old encoding: 186 rejected as non-canonical, 14 rejected on the public-key mismatch, 0
  silently accepted. `deserializeScalar` also refuses a scalar at or above the group order, where
  the old path silently reduced.
- **`RecoveryChallenger` gained three default methods** and `RecoveryVerifyRequest` gained an
  optional `challengeId` component. Existing implementations compile and behave exactly as before.
  Delivering the challenge id is what closes the targeted recovery lockout; see `RECOVERY.md`.
- **`OprfResource` and `OprfController` constructors** take the VOPRF and POPRF managers. The
  previous signatures remain as delegating overloads that pass null, which is the supported way to
  run base mode only.
- **Spring Boot components are now registered by the autoconfiguration** via `@Import` rather
  than requiring the consumer's component scan to reach
  `com.codeheadsystems.hofmann.springboot`. Applications already scanning that package are
  unaffected — the duplicate definition is discarded.
- **Only compressed SEC1 group elements are accepted on the wire.** `deserializePoint` now
  requires exactly `Ne` bytes with a `0x02`/`0x03` prefix, so uncompressed (`0x04`) and hybrid
  (`0x06`/`0x07`) encodings are rejected with 400 wherever they previously worked — which
  included the base-mode OPRF and every OPAQUE endpoint. This is a wire-compatibility
  tightening, not only internal hardening: serialization has always emitted compressed, and the
  Java, Rust and TypeScript clients all send compressed, so no first-party client is affected.
  **A third-party client that sends uncompressed elements will break.** RFC 9497 §2.1 requires
  `DeserializeElement` to be the inverse of `SerializeElement`; accepting three encodings for one
  group element let a re-encoding bypass anything keyed on the encoded element rather than the
  point it denotes — rate limiters, caches, replay dedup, audit logs.
- **A JWT signing key shorter than 32 bytes is now refused**, at construction and on every token
  issue, per RFC 8725 §3.5. A deployment running a short `jwtSecretHex` will fail to start rather
  than sign with a brute-forceable key. A custom `Supplier<JwtKeyDetail>` must now also be
  callable at construction time, not only at first token issue.
- **The package `com.codeheadsystems.rfc.opaque.internal` is gone.** `OpaqueOprf`,
  `OpaqueCredentials`, `OpaqueEnvelope` and `OpaqueAke` moved into
  `com.codeheadsystems.rfc.opaque` and are now package-private and `final`. No production code
  outside `Client` and `Server` referenced them — only three of this module's own tests did, and
  they moved with it — and the package was labelled internal in its own name and in `OPAQUE.md`,
  so a consumer importing it was already outside the supported API. But it was public, so this is
  a visible removal rather than an internal one.

  The label was the whole problem. Every capability deliberately kept off `Client` and `Server`
  the release before — a caller-supplied OPRF blind, envelope nonce, masking nonce and server AKE
  seed — was `public static` one package over with the same bodies, and
  `OpaqueAke.generateKE2` took the masking nonce and the server AKE seed as ordinary parameters,
  which no name-based check could have caught. A reviewer reconstructed all five from another
  package using public API and no reflection, including a full authentication replay. Folding the
  package in is what closes that route; a bridge would have left a second entry point to keep in
  step with the first.

  Two mechanisms hold it, since the previous attempt was held by a comment. `PackageBoundaryTest`
  enumerates the compiled package and pins its public methods, constructors *and fields* by
  signature, so a new public member fails a test rather than passing a filter. Fields are in that
  list because a reviewer added a `public static final BigInteger RFC_TEST_BLIND` to `Client`
  against a draft that read only methods, and the build stayed green — a published blind constant
  being the single worst thing that can appear on this API. And the jar now seals
  `com/codeheadsystems/rfc/opaque/`: package-private is keyed on the package *name*, so a class
  declared into that package from another jar compiled against these methods and called them —
  reproduced, and reproduced as refused with the seal in place, since a sealed package must load
  from a single code source. `:hofmann-rfc:verifyOpaquePackageSealed` runs as part of `check` and
  asserts this by *loading* — it puts a second code source for the package in front of the built
  jar and requires the refusal — rather than by reading the manifest string, which would pass
  against a manifest that is present but not enforced.

  Sealing rather than a `module-info.java`, which was the alternative on the table: a
  `module-info` is inert on the class path, which is how this library is consumed, so it would
  have left the ordinary consumer where they started. Sealing applies to both paths. **If you
  shade or relocate `hofmann-rfc` into a merged jar, keep the manifest section** — a fat-jar
  plugin that drops it silently reopens the split-package route, and one that keeps it while
  splitting the package across code sources will fail at class load.

  **This does not make the behaviours unreachable, and does not claim to.** A caller who hands the
  library a rigged `SecureRandom` — through `OprfCipherSuite.Builder.withRandom` or
  `OpaqueConfig.withRandomConfig`, both production API, `withRandom` being how an operator installs
  an HSM-backed source — fixes the blind, the envelope nonce, the masking nonce, the server AKE
  seed and the server nonce all at once, from any package, with no reflection. A reviewer replayed
  a full authentication that way against the fixed tree, and recovered a server's long-term key
  from a rigged suite RNG. That residual is accepted, with its reasoning on
  `OprfCipherSuite.withRandom`: nothing can distinguish a hardware source from a fixed-output stub.
  A fixed-blind KE1 can likewise be hand-assembled from the public `GroupSpec` and
  `ClientAuthState`'s public canonical constructor.

  What changes is the accident surface. Passing a constant to a parameter that asks for one is what
  pasting an RFC test vector into production code looks like, and it is a one-liner from a method
  named for testing. Writing a `SecureRandom` whose `nextBytes` ignores its buffer is not something
  anyone does without meaning to.
- **`SessionData` no longer carries the OPAQUE session key.** Nothing read it back, and the
  record's generated `toString()` rendered it in full. Third-party `SessionStore` implementations
  that construct `SessionData` need the argument removed;
  `JwtManager.issueToken(String, String)` is deprecated and now discards its second argument.
- **secp256k1 hash-to-curve was removed**, along with the classes that served it: `HashToCurve`,
  `HashToField`, `SimplifiedSWU` and `IsogenyMap` are gone, as are
  `WeierstrassGroupSpecImpl.forSecp256k1()` and `Curve.SECP256K1_CURVE`. secp256k1 was never an
  OPRF or OPAQUE cipher suite — it existed only to exercise the RFC 9380 §8.7 isogeny path — so
  no wire format, stored registration record, or TypeScript/Rust client is affected. The four
  supported suites are unchanged. See *Changed* for why BouncyCastle cannot serve it.
- **`WeierstrassGroupSpecImpl`'s canonical constructor changed** from
  `(Curve, HashToCurve, HashToField)` to `(Curve, BcWeierstrassHashToCurve, OPRFHashToScalar)`, and
  the accessor `hashToScalarFieldImpl()` is now `hashToScalarImpl()`. The
  `P256_SHA256`/`P384_SHA384`/`P521_SHA512` constants — how every caller in this repository and
  the documented integrations obtain a spec — are unaffected.
- **A domain separation tag longer than 255 bytes is now rejected on the NIST curves.**
  `GroupSpec.hashToGroup` and `GroupSpec.hashToScalar` throw `IllegalArgumentException` where the
  previous implementation applied the RFC 9380 §5.3.3 `H2C-OVERSIZE-DST-` rewrite; this is
  BouncyCastle's `XmdMessageExpansion` behaviour and it cannot be overridden on the hash-to-scalar
  path. ristretto255 still performs the rewrite, since it keeps this module's own
  `ExpandMessageXmd`. Every DST this library generates is well under 40 bytes, so this is reachable
  only by a caller passing its own oversize tag.

### Changed

- The origin-keyed rate limiter added for OPAQUE is **disabled by default**. As a blanket default
  it throttled legitimate deployments — one login draws two tokens, so a corporate NAT or mobile
  CGNAT shares one bucket — while an attacker sidesteps it with a few dozen addresses, or one
  IPv6 /64. Enable it by overriding `RateLimitConfigSupplier.originRateLimitConfig()`.
- OPRF keys at or above the group order are normalised rather than rejected. Such a key already
  works, since scalar multiplication reduces modulo the order, and `openssl rand -hex 32` — the
  documented recipe — exceeds ristretto255's order about 94% of the time. Rejecting would have
  broken live deployments whose stored outputs only that key reproduces. A warning is logged.
- Constant-time scalar multiplication costs roughly 2.4x on the primitive: about 0.5 ms extra per
  login on P-256 server-side. On the client the production Argon2id KSF swamps it entirely.
- **RFC 9380 hash-to-curve on the NIST curves is now BouncyCastle's**, from its
  `org.bouncycastle.crypto.hash2curve` package, which ships in the `bcprov-jdk18on` 1.85.2 this
  project already depends on. `hash_to_curve` goes through BouncyCastle's `HashToField`,
  `SimplifiedShallueVanDeWoestijneMapToCurve` and `NistCurveProcessor`, sequenced by the new
  `BcWeierstrassHashToCurve`; `hash_to_scalar` goes through its `OPRFHashToScalar`. That retires
  roughly 750 lines of hand-rolled field, SSWU and isogeny arithmetic.

  **Output is byte-identical.** The substitution is pinned by the RFC 9380 Appendix J vectors for
  all three curves and, more decisively, by the RFC 9497 and RFC 9807 vector suites and the
  cross-implementation vectors, all of which exercise `hashToGroup` and `hashToScalar` end to end
  and would fail on any deviation. `OPRFHashToScalar` derives the same 48/72/98-byte expansion
  lengths the superseded `HashToField` scalar factories hard-coded.

  ristretto255 is untouched and keeps its own implementation: BouncyCastle has no ristretto255 or
  decaf448 support. Neither can it serve secp256k1, whose `A = 0` requires Simplified SWU on a
  3-isogenous curve — the only isogeny BouncyCastle implements is the BLS12-381 G1 one.

  The constant-time Montgomery ladder is **not** affected. It guards `scalarMultiply`, where a
  long-lived key meets an attacker-chosen point; hash-to-curve is a separate path and was never
  constant-time in either implementation, a property BouncyCastle documents outright.

### Upgrade notes

- **JWTs issued before this upgrade under a non-canonical credential identifier will no longer
  match** on delete or change-password until the user re-authenticates. No client in this
  repository ever emits a non-canonical spelling and sessions are in-memory with a 3600 s default
  TTL, so this should not be observable in practice.
- Existing registration records remain valid. There is no wire-format or protocol change, and all
  RFC 9380, RFC 9497 and RFC 9807 vectors pass unchanged, as do the cross-implementation
  (Java/TypeScript ↔ Rust) vectors.
- Deployments that set `oprfMasterKeyHex` to a value congruent to zero modulo the group order
  will now **fail to start**. This is intentional: such a deployment had no effective OPRF key.

### Known limitations

Recorded in `TODO.md` rather than left implied:

- Rate limiting bounds memory, not throughput. The limiter in front of the unauthenticated
  endpoints can no longer be exhausted by varying the key — it pre-allocates its buckets — but an
  attacker sending enough traffic to drain every slot still denies service, as they would against
  any per-key limit.
- **Identifier squatting is bounded but not eliminated.** The origin limiter caps the rate at
  which a single source can claim unregistered identifiers; nothing stops a distributed attacker
  claiming them slowly. Eliminating it requires proof of identifier ownership — email or SMS
  confirmation before a registration is honoured — which belongs to the deployment, not the
  library.
- The OPAQUE `context` is verified against a locally supplied value only when the caller opts in
  by passing one. Requiring it would break every existing caller, so the default still accepts the
  server's value.
- Rate-limit slots are shared: distinct keys can hash to the same bucket and therefore share a
  budget. The per-process seed is folded through the key's characters, so collisions cannot be
  solved for offline, but per-key accounting is approximate rather than exact.
- **An unauthenticated caller can still lock a victim out of account recovery.**
  `recovery/start` and `recovery/verify` bound guessing per account, so a handful of requests
  naming a victim spend that victim's budget. The origin limiter bounds the rate per source and
  the limiter can no longer be exhausted, but a targeted lockout is cheap. Closing it needs
  something an attacker cannot supply on the victim's behalf — proof-of-work, or the email round
  trip that recovery ownership rests on anyway.
- **`authStart`'s constant-time floor ships without its regression test.**
  `theStoresHitMissGapDoesNotReachTheCaller` is commented out as flaky, so nothing in the build
  would notice the floor being removed or mis-scoped. The fix is in and the reasoning behind it is
  recorded under *Security*; the guard against it silently regressing is not. See that entry.

## [3.0.0] - 2026-08-04

> **The only breaking change in this release is in the Rust `hofmann-rfc` crate**, whose
> RNG parameter types change with the RustCrypto 0.14 upgrade. The Java artifacts and the
> TypeScript package have no source changes since 2.1.0 — they move to 3.0.0 only to stay
> in lockstep with the crate. Java and TypeScript users can upgrade with no code changes.
>
> No wire-format or protocol change in any implementation. All RFC 9380, RFC 9497 and
> RFC 9807 test vectors pass unchanged, so existing registration records remain valid and
> cross-implementation (Java/TypeScript ↔ Rust) interop is unaffected.

### Changed

#### RustCrypto 0.14 upgrade (`hofmann-rfc` crate — **breaking**)

- Moved the whole RustCrypto dependency set to the 0.14 line: `elliptic-curve`,
  `p256`, `p384`, `p521` and the newly split-out `hash2curve` crate at 0.14, plus
  `sha2` 0.11, `hmac` 0.13, `digest` 0.11 and `rand`/`rand_core` 0.10. Previously the
  curve crates were held at 0.13 because a partial bump puts two incompatible copies
  of `elliptic-curve` in the tree; the `ignore` list in `.github/dependabot.yml` that
  enforced that is now gone.
- **Breaking:** RNG parameters take `rand_core::CryptoRng` (0.10) instead of
  `rand_core::CryptoRngCore` (0.6). This affects `GroupSpec::random_scalar`,
  `OpaqueConfig::random_bytes`, and the `OpaqueClient`/`OpaqueServer` methods that
  accept an RNG. Callers using `rand::thread_rng()` should now use `rand::rng()`.
- Dropped the unused `hkdf` and `generic-array` dependencies. HKDF is implemented
  directly on HMAC in `OpaqueCipherSuite`; the `hkdf` crate was never called.
- `argon2` stays at 0.5 (0.6 is still a release candidate) and is now the only source
  of duplicate crates in the dependency tree, via `blake2` and `password-hash`.
- The crate is now `rustfmt`-clean; `cargo fmt --all --check` passes.

#### Dependency updates (Java)

- `auth0-jwt` 4.5.2 → 4.6.0, `bouncy-castle` 1.84 → 1.85, `jackson` 2.22.0 → 2.22.1,
  `tools-jackson` 3.2.0 → 3.2.1, `junit-jupiter` 6.1.0 → 6.1.2, and the
  `com.gradleup.nmcp.settings` plugin 1.6.0 → 1.6.1, plus a Gradle wrapper bump.

#### Dependency updates (TypeScript)

- Dev-dependency updates only (`vite`, `vitest`, `@types/node`); no runtime dependency
  or source changes.

## [2.1.0] - 2026-06-28

> Backward-compatible hardening and bug-fix release; no breaking API changes to the Java
> artifacts. **Rust note:** the `hofmann-rfc` crate's Argon2id KSF salt is corrected from 32 to
> 16 bytes to match the Java and TypeScript implementations and RFC 9807. A Rust 2.0.0 server
> using Argon2id derived a different `randomized_pwd`, so credentials registered against a Rust
> 2.0.0 server with Argon2id must be re-registered after upgrading — and cross-implementation
> (Java/TypeScript ↔ Rust) OPAQUE interop with Argon2id now works.

### Security

#### OPRF endpoint rate limiting (`hofmann-server`, `hofmann-springboot`, `hofmann-dropwizard`)

- **Spoofable `X-Forwarded-For` rate-limit bypass** — the unauthenticated OPRF endpoint keyed its
  rate limiter on the attacker-controlled left-most `X-Forwarded-For` value (and the Dropwizard
  adapter collapsed every client to the literal `"unknown"` when the header was absent). An
  attacker could rotate the header per request to mint unlimited buckets, or trigger a single
  shared-bucket self-DoS. The client IP is now taken from the real socket peer by default;
  `X-Forwarded-For` is honoured only when the new opt-in `trustForwardedHeaders` /
  `hofmann.trust-forwarded-headers` is enabled, and in that mode the **right-most**
  (proxy-appended) entry is used so an appending proxy cannot be tricked into trusting a spoofed
  value.
- **Unthrottled `recoveryVerify`** — account-recovery challenge verification consumed no rate-limit
  token yet ran an unconditional 250&nbsp;ms latency floor on the request thread, enabling online
  challenge-code brute-forcing and a thread-exhaustion DoS. Every attempt is now throttled by the
  per-credential recovery rate limiter (default capacity raised 3 → 6 to fit a full legitimate
  recovery plus retry headroom), and a throttled attempt returns HTTP 429.
- **Unbounded request bodies (memory-amplification DoS)** — request-body size is now enforced
  regardless of framing. The Dropwizard adapter bounds the entity stream (its previous
  `Content-Length` check was bypassable via chunked transfer encoding), and the Spring Boot adapter
  gained a `BodySizeLimitFilter` (it previously had no body-size limit at all) covering both
  `getInputStream()` and `getReader()`. The OPAQUE/OPRF wire DTOs additionally cap each encoded
  field length.

### Fixed

- **Rust Argon2id salt length** (`hofmann-rfc`) — corrected from 32 to 16 bytes to match the
  Java/TypeScript implementations and RFC 9807, fixing cross-implementation OPAQUE interop when
  Argon2id is enabled (see the release note above).
- **`InMemorySessionStore` memory leak** (`hofmann-server`) — the credential → JTI reverse index is
  now kept in sync when sessions expire lazily, instead of accumulating stale entries unbounded.
- **`InMemoryPendingSessionStore` startup crash on short TTLs** (`hofmann-server`) — the reaper
  period is now guarded so a TTL of 1–3 seconds no longer throws `IllegalArgumentException` at
  construction.

### Changed

- **Dependencies** — Dropwizard 5.0.1 → 5.0.2, Spring Boot 4.0.6 → 4.1.0, Jackson 2.21.4 → 2.22.0,
  tools-jackson 3.1.3 → 3.2.0, Gradle wrapper 9.5.1 → 9.6.0; added `jakarta.servlet-api` (6.1.0,
  `compileOnly`) for socket-peer access in the OPRF resource.
- **New configuration options** — `trustForwardedHeaders` (Dropwizard) /
  `hofmann.trust-forwarded-headers` (Spring; default `false`), and `hofmann.max-request-body-bytes`
  (Spring; default 64&nbsp;KiB, mirroring the existing Dropwizard `maxRequestBodyBytes`).

### Tests

- Added cross-implementation OPAQUE conformance vectors asserting the Java implementation matches
  the independent Rust implementation byte-for-byte for P-384, P-521, and Ristretto255 — the suites
  with no published CFRG known-answer vectors.
- Expanded coverage of security-property branches: enumeration-resistant fake KE2, the
  duplicate-registration takeover guard, single-use pending sessions, rate-limit 429 paths, the
  Spring `BodySizeLimitFilter`, and a Dropwizard integration test proving per-client OPRF
  rate-limit bucket isolation.

---

## [2.0.0] - 2026-06-01

> **Breaking change (Rust + TypeScript only).** The Rust crate (`hofmann-rfc`) and the
> TypeScript package (`@codeheadsystems/hofmann-typescript`) change several public
> signatures to harden against malformed input — see **Changed** for the migration. The
> Java artifacts (`hofmann-*`) have no breaking API changes; the major version bump keeps
> all artifacts on one version line.

### Security

#### Java server (`hofmann-rfc`, `hofmann-server`, `hofmann-springboot`, `hofmann-dropwizard`)

- **Timing side-channel in ristretto255 scalar multiplication** — replaced the variable-time
  right-to-left double-and-add (which branched on each secret-key bit and looped over the
  scalar's bit length) with a constant-time Montgomery ladder. The routine runs server-side
  with the long-term OPRF/OPAQUE key, so the previous leak was remotely exploitable to
  recover that key.
- **Account takeover via registration overwrite** — unauthenticated `registrationFinish` no
  longer overwrites an existing credential (last-write-wins). An attacker who knew a victim's
  credential identifier could previously replace their record. Existing credentials must be
  updated through the authenticated change-password or recovery flow.
- **User enumeration via `recoveryVerify` timing** — `recoveryVerify` now enforces a minimum
  wall-clock time (`RECOVERY_VERIFY_MIN_NANOS`, 250 ms) on both success and failure paths,
  closing the latency oracle that distinguished existing from non-existing accounts.
- **Server-side identity (neutral) element rejection** — the OPRF `blindEvaluate` paths and
  each OPAQUE AKE DH output now reject the all-zero/identity element, matching the existing
  client-side checks (RFC 9497 §3.3.2, RFC 9807).
- **Recovery token no longer logged** — `InMemoryRecoveryTokenStore` no longer writes the raw
  single-use recovery token to the DEBUG log.
- **Recovery-token consumption rate-limited** — `registrationFinish` (where the recovery token
  is consumed) is now throttled by the per-credential recovery rate limiter;
  `RateLimitExceededException` maps to HTTP 429, and a token supplied when recovery is
  unconfigured is treated as invalid instead of throwing.

#### TypeScript client (`@codeheadsystems/hofmann-typescript`)

- **Identity (neutral) element rejection** — `CipherSuite.finalize` rejects an identity OPRF
  evaluated element (RFC 9497 §2.1) and `CipherSuite.dhMultiply` rejects an identity peer DH
  contribution and result (RFC 9807 §6.3), for both the NIST and ristretto255 suites.
  `@noble/curves` already rejects the identity for the NIST suites, but **accepts** the
  all-zero ristretto255 encoding, so a malicious server could previously collapse the OPRF
  output to a fixed, key-independent value (degrading the OPRF to an unsalted hash of the
  input) or strip its contribution from the OPAQUE-3DH transcript.

#### Rust library (`hofmann-rfc`)

- **No panics on malformed/identity elements** — point decoding and `GroupSpec::scalar_multiply`
  now return errors instead of panicking on attacker-controlled bytes (a wrong-length or
  off-curve encoding, or the identity element). The OPRF/OPAQUE server paths feed the
  client-supplied blinded element and AKE public key straight into `scalar_multiply`, so a
  malformed request previously panicked the handling thread — a remote, unauthenticated denial
  of service now that the crate can build a server directly.
- **Bounds-checked credential response** — the OPAQUE client validates the (untrusted)
  `masked_response` length before unmasking and `Envelope::deserialize` rejects short input,
  so a malicious server can no longer panic the client while unmasking/slicing.

### Changed

- **Rust (breaking): point operations return `Result`.** `GroupSpec::scalar_multiply`,
  `OprfCipherSuite::finalize`, `Envelope::deserialize`, and the OPAQUE flow that builds on them
  — `OpaqueServer::create_registration_response` / `generate_ke2` / `generate_fake_ke2` /
  `generate_ke2_deterministic`, `OpaqueClient::finalize_registration[_deterministic]`, and the
  internal `blind_evaluate` / `create_*_response` / `finalize_registration*` /
  `derive_randomized_pwd` helpers — now return `Result<_, &'static str>`. Add `?` or `.unwrap()`
  at call sites. `scalar_multiply_generator`, `scalar_inverse`, `hash_to_group`, and `blind` are
  unchanged (they only ever see internally-derived, trusted inputs).
- **TypeScript (breaking): standalone HKDF helpers take the hash explicitly.** `hkdfExtract`,
  `hkdfExpand`, and `hkdfExpandLabel` (exported from the package index) now take the hash
  function as their first argument instead of hard-coding SHA-256, which silently produced
  incompatible, truncated key material for the P-384/P-521/ristretto255 suites. Prefer the
  suite-aware `CipherSuite.hkdf*` methods. A `HashFn` type is exported.

---

## [1.3.0] - 2026-03-09

### Added

#### Account recovery (`hofmann-server`, `hofmann-springboot`, `hofmann-dropwizard`)

- **`RecoveryChallenger` SPI** — pluggable interface for out-of-band identity verification
  (email codes, SMS OTP, TOTP, admin approval); implementations define `sendChallenge()` and
  `verifyResponse()` with constant-time comparison guidance
- **`RecoveryTokenStore` interface** — single-use, TTL-limited token storage for recovery
  authorization; `InMemoryRecoveryTokenStore` reference implementation with capacity limits
- **Recovery endpoints** — `POST /opaque/recovery/start` (sends challenge),
  `POST /opaque/recovery/verify` (validates response, issues recovery token); recovery token
  authorizes re-registration for the same credential identifier
- **Recovery DTOs** — `RecoveryStartRequest`, `RecoveryVerifyRequest`, `RecoveryVerifyResponse`
  in `hofmann-model`
- Wired into both Spring Boot (`OpaqueController`, `HofmannAutoConfiguration`) and Dropwizard
  (`OpaqueResource`, `HofmannBundle`); recovery is disabled when no `RecoveryChallenger` bean
  is provided

#### Rate limiting (`hofmann-server`)

- **`RateLimiter` interface** — token-bucket rate limiting with `tryConsume(key)` and pluggable
  implementations; default `InMemoryRateLimiter` suitable for single-node deployments
- **`RateLimitConfig`** — configurable `maxTokens`, `refillPerSecond`, and `maxEntries`
  (prevents OOM from key enumeration)
- **`RateLimitConfigSupplier`** — allows dynamic reconfiguration of rate limit parameters
- Applied to authentication endpoints by default; overridable via `@Bean` (Spring Boot) or
  `withAuthRateLimiter()` (Dropwizard)

#### `PendingSessionStore` interface (`hofmann-server`)

- Extracted pending OPAQUE session storage into a dedicated `PendingSessionStore` interface
  with `InMemoryPendingSessionStore` reference implementation; enables distributed session
  storage (e.g. Redis-backed) for multi-node clusters where authStart and authFinish may
  hit different nodes

#### Rust implementation (`hofmann-rust`)

- **New crate `hofmann-rfc`** — Rust library implementing RFC 9380, RFC 9497, and RFC 9807
- Supports P-256/SHA-256, P-384/SHA-384, P-521/SHA-512, and Ristretto255/SHA-512 cipher suites
- Uses RustCrypto ecosystem: `p256`, `p384`, `p521`, `sha2`, `hmac`, `hkdf`, `argon2`,
  `curve25519-dalek`, `subtle`, `zeroize`
- Full OPAQUE registration + authentication, fake KE2, Argon2id KSF, deterministic test APIs
- Recovery module with `RecoveryChallenger` trait and `InMemoryTokenStore`
- Test suite: RFC vector tests (hash-to-curve, OPRF, OPAQUE), roundtrip tests across all
  four cipher suites, recovery flow tests

### Security

- **HTTP security headers** — `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Strict-Transport-Security` (1 year, includeSubDomains), `Cache-Control: no-store` added
  to all responses in both Dropwizard (`SecurityHeadersFilter`) and Spring Boot
  (`HofmannSecurityConfig`)
- **CORS configuration** — configurable CORS filter added to Dropwizard (`CorsFilter`) and
  Spring Boot; actuator endpoints restricted from external access
- **Constant-time scalar serialization** — removed timing leak in scalar-to-bytes conversion

### Changed

- `JwtManager` moved from `server.auth` to `server.manager` package
- Gradle wrapper bumped from 9.3.1 to 9.4.0

---

## [1.2.1] - 2026-03-08

### Security

- **TS: Constant-time scalar inversion** — Replaced the custom variable-time `modPow()`
  in `suite.ts` with `invert()` from `@noble/curves/abstract/modular`, which provides
  constant-time modular inversion via Fermat's little theorem. Affects OPRF finalize for
  all Weierstrass and ristretto255 suites.
- **TS: Constant-time equality for mismatched lengths** — `constantTimeEqual()` in
  `primitives.ts` no longer early-returns on length mismatch; instead XORs the length
  difference into the accumulator and iterates over `a.length` entries, preventing
  timing-based length leakage.
- **TS: Zero intermediate key material** — `derive3DHKeys()` in `ake.ts` now zeros
  `dh1`, `dh2`, `dh3`, `ikm`, `prk`, and `handshakeSecret` via `.fill(0)` immediately
  after use. `generateKE3()` in `client.ts` zeros `km2` and `km3` after MAC computation,
  including on authentication failure. Matches the Java `OpaqueAke.java` zeroing behavior.
- **Production KSF enforcement** — Added `allowIdentityKsf` property (default `false`)
  to `HofmannProperties` (Spring Boot) and `HofmannConfiguration` (Dropwizard). When
  `argon2MemoryKib=0` without `allowIdentityKsf=true`, startup fails with
  `IllegalStateException`. Prevents accidental production deployment with the identity
  KSF (no key stretching).

### Added

- **`OpaqueAuthenticationError`** — New error class in `hofmann-typescript` thrown for
  HTTP 401 responses from `OpaqueHttpClient._post()` and `deleteRegistration()`. Allows
  callers to distinguish authentication failures from other server errors, matching the
  Java `HofmannOpaqueAccessor` behavior. Exported from the package index.
- **`zeroRegistrationState()` / `zeroAuthState()`** — Utility functions in
  `hofmann-typescript` for zeroing sensitive `Uint8Array` fields in
  `ClientRegistrationState` and `ClientAuthState`. Callers invoke cleanup explicitly
  (matching Java's `AutoCloseable` pattern). Exported from the package index.
- **`IdentityKsfEnforcementTest`** — Unit test verifying that Spring Boot startup rejects
  identity KSF without the opt-in flag, accepts it with the flag, and allows Argon2id
  without the flag.

---

## [1.2.0] - 2026-03-02

### Added

#### Ristretto255/SHA-512 cipher suite

- **Java**: `Ristretto255GroupSpec` — pure Edwards25519 arithmetic (extended coordinates)
  with ristretto255 encode/decode per RFC 9496; `RISTRETTO255_SHA512` constant added to
  `OprfCipherSuite` and `OpaqueCipherSuite`
- **TypeScript**: `RISTRETTO255_SHA512` suite using `@noble/curves/ed25519`
  (`ristretto255_hasher`); `getCipherSuite("RISTRETTO255_SHA512")` factory support
- RFC 9497 test vectors for ristretto255/SHA-512 (`OprfVectorsTest.Ristretto255Sha512`)
- `hashToGroup`: expand_message_xmd to 64 bytes, two 32-byte halves decoded as little-endian
  mod p; `hashToScalar`: 64 bytes decoded as little-endian mod L; scalars serialized as
  32-byte little-endian (unlike Weierstrass big-endian)

#### TypeScript multi-cipher-suite support

- `CipherSuite` interface in `src/oprf/suite.ts` encapsulating all suite-specific operations
- P-384/SHA-384 and P-521/SHA-512 suites (`P384_SHA384`, `P521_SHA512`) alongside existing
  P-256/SHA-256; factory: `getCipherSuite("P384_SHA384")`
- `OpaqueClient(suite?)` and `OprfHttpClient(url, suite?)` accept optional suite parameter
- `OpaqueHttpClient.create(url)` and `OprfHttpClient.create(url)` auto-fetch server config
  and wire the correct cipher suite automatically
- Backward-compatible flat exports default to P-256/SHA-256; existing imports unchanged

#### Integration test module (`hofmann-integration-tests`)

- Cross-cipher-suite tests for OPRF and OPAQUE over P-256/SHA-256, P-384/SHA-384,
  P-521/SHA-512; abstract base class + 3 concrete subclasses per protocol
- Argon2id KSF enabled (1024 KiB, 1 iteration, 1 parallelism) in integration tests
- Cross-client tests: Java server ↔ TypeScript client via `TypeScriptRunner` (ProcessBuilder
  → vitest); driven by `TEST_SERVER_URL` + `TEST_OUTPUT_DIR` env vars; skipped when
  `node_modules/dist` is absent

### Fixed

- **RFC 9807 §4.1.2 — AKE ephemeral key seed size**: `Client.generateKE1()` and
  `OpaqueAke.generateKE2()` were generating AKE key seeds with `Nsk` bytes (32/48/66,
  suite-dependent) instead of the spec-mandated `Nseed = 32 = Nn` (suite-independent).
  Affected P-384 (was 48, now 32) and P-521 (was 66, now 32). P-256 was unaffected
  (Nsk = Nn = 32). Seeds are not transmitted, so no interoperability breakage; existing
  P-256 registrations and sessions are unaffected.
- **RFC 9807 §4.1.2 — envelope PrivateKey seed length**: `OpaqueEnvelope` was deriving the
  client private key seed with `Nsk` bytes instead of `Nseed = 32`. Fixed for P-384 and
  P-521 (breaking change for existing P-384/P-521 OPAQUE registrations; P-256 unaffected).
- **`OpaqueCipherSuite.P521_SHA512`** was incorrectly referencing `CurveHashSuite.P256_SHA256`
  internally; corrected to `CurveHashSuite.P521_SHA512`.
- **`OpaqueClientConfig.fromServerConfig()`** ignored the cipher suite when
  `argon2MemoryKib == 0` (identity KSF path); now correctly forwards the suite name.
- **TypeScript argon2id `hashLength`**: was hardcoded to 32 bytes regardless of suite; now
  parameterized as `suite.Nh` (32/48/64), ensuring correct stretched output length for
  P-384 and P-521.

---

## [1.1.0] - 2026-02-28

### Added

#### `hofmann-typescript` — new npm package

A complete TypeScript/browser client for the Hofmann Elimination server, published separately
to npm as `hofmann-typescript`.

- **RFC 9497 OPRF** (P-256/SHA-256) — `blind()`, `finalize()`, `deriveKeyPair()`, `hashToScalar()`
- **RFC 9807 OPAQUE-3DH** — `OpaqueClient` with `createRegistrationRequest()`, `finalizeRegistration()`,
  `generateKE1()`, `generateKE3()`; deterministic variants for test-vector verification
- **`OpaqueHttpClient`** — full registration, authentication, and deletion flows over HTTP;
  `static async create(baseUrl)` factory auto-fetches `/opaque/config` and applies the
  server's cipher suite, context, and Argon2id parameters automatically
- **`OprfHttpClient`** — wraps `POST /oprf`; `static async create(baseUrl)` fetches
  `/oprf/config` and stores it in `cachedConfig`
- **Argon2id KSF** — `argon2idKsf(memoryKib, iterations, parallelism)` via `hash-wasm`
  (loaded on demand); `identityKsf` for test servers; custom `KSF` interface for any
  async stretching function
- **Interactive demo** — Vite-powered `demo.html` with proxied backend for manual
  testing of OPRF evaluation, OPAQUE registration, authentication, and deletion
- **RFC test suite** — 17 tests against CFRG official vectors for OPRF and OPAQUE-3DH
- **Integration test skeleton** — live-server tests activated via `TEST_SERVER_URL`
  (skipped automatically when the env-var is absent)
- **ESM + UMD dual build** — `dist/hofmann-typescript.js` and
  `dist/hofmann-typescript.umd.cjs`
- **`OpaqueConfigResponseDto`** exported from the package index so callers can type
  the auto-fetched config object

#### Server config endpoints

- `GET /opaque/config` — returns the OPAQUE cipher suite name, context string, and
  Argon2id parameters clients need to self-configure; registered by `HofmannBundle`
  and `HofmannAutoConfiguration`
- `GET /oprf/config` — returns the OPRF cipher suite name; registered alongside the
  existing `POST /oprf` endpoint

#### Java client auto-configuration

- **`HofmannOpaqueClientManager`** — new `@Inject` one-arg constructor
  `(HofmannOpaqueAccessor)` auto-fetches `GET /opaque/config` on first use per
  `ServerIdentifier`, building and caching the `Client` instance; a two-arg constructor
  `(accessor, Map<ServerIdentifier, OpaqueClientConfig>)` accepts per-server overrides
  for CLI tools or offline scenarios where auto-fetch is not suitable
- **`HofmannOprfClientManager`** — same lazy-cache pattern; new `@Inject` one-arg
  constructor auto-fetches `GET /oprf/config`; two-arg override-map constructor for
  CLI/offline use; package-private test constructor accepts a fixed `OprfClientManager`
  to avoid network calls in unit tests
- **`OpaqueClientConfig.fromServerConfig(OpaqueClientConfigResponse)`** — builds the
  correct `OpaqueConfig` from a server config response, selecting `forTesting` when
  `argon2MemoryKib == 0` and `withArgon2id` otherwise
- **`OprfClientConfig.fromServerConfig(OprfClientConfigResponse)`** — builds an
  `OprfCipherSuite` from the server-reported cipher suite name

---

## [1.0.0] - 2026-02-20

First stable release.

### Added

#### Core RFC implementations (`hofmann-rfc`)

- **RFC 9380 — Hash-to-Elliptic-Curves**: `HashToCurve` with Simplified SWU and
  `expand_message_xmd`; supports P-256, P-384, P-521, and secp256k1 (via 3-isogeny)
- **RFC 9497 — OPRF mode 0**: `OprfCipherSuite` with four suites — P-256/SHA-256,
  P-384/SHA-384, P-521/SHA-512, and Ristretto255/SHA-512; `OprfClientManager` and
  `OprfServerManager`; validated against CFRG test vectors
- **RFC 9807 — OPAQUE-3DH**: full registration (3 messages) and authentication (3
  messages including AKE); `OpaqueCipherSuite` wrapping `OprfCipherSuite`; `OpaqueConfig`
  with Argon2id and identity KSF options; `Client` and `Server` classes

#### Server library (`hofmann-server`)

- `HofmannOpaqueServerManager` — framework-agnostic service handling registration,
  authentication, and deletion; exception contract: `IAE → 400`, `SecurityException → 401`,
  `ISE → 503`
- `OpaqueResource` (JAX-RS) and `OprfResource` (JAX-RS) — thin adapters over the manager
- `JwtManager` — HMAC-SHA256 signed JWT issuance and verification
- `CredentialStore` and `SessionStore` interfaces with `InMemoryCredentialStore` and
  `InMemorySessionStore` reference implementations
- Session reaper: TTL-based eviction of stale AKE states (capped at 10,000 pending
  sessions to prevent DoS)

#### Dropwizard integration (`hofmann-dropwizard`)

- `HofmannBundle<C extends HofmannConfiguration>` — wires OPAQUE and OPRF endpoints,
  JWT auth filter, health check, and request-size filter into any Dropwizard application
- `HofmannConfiguration` — YAML configuration with defaults for cipher suite, context,
  server seeds, OPRF master key, Argon2id parameters, JWT secret/TTL/issuer, and request
  size limit
- `withSecureRandom(SecureRandom)` — fluent setter for HSM-backed or custom randomness
- `Supplier<ServerProcessorDetail>` constructor variant for hot OPRF key rotation
- In-memory dev mode (no-arg constructor) with prominent startup warnings

#### Spring Boot integration (`hofmann-springboot`)

- `HofmannAutoConfiguration` — `@ConditionalOnMissingBean` autoconfiguration for all
  server components; every bean is overridable by declaring a replacement `@Bean`
- `OpaqueController` and `OprfController` — Spring MVC adapters
- `application.yml` properties under the `hofmann.*` prefix (camel-case aliases provided)

#### Client library (`hofmann-client`)

- `HofmannOpaqueClientManager` — orchestrates the full OPAQUE registration,
  authentication, and deletion flows; delegates HTTP to `HofmannOpaqueAccessor`
- `HofmannOprfClientManager` — orchestrates the OPRF blind-evaluate-finalize flow;
  delegates HTTP to `HofmannOprfAccessor`
- `HofmannOpaqueAccessor` and `HofmannOprfAccessor` — `java.net.http.HttpClient`-based
  HTTP adapters; `401 → SecurityException`, other errors → typed accessor exceptions
- `OpaqueClientConfig` — `withArgon2id(...)`, `forTesting(...)` factory methods;
  `ServerIdentifier` and `ServerConnectionInfo` models

#### Security hardening

- Constant-time MAC comparison via `MessageDigest.isEqual` (replaces `Arrays.equals`)
- EC point validation on deserialization — identity and off-curve points rejected
- Bounds checks in `KE2.deserialize` and `Envelope.deserialize` before all array copies
- Fermat inversion (`blind.modPow(n-2, n)`) for constant-time scalar inversion in OPRF
  finalization (replaces `BigInteger.modInverse`)
- Subgroup membership check in `WeierstrassGroupSpecImpl.deserializePoint` for
  defense-in-depth against small-subgroup attacks on future cofactor > 1 curves
- Generic error messages on 400/503 responses — original messages logged at DEBUG only
- `ClientAuthState` and `ClientRegistrationState` implement `AutoCloseable`; `close()`
  zeros the password byte array
- Bearer-token protection on `DELETE /opaque/registration`; JWT subject must match the
  credential identifier being deleted
- Request body size filter — HTTP 413 for payloads exceeding `maxRequestBodyBytes` (default 64 KiB)
- OWASP Dependency-Check Gradle plugin configured to fail the build on CVSS ≥ 7
- Injectable `SecureRandom` via `OprfCipherSuite.withRandom(SecureRandom)` and
  `HofmannBundle.withSecureRandom(SecureRandom)`
- Session reaper lifecycle managed via Dropwizard `Managed` and Spring `destroyMethod`

#### Test infrastructure

- RFC 9380 Appendix J test vectors: `P256HashToCurveTest`, `P384HashToCurveTest`,
  `P521HashToCurveTest`
- RFC 9497 Appendix A test vectors: `OprfVectorsTest` (P-256 top-level; P-384, P-521,
  Ristretto255 as `@Nested` classes)
- RFC 9807 test vectors: `OpaqueVectorsTest` (P-256/SHA-256)
- Round-trip tests parameterized over all three Weierstrass cipher suites:
  `RoundTripTest` (OPRF), `OpaqueRoundTripTest` (OPAQUE)
- Dropwizard and Spring Boot integration test suites exercising the full HTTP stack

---

[3.0.0]: https://github.com/codeheadsystems/hofmann-elimination/compare/v2.1.0...v3.0.0
[2.1.0]: https://github.com/codeheadsystems/hofmann-elimination/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/codeheadsystems/hofmann-elimination/compare/v1.4.1...v2.0.0
[1.3.0]: https://github.com/codeheadsystems/hofmann-elimination/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/codeheadsystems/hofmann-elimination/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/codeheadsystems/hofmann-elimination/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/codeheadsystems/hofmann-elimination/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/codeheadsystems/hofmann-elimination/releases/tag/v1.0.0
