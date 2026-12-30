# Testigo conformance suite

Golden test vectors for implementers of the Testigo proof-packet format
([SPEC.md](../SPEC.md) §2.4/§2.5). If your verifier reaches the same verdict
as [`vectors/manifest.json`](vectors/manifest.json) on every packet in
[`vectors/`](vectors/), it implements the verification algorithm correctly.

## The vectors

Each vector isolates **one** verification step: everything before the
targeted check passes, the targeted check fails (or, for `valid-*`,
everything passes). Producer bugs are *signed over* —
`invalid-digest`, `invalid-linkage`, `invalid-content-hash` carry a **valid
signature** around an internal defect, because that is exactly the laundering
a verifier must catch instead of stopping at "signature OK".

**What counts as agreement.** For an independent reader the contract is the
accept/reject verdict on every vector. `firstFailure` names the step each
negative was cut to isolate — the reference verifier is pinned to it, which
is why `verify.mjs` compares the code — but SPEC §2.4 requires rejection
without ranking the structural checks against each other. A reader that
reaches the same verdict through a different structural check is in
agreement. Example: an empty `events` array isolates `range` here (an empty
array cannot describe a nonempty inclusive range) and `events` is reserved
for "not an array"; a reader that reports `events` for the empty case is not
wrong, it is reading the same text in a different order.

| vector | isolates | expected |
|---|---|---|
| `valid-minimal` | — | valid; 5/5 content hashes recompute |
| `valid-redacted-stub` | §2.3 redaction + stubs | valid; 2 redacted + 1 stub **visibly reported** |
| `valid-unknown-kind` | §1.7 open kinds | valid; unknown kinds MUST NOT fail verification |
| `valid-actors` | §1.2.1 open actors | valid; every actor the spec describes and one it doesn't — an unknown actor MUST NOT fail verification |
| `valid-line-versions` | §1.2.2 | valid; one ledger mixing line version 1, version 2 and a newer one |
| `invalid-format` | §2.4 step 1 | reject: unknown format |
| `invalid-keyid` | step 2 | reject: keyid ≠ sha256(publicKey) |
| `invalid-signature` | step 3 | reject: DSSE signature invalid |
| `invalid-small-order-key` | step 3 | reject: public key of order 1 — **one signature fits every payload**, no private key involved |
| `invalid-small-order-key-8` | step 3 | reject: the same forgery with a public key of order 8 |
| `invalid-small-order-signature` | step 3 | reject: honest key, small-order point in the signature; libraries disagree, verifiers must not |
| `invalid-cofactored-signature` | step 3 | reject: honest key; only the equation multiplied by the cofactor holds |
| `invalid-public-key-length` | step 3 | reject: `publicKey` is not 32 bytes (keyid matches!) |
| `invalid-digest` | step 4 | reject: subject digest ≠ packed events (signature valid!) |
| `invalid-linkage` | step 5 | reject: chain broken at a stub (signature + digest valid!) |
| `invalid-content-hash` | step 6 | reject: clean line doesn't recompute (linkage holds!) |
| `invalid-member-after-hash` | §1.5 / step 6 | reject: an extra member after `hash` must not be discarded during recomputation |
| `invalid-payload-after-hash` | §1.5 / step 6 | reject: a duplicate `payload` after `hash` changes the parsed event while keeping its stored hash |
| `invalid-escaped-payload-after-hash` | §1.5 / step 6 | reject: the same override with an escaped JSON member name |
| `invalid-hash-trailing-whitespace` | §1.5 / step 6 | reject: whitespace added after sealing changes the hashed bytes |
| `valid-hash-whitespace` | §1.5 | valid: whitespace present when sealing must be preserved during recomputation |
| `valid-payload-hash` | §1.5 | valid: nested `hash` members and quoted hash-like text remain part of the payload |
| `invalid-redaction-count` | §2.3 / step 6 | reject: `redactionCount` ≠ redacted entries — **stubs are not redactions** |
| `valid-process-context` | §2.6 | valid; predicate carries provider / contextArtifacts / session window / owner derived from the events — a verifier that rejects unknown predicate fields is wrong |
| `invalid-timestamp-window` | §2.6 / step 6c | reject: `startTimestamp` one second off the first line's `ts` (signature valid!) — the window is a claim about the hashed lines and MUST be checked |
| `invalid-process-context-shape` | §2.6 / step 6c | reject: `provider.harness` without a name — optional fields, but well-formed when present |
| `valid-external-evidence` | §1.7 | valid; commitments to a Claude Code transcript and a Compliance API export are reported, never presented as verified |
| `valid-outcome-events` | §1.7 | valid; `check_run` (passed and failed) and `commit` outcome events are accepted and presented as producer-declared, never as verified |
| `valid-timestamped` | §2.5 | valid; RFC 3161 token **declared** (real freetsa.org token) |
| `invalid-timestamp` | §2.5 | **valid** (steps 1–6 pass) — but the timestamp MUST be reported as not matching, never as proof |
| `valid-timestamp-stripped` † | §2.5 | valid, timestamp absent: stripping loses the existence proof but forges nothing |
| `invalid-timestamp-transplant` † | §2.5 | valid, timestamp MUST report mismatch: a token spliced from another packet must never migrate |

† donated by [@Rul1an](https://github.com/Rul1an) from the corpus cross in
[#1](https://github.com/cyl-castillo/testigo/issues/1) — surfaced by adversarial
mutation runs of an independently written checker (spec text only, 11/11
verdict parity with this suite on first run).

A **session-chain subset** ([`../predicate/vectors/`](../predicate/vectors/))
instantiates the same rules under the draft in-toto predicate conventions
(plus `sc-valid-process-context`, the §2.6 members under those conventions)
(`in-toto.io/attestation/session-chain/v0.1` type URI, RFC 3339 `exportedAt`)
so checkers of that predicate have bytes to run against — including two
**migration-guard negatives** † (signature-valid statements carrying the
parent type URI / `exportedAtMs`): they separate a checker that enforces the
migration from one that silently ignores it, and only the key holder can
produce them. The manifest's `enforce` block states what a checker of that
predicate must reject — **binding on what the corpus asserts, informative as
a checker input**: derive your expectations from the spec text and
cross-check the block against that reading (a checker that obeys the block
alone is trusting the producer's declaration, the exact trust the negatives
exist to remove). `verify.mjs` runs both sets.

Three **signed-over mutation vectors** † (`invalid-injected-event-signature`,
`invalid-duplicated-entry-signature`, `invalid-reserialized-line-signature`)
build internally consistent statements — digest, linkage and counts all
repaired — wearing a stale conformance-key signature: they isolate the
envelope check, catching a verifier that trusts the cheaper layers but skips
or misorders the signature. The third also pins byte-exactness: a checker
that canonicalizes lines before hashing cannot distinguish it.

`invalid-timestamp` encodes the subtlest rule: the timestamp lives outside
the signed envelope, so a bad one does not invalidate the packet — it
invalidates only the existence-in-time claim, and saying otherwise in either
direction is a conformance failure.

## Running

```
node verify.mjs                      # run the whole suite (exits non-zero on any mismatch)
node verify.mjs some.proofpack.json  # verify a single packet, print the verdict JSON
node --test hash.test.mjs           # hash regressions: ledger, export, CLI and reference verifier
                                    # (the browser verifier: `npm test` in ../verifier, real browser)
node verify.mjs --profile session-chain ../predicate/vectors/sc-valid-minimal.proofpack.json
node browser-test.mjs               # actual HTML script + WebCrypto in a minimal DOM
node validation-test.mjs            # independent signature checks and profile boundaries
```

[`verify.mjs`](verify.mjs) is a **reference verifier** (Node ≥ 20, zero
dependencies), maintained separately from the generator, CLI and browser.
Its default profile is Testigo; session-chain requires explicit selection.
Running `verify.mjs` alone checks the reference implementation; run
`browser-test.mjs`, `../cli/test.mjs` and `cargo test` for the other
implementations.
The browser test uses the actual embedded script and Node WebCrypto with a
minimal DOM; it is not a visual or cross-browser compatibility test.

The profile regression vectors cover signed unknown predicate types, wrong
statement/payload types, required metadata, false range bounds, sequence
gaps/duplicates/types across full, redacted and stub entries, malformed
actors and line versions, and malformed structures. Full-line sequence
mutations rehash and relink the entire chain;
digests and signatures are regenerated, so a stale signature cannot hide the
semantic failure. Positive guards cover additive fields, unknown kinds,
partial/single-event ranges, all-stub segments, legacy optional fields, and
the draft's artifact/evidence path. The manifests are the complete inventory.
See [validation compatibility and test notes](../docs/validation-review.md).

## The conformance key

Vectors are signed with a **published throwaway key**: Ed25519 seed
`0x42` × 32, key id
`3097e2dee2cb4a34b53840cdb705aed71067c36f68db0e0f559c3f3fa043315f`
(recompute: sha256 of the raw public key). Anything signed with it proves
nothing and never will — it exists so the suite is reproducible:
`generate.mjs` is fully deterministic (fixed timestamps, deterministic
Ed25519, no randomness), so regenerating produces byte-identical vectors.

## Regenerating

```
node generate.mjs
```

The two timestamp vectors embed a real RFC 3161 token
(`fixtures/timestamp-token.b64`, one-time fetch from freetsa.org). Because
signatures are deterministic, the committed token stays valid until the
packet payload itself changes — if it does, `generate.mjs` fails loudly and
prints the exact commands to fetch a fresh token.
