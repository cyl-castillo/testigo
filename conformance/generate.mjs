#!/usr/bin/env node
// Deterministic generator for the Testigo conformance vectors (spec §2.4).
//
// Every vector isolates ONE verification step: the packet is built so that
// all checks before the targeted one pass, and the targeted one fails (or,
// for the valid-* vectors, everything passes). "Producer bug" vectors
// (invalid-digest, invalid-linkage, invalid-content-hash) are signed OVER
// the defect — the signature verifies, the defect is inside — because that
// is exactly the laundering a verifier must catch.
//
// Signing uses a WELL-KNOWN throwaway key (seed = 0x42 × 32, published in
// the README). Packets signed with it prove nothing and never will; the key
// exists so vectors are reproducible byte-for-byte: run this script twice
// and the output is identical. Ed25519 is deterministic, timestamps are
// fixed constants, and there is no randomness anywhere.
//
// The two timestamp vectors need a one-time real RFC 3161 token (fixtures/
// timestamp-token.b64). Without it they are skipped and this script prints
// how to fetch one; because signatures are deterministic, a fetched token
// stays valid across regenerations until the payload itself changes.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { SMALL_ORDER_KEYS, forged, resigned, signedForCofactor, signedWithoutNonce } from "./small-order.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "vectors");
const TOKEN_FIXTURE = path.join(HERE, "fixtures", "timestamp-token.b64");

const FORMAT = "testigo-proofpack/v0.1";
const PREDICATE_TYPE = "https://github.com/cyl-castillo/testigo/attestation/v0.1";
const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const PAYLOAD_TYPE = "application/vnd.in-toto+json";
const TSA_URL = "https://freetsa.org/tsr";

// ---- well-known conformance key ------------------------------------------
const SEED = Buffer.alloc(32, 0x42);
const PKCS8 = Buffer.concat([
  Buffer.from("302e020100300506032b657004220420", "hex"),
  SEED,
]);
const PRIV = crypto.createPrivateKey({ key: PKCS8, format: "der", type: "pkcs8" });
// Raw public key = last 32 bytes of the SPKI DER.
const PUB_RAW = crypto
  .createPublicKey(PRIV)
  .export({ format: "der", type: "spki" })
  .subarray(-32);

const sha256hex = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const KEY_ID = sha256hex(PUB_RAW);

// ---- ledger construction (§1.2, §1.5) -------------------------------------

/// Serialize an event with `hash` as the final member, exactly as the spec
/// hashes it: compact JSON, member order preserved, non-ASCII unescaped.
function makeLine(fields) {
  const unhashed = JSON.stringify({ ...fields, hash: "" });
  const hash = sha256hex(Buffer.from(unhashed, "utf8"));
  return { line: JSON.stringify({ ...fields, hash }), hash };
}

/// Build a chained ledger from event specs. Fixed timestamps keep the whole
/// suite deterministic.
function ledger(specs) {
  let prev = "genesis";
  const out = [];
  specs.forEach((s, seq) => {
    const fields = {
      ...(s.schemaVersion === undefined ? {} : { schemaVersion: s.schemaVersion }),
      seq,
      ts: 1789000000000 + seq * 1000,
      caseId: s.caseId,
      ...(s.turnId ? { turnId: s.turnId } : {}),
      kind: s.kind,
      ...(s.termId ? { termId: s.termId } : {}),
      actor: s.actor,
      payload: s.payload,
      prevHash: prev,
    };
    const { line, hash } = makeLine(fields);
    out.push({ ...fields, line, hash });
    prev = hash;
  });
  return out;
}

// ---- packet construction (§2.1–§2.3) --------------------------------------

function pae(type, payload) {
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${Buffer.byteLength(type, "utf8")} ${type} ${payload.length} `, "utf8"),
    payload,
  ]);
}

/// Assemble, sign and wrap a packet. `mutate` hooks let a vector plant its
/// defect at the right layer (before or after signing).
function packet({
  entries,
  caseId = null,
  project = "conformance",
  range,
  head,
  predicateType = PREDICATE_TYPE,
  payloadType = PAYLOAD_TYPE,
  // Session-chain draft convention (predicate/session-chain.md): RFC 3339
  // exportedAt instead of testigo v0.1's epoch-ms exportedAtMs.
  exportedAtRfc3339 = false,
  // Process context (§2.6, additive): provider / contextArtifacts /
  // startTimestamp / endTimestamp / owner. Spread in place so packets
  // without it keep byte-identical statements.
  extra = null,
  mutateStatement, // producer bug: defect signed over
  mutatePacket, // transport tamper: defect after signing
}) {
  const redactionCount = entries.filter((e) => e?.redacted === true).length;
  const eventsBody = JSON.stringify(entries);
  const statement = {
    _type: STATEMENT_TYPE,
    subject: [
      { name: caseId ?? "ledger", digest: { sha256: sha256hex(Buffer.from(eventsBody, "utf8")) } },
    ],
    predicateType,
    predicate: {
      caseId,
      project,
      ...(exportedAtRfc3339
        ? { exportedAt: "2026-07-17T12:00:00Z" }
        : { exportedAtMs: 1789000100000 }),
      generator: "testigo-conformance/1.0",
      range: { ...range },
      ledgerHead: head,
      redactionCount,
      ...(extra ?? {}),
      events: entries,
    },
  };
  if (mutateStatement) mutateStatement(statement);
  const payload = Buffer.from(JSON.stringify(statement), "utf8");
  const sig = crypto.sign(null, pae(payloadType, payload), PRIV);
  const pkt = {
    format: FORMAT,
    envelope: {
      payloadType,
      payload: payload.toString("base64"),
      signatures: [{ keyid: KEY_ID, sig: sig.toString("base64") }],
    },
    publicKey: PUB_RAW.toString("base64"),
  };
  if (mutatePacket) mutatePacket(pkt, sig);
  return pkt;
}

const full = (ev) => ({ line: ev.line, redacted: false });
const stub = (ev) => ({ stub: { seq: ev.seq, prevHash: ev.prevHash, hash: ev.hash, kind: ev.kind } });
/// Per-protocol redaction: the LINE changes, seq/prevHash/hash stay intact.
const redactLine = (ev, from, to) => ({ line: ev.line.replace(from, to), redacted: true });

// ---- the base ledger shared by most vectors -------------------------------

const CASE = "jira:CONF-1";
const BASE_SPECS = [
  { caseId: CASE, kind: "case_link", actor: "system", termId: "t-1", payload: {} },
  {
    caseId: CASE,
    kind: "prompt",
    actor: "human",
    turnId: "turn-1",
    termId: "t-1",
    payload: { prompt: "deploy the release — api key sk-conformance0000000000000000 must not leak" },
  },
  { caseId: "term:t-2", kind: "prompt", actor: "human", turnId: "turn-x", termId: "t-2", payload: { prompt: "unrelated work" } },
  {
    caseId: CASE,
    kind: "approval_decision",
    actor: "human",
    turnId: "turn-1",
    termId: "t-1",
    payload: { approvalId: "a-1", tool: "Bash", decision: "allow", reason: "reviewed" },
  },
  {
    caseId: CASE,
    kind: "turn_end",
    actor: "agent",
    turnId: "turn-1",
    termId: "t-1",
    payload: { filesChanged: [] },
  },
];
const BASE = ledger(BASE_SPECS);
const HEAD = { seq: BASE.at(-1).seq, hash: BASE.at(-1).hash };
const FULL_RANGE = { fromSeq: 0, toSeq: 4, prevHashBefore: "genesis" };

/// The redacted/stub case export used by several vectors: the prompt's
/// secret auto-redacted, the approval manually redacted, the out-of-case
/// prompt pruned to a stub.
function caseEntries() {
  const manual = (ev) => {
    const v = JSON.parse(ev.line);
    const fields = { ...v, payload: { redacted: "manual" } };
    delete fields.hash;
    return { line: JSON.stringify({ ...fields, hash: ev.hash }), redacted: true };
  };
  return [
    full(BASE[0]),
    redactLine(BASE[1], "sk-conformance0000000000000000", "[REDACTED:api-key]"),
    stub(BASE[2]),
    manual(BASE[3]),
    full(BASE[4]),
  ];
}

// ---- vectors ---------------------------------------------------------------

const vectors = [];
const add = (name, description, pkt, expect, credit) =>
  vectors.push({ name, description, pkt, expect, credit });

const VALID_MINIMAL = packet({ entries: BASE.map(full), range: FULL_RANGE, head: HEAD });

add(
  "valid-minimal",
  "Full-ledger export, every event clean: all checks pass, every content hash recomputes.",
  VALID_MINIMAL,
  { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "none" },
);

add(
  "valid-redacted-stub",
  "Case export with one auto-redacted event, one manually redacted event (payload replaced, hash kept) and one out-of-case stub. Valid; redacted and stub entries MUST be visibly reported (§2.4 step 7).",
  packet({ entries: caseEntries(), caseId: CASE, range: FULL_RANGE, head: HEAD }),
  { valid: true, counts: { entries: 5, recomputed: 2, redacted: 2, stubs: 1 }, timestamp: "none" },
);

add(
  "valid-unknown-kind",
  "Ledger containing an event kind no verifier knows. Verifiers MUST ignore unknown kinds (§1.7): the chain still verifies.",
  (() => {
    const l = ledger([
      { caseId: CASE, kind: "prompt", actor: "human", turnId: "turn-1", termId: "t-1", payload: { prompt: "hi" } },
      { caseId: CASE, kind: "quantum_leap", actor: "system", payload: { novel: true, note: "kinds are open — hashing is content-agnostic" } },
      { caseId: CASE, kind: "turn_end", actor: "agent", turnId: "turn-1", termId: "t-1", payload: {} },
    ]);
    return packet({
      entries: l.map(full),
      range: { fromSeq: 0, toSeq: 2, prevHashBefore: "genesis" },
      head: { seq: 2, hash: l.at(-1).hash },
    });
  })(),
  { valid: true, counts: { entries: 3, recomputed: 3, redacted: 0, stubs: 0 }, timestamp: "none" },
);

add(
  "invalid-format",
  "Unknown packet format string. MUST be rejected at §2.4 step 1.",
  (() => {
    const p = packet({ entries: BASE.map(full), range: FULL_RANGE, head: HEAD });
    p.format = "testigo-proofpack/v9.9";
    return p;
  })(),
  { valid: false, firstFailure: "format" },
);

add(
  "invalid-keyid",
  "Embedded signature keyid does not equal sha256 of the embedded public key. MUST fail §2.4 step 2 (the signature itself is fine — the keyid is the lie).",
  packet({
    entries: BASE.map(full),
    range: FULL_RANGE,
    head: HEAD,
    mutatePacket: (p) => {
      p.envelope.signatures[0].keyid = "0".repeat(64);
    },
  }),
  { valid: false, firstFailure: "keyid" },
);

add(
  "invalid-signature",
  "Signature bytes corrupted after signing (transport tamper). MUST fail §2.4 step 3.",
  packet({
    entries: BASE.map(full),
    range: FULL_RANGE,
    head: HEAD,
    mutatePacket: (p, sig) => {
      const bad = Buffer.from(sig);
      bad[0] ^= 0xff;
      p.envelope.signatures[0].sig = bad.toString("base64");
    },
  }),
  { valid: false, firstFailure: "signature" },
);

add(
  "invalid-small-order-key",
  "The public key is the point of order 1 and the signature is one that fits every payload under it: no private key exists, and the same 64 bytes would sign any other contents. The keyid matches the key. Ed25519 libraries accept or refuse it depending on their version; a verifier MUST refuse it at §2.4 step 3.",
  forged(VALID_MINIMAL, SMALL_ORDER_KEYS[0]),
  { valid: false, firstFailure: "signature" },
);

add(
  "invalid-small-order-key-8",
  "The same forgery with a public key of order 8, under which a given signature fits one payload in eight. It catches a verifier that refuses only the key of invalid-small-order-key. MUST fail §2.4 step 3.",
  forged(VALID_MINIMAL, SMALL_ORDER_KEYS[1]),
  { valid: false, firstFailure: "signature" },
);

add(
  "invalid-small-order-signature",
  "Signed with the conformance key, but the first half of the signature (R) is the point of order 1. The equation holds; libraries accept or refuse it depending on their version. MUST fail §2.4 step 3, so that the verdict does not depend on the library.",
  signedWithoutNonce(VALID_MINIMAL, SEED),
  { valid: false, firstFailure: "signature" },
);

add(
  "invalid-cofactored-signature",
  "Signed with the conformance key, but with the point of order 2 added to R. Of the two equations RFC 8032 §5.1.7 allows, the signature satisfies only the one multiplied by the cofactor. MUST fail §2.4 step 3, which names the other one.",
  signedForCofactor(VALID_MINIMAL, SEED),
  { valid: false, firstFailure: "signature" },
);

add(
  "invalid-public-key-length",
  "publicKey is the conformance key with one byte appended, and keyid is the sha256 of those 33 bytes. A parser that ignores the extra byte verifies the signature under a key id nobody published. MUST fail §2.4 step 3.",
  resigned(VALID_MINIMAL, Buffer.concat([PUB_RAW, Buffer.from([0])]), Buffer.from(VALID_MINIMAL.envelope.signatures[0].sig, "base64")),
  { valid: false, firstFailure: "signature" },
);

add(
  "invalid-digest",
  "Producer bug signed over: the subject digest does not match the packed events. The signature VERIFIES — the defect is inside the signed statement. MUST fail §2.4 step 4.",
  packet({
    entries: BASE.map(full),
    range: FULL_RANGE,
    head: HEAD,
    mutateStatement: (st) => {
      st.subject[0].digest.sha256 = "f".repeat(64);
    },
  }),
  { valid: false, firstFailure: "digest" },
);

add(
  "invalid-linkage",
  "Producer bug signed over: a stub's prevHash does not chain from the previous entry (signature and subject digest both verify). MUST fail §2.4 step 5.",
  (() => {
    const entries = caseEntries();
    entries[2].stub.prevHash = "d".repeat(64);
    return packet({ entries, caseId: CASE, range: FULL_RANGE, head: HEAD });
  })(),
  { valid: false, firstFailure: "linkage" },
);

add(
  "invalid-content-hash",
  "Producer bug signed over: a non-redacted line's content was altered but its stored hash (and the chain around it) kept — linkage holds, recomputation does not. MUST fail §2.4 step 6.",
  (() => {
    const entries = BASE.map(full);
    entries[1].line = entries[1].line.replace("deploy the release", "deploy something else");
    return packet({ entries, range: FULL_RANGE, head: HEAD });
  })(),
  { valid: false, firstFailure: "contentHash" },
);

// A verifier must not rebuild the end of a line by discarding everything
// after hash. These mutations keep the original event hashes and linkage;
// the packet signature and subject digest cover the mutated bytes.
for (const [name, suffix, description] of [
  ["member", ',"unhashed":true}', "An additional member follows hash."],
  ["payload", ',"payload":{"prompt":"replaced after sealing"}}', "A duplicate payload after hash overrides the original prompt when parsed."],
  ["escaped-payload", ',"paylo\\u0061d":{"prompt":"replaced after sealing"}}', "An escaped duplicate payload key after hash overrides the original prompt when parsed."],
]) {
  const entries = BASE.map(full);
  entries[1].line = entries[1].line.slice(0, -1) + suffix;
  add(
    `invalid-${name}-after-hash`,
    `${description} Original hashes and linkage are unchanged; signature and subject digest verify. MUST fail contentHash: hash must be the final member and no bytes may be discarded.`,
    packet({ entries, range: FULL_RANGE, head: HEAD }),
    { valid: false, firstFailure: "contentHash" },
  );
}

add(
  "invalid-hash-trailing-whitespace",
  "Whitespace appended after sealing is still a byte change: the original content hash no longer matches. Signature, subject digest and linkage verify; MUST fail contentHash.",
  (() => {
    const entries = BASE.map(full);
    entries[1].line += " \t";
    return packet({ entries, range: FULL_RANGE, head: HEAD });
  })(),
  { valid: false, firstFailure: "contentHash" },
);

add(
  "valid-hash-whitespace",
  "A noncanonical line sealed with whitespace around its final hash member and after the closing brace. Preserve every byte except the hash value; do not canonicalize or trim.",
  (() => {
    const v = JSON.parse(BASE[0].line);
    v.hash = "";
    const unhashed = JSON.stringify(v).replace('"hash":""}', '"hash" : "" } \t');
    const hash = sha256hex(Buffer.from(unhashed, "utf8"));
    const line = unhashed.replace('"hash" : ""', `"hash" : "${hash}"`);
    return packet({ entries: [{ line, redacted: false }], range: { fromSeq: 0, toSeq: 0, prevHashBefore: "genesis" }, head: { seq: 0, hash } });
  })(),
  { valid: true, counts: { entries: 1, recomputed: 1, redacted: 0, stubs: 0 }, timestamp: "none" },
);

add(
  "valid-payload-hash",
  "A payload may contain nested hash members and hash-like quoted text. Only the final event-level hash value is emptied; all payload bytes remain covered.",
  (() => {
    const l = ledger([{ caseId: CASE, kind: "tool_result", actor: "agent", payload: { hash: "a".repeat(64), nested: { hash: "b".repeat(64) }, excerpt: 'literal "hash":"value" — café' } }]);
    return packet({ entries: l.map(full), range: { fromSeq: 0, toSeq: 0, prevHashBefore: "genesis" }, head: { seq: 0, hash: l[0].hash } });
  })(),
  { valid: true, counts: { entries: 1, recomputed: 1, redacted: 0, stubs: 0 }, timestamp: "none" },
);

add(
  "invalid-redaction-count",
  "Producer bug signed over: redactionCount does not equal the number of redacted entries (§2.3 — stubs are NOT redactions). Everything else verifies; the miscount misrepresents what was withheld. MUST fail §2.4 step 6.",
  packet({
    entries: caseEntries(),
    caseId: CASE,
    range: FULL_RANGE,
    head: HEAD,
    mutateStatement: (st) => {
      st.predicate.redactionCount = 3; // counts the stub as a redaction — the exact wrong guess §2.3 now forecloses
    },
  }),
  { valid: false, firstFailure: "redactionCount" },
);

// ---- signed-over mutation vectors (ported from Rul1an's donation) ----------
// Ported as generator code from the gist in cyl-castillo/testigo#1 so the
// corpus stays single-generator deterministic; the gist remains the
// reference. Each builds an INTERNALLY CONSISTENT statement (digest,
// linkage, seqs, range, redactionCount all repaired) and then pairs it with
// valid-minimal's signature — stale by construction, since the mutator holds
// no key. They catch a checker that trusts digest and linkage but skips or
// misorders the envelope check.

/// An internally consistent statement wearing valid-minimal's (stale) signature.
function staleSigned(entries, range, head) {
  const p = packet({ entries, range, head });
  p.envelope.signatures = VALID_MINIMAL.envelope.signatures;
  return p;
}

add(
  "invalid-injected-event-signature",
  "A self-consistent event is injected and digest, linkage, seq numbering, range and redactionCount are all repaired, so every non-signature check passes; the mutator holds no key, so the conformance-key signature is stale. MUST reject at signature — a checker that verifies digest and linkage but skips the envelope wrongly accepts.",
  (() => {
    const specs = [...BASE_SPECS.slice(0, 2), {
      caseId: CASE, kind: "tool_result", actor: "agent", turnId: "turn-1", termId: "t-1",
      payload: { tool: "Bash", excerpt: "injected", truncated: false },
    }, ...BASE_SPECS.slice(2)];
    const l = ledger(specs);
    return staleSigned(l.map(full), { fromSeq: 0, toSeq: 5, prevHashBefore: "genesis" }, { seq: 5, hash: l.at(-1).hash });
  })(),
  { valid: false, firstFailure: "signature" },
  "Rul1an (mutation donation, cyl-castillo/testigo#1)",
);

add(
  "invalid-duplicated-entry-signature",
  "An interior entry is duplicated with the chain re-linked around it — the completeness-attack sibling of injection: a checker relying on linkage continuity alone accepts a padded ledger. Signature stale; MUST reject at signature.",
  (() => {
    const specs = [...BASE_SPECS.slice(0, 4), BASE_SPECS[3], BASE_SPECS[4]];
    const l = ledger(specs);
    return staleSigned(l.map(full), { fromSeq: 0, toSeq: 5, prevHashBefore: "genesis" }, { seq: 5, hash: l.at(-1).hash });
  })(),
  { valid: false, firstFailure: "signature" },
  "Rul1an (mutation donation, cyl-castillo/testigo#1)",
);

add(
  "invalid-reserialized-line-signature",
  "One embedded line re-serialized to byte-different but semantically identical JSON, subject digest repaired to the new bytes. Guards byte-exact payload binding (§1.5): a checker that canonicalizes lines before hashing cannot tell the difference — the signature, bound to the pre-mutation bytes, can. MUST reject at signature.",
  (() => {
    const entries = BASE.map(full);
    const v = JSON.parse(entries[1].line);
    const { seq, ts, ...rest } = v;
    entries[1] = { line: JSON.stringify({ ts, seq, ...rest }), redacted: false }; // ts/seq swapped: same JSON semantics, different bytes
    return staleSigned(entries, FULL_RANGE, HEAD);
  })(),
  { valid: false, firstFailure: "signature" },
  "Rul1an (mutation donation, cyl-castillo/testigo#1)",
);

// ---- process context vectors (§2.6) ----------------------------------------
// A ledger whose events carry what the predicate-level fields derive from:
// a session_start with the model, a prompt with the instruction-file digest
// it ran under. The predicate then declares provider / contextArtifacts /
// session window / owner. The window is the one VERIFIABLE claim among them
// (it must equal what the hashed lines carry); the rest are producer
// assertions that must at least be well-formed.

const CTX_INSTRUCTIONS_SHA = sha256hex(Buffer.from("conformance instructions\n", "utf8"));
const CTX = ledger([
  { caseId: CASE, kind: "session_start", actor: "system", termId: "t-1", payload: { engine: "claude-code", model: "claude-opus-4-8" } },
  { caseId: CASE, kind: "case_link", actor: "system", termId: "t-1", payload: {} },
  {
    caseId: CASE,
    kind: "prompt",
    actor: "human",
    turnId: "turn-1",
    termId: "t-1",
    payload: { prompt: "add the rate limiter", cwd: "/proj", context: [{ uri: "CLAUDE.md", sha256: CTX_INSTRUCTIONS_SHA }] },
  },
  { caseId: CASE, kind: "tool_result", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { tool: "Write", excerpt: "ok", truncated: false } },
  { caseId: CASE, kind: "turn_end", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { filesChanged: [{ status: "M", path: "src/limit.py" }] } },
]);
const CTX_RANGE = { fromSeq: 0, toSeq: 4, prevHashBefore: "genesis" };
const CTX_HEAD = { seq: 4, hash: CTX.at(-1).hash };
const iso = (ms) => new Date(ms).toISOString();
const CTX_EXTRA = {
  provider: {
    harness: { name: "testigo-conformance", version: "1.0" },
    agent: { id: "claude-code", name: "Claude Code" },
    languageModels: [{ resolved: "claude-opus-4-8" }],
  },
  contextArtifacts: [{ tags: ["instructions"], uri: "CLAUDE.md", digest: { sha256: CTX_INSTRUCTIONS_SHA } }],
  startTimestamp: iso(CTX[0].ts),
  endTimestamp: iso(CTX.at(-1).ts),
  owner: "conformance@example.com",
};

add(
  "valid-process-context",
  "Predicate carries the §2.6 process context (provider, contextArtifacts, session window, owner) derived from the events; the window equals the first/last non-stub line's ts. Valid — a verifier that rejects unknown predicate fields is wrong.",
  packet({ entries: CTX.map(full), caseId: CASE, range: CTX_RANGE, head: CTX_HEAD, extra: CTX_EXTRA }),
  { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "none" },
);

add(
  "invalid-timestamp-window",
  "Producer bug signed over: startTimestamp is one second later than the first line's ts. The window is a claim about the hashed events, so it is checkable — and MUST be checked when present (§2.6). Everything else verifies.",
  packet({
    entries: CTX.map(full),
    caseId: CASE,
    range: CTX_RANGE,
    head: CTX_HEAD,
    extra: { ...CTX_EXTRA, startTimestamp: iso(CTX[0].ts + 1000) },
  }),
  { valid: false, firstFailure: "timestamps" },
);

add(
  "invalid-process-context-shape",
  "Producer bug signed over: provider.harness has no name. Optional fields are optional; present ones MUST be well-formed (§2.6) — a policy gate allow-listing harnesses cannot pass on a nameless one.",
  packet({
    entries: CTX.map(full),
    caseId: CASE,
    range: CTX_RANGE,
    head: CTX_HEAD,
    extra: { ...CTX_EXTRA, provider: { harness: { version: "1.0" } } },
  }),
  { valid: false, firstFailure: "processContext" },
);

// ---- external evidence (§1.7) ----------------------------------------------
// A chain that commits to records held elsewhere: the Claude Code transcript
// at turn end and an Anthropic Compliance API export attached later. The
// digests are of fixed synthetic bytes; what the vector pins is that a
// verifier passes the kind and reports the commitment, never "verified".

const TRANSCRIPT_SHA = sha256hex(Buffer.from('{"type":"user","message":"deploy"}\n', "utf8"));
const EXPORT_SHA = sha256hex(Buffer.from('{"session":"s-1","transcript":"…"}', "utf8"));
const EVI = ledger([
  { caseId: CASE, kind: "prompt", actor: "human", turnId: "turn-1", termId: "t-1", payload: { prompt: "deploy", cwd: "/proj" } },
  { caseId: CASE, kind: "tool_result", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { tool: "Bash", excerpt: "ok", truncated: false } },
  { caseId: CASE, kind: "external_evidence", actor: "system", turnId: "turn-1", termId: "t-1", payload: { source: "claude-code-transcript", uri: "[REDACTED:home]/.claude/projects/proj/s-1.jsonl", sha256: TRANSCRIPT_SHA, bytes: 34 } },
  { caseId: CASE, kind: "turn_end", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { filesChanged: [] } },
  { caseId: CASE, kind: "external_evidence", actor: "system", termId: "t-1", payload: { source: "anthropic-compliance-api", uri: "compliance-export-s-1.json", sha256: EXPORT_SHA, bytes: 34, note: "org export of session s-1" } },
]);
add(
  "valid-external-evidence",
  "Chain committing to records held elsewhere (§1.7 external_evidence): the Claude Code transcript at turn end and a Compliance API export attached afterwards. Valid; a verifier reports the commitments and MUST NOT present the records as verified.",
  packet({ entries: EVI.map(full), caseId: CASE, range: { fromSeq: 0, toSeq: 4, prevHashBefore: "genesis" }, head: { seq: 4, hash: EVI.at(-1).hash } }),
  { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "none" },
);

// Outcome events (§1.7): how the turn ended, in the terms a reviewer reads
// first. A passing and a failing check_run beside their tool results, and the
// agent's commit. They are producer-declared; what the vector pins is that a
// verifier passes the kinds (unknown to pre-v0.2 verifiers, which ignore
// them) and never presents them as verified.

const CHECK_OUT_SHA = sha256hex(Buffer.from("test result: ok. 14 passed", "utf8"));
const FAIL_OUT_SHA = sha256hex(Buffer.from("Exit code 1\n1 failing", "utf8"));
const OUTCOMES = ledger([
  { caseId: CASE, kind: "prompt", actor: "human", turnId: "turn-1", termId: "t-1", payload: { prompt: "fix the failing test", cwd: "/proj" } },
  { caseId: CASE, kind: "tool_result", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { tool: "Bash", excerpt: "1 failing", truncated: false, failed: true } },
  { caseId: CASE, kind: "check_run", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { command: "npm test", status: "failed", exitCode: 1, outputSha256: FAIL_OUT_SHA } },
  { caseId: CASE, kind: "tool_result", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { tool: "Bash", excerpt: "test result: ok. 14 passed", truncated: false } },
  { caseId: CASE, kind: "check_run", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { command: "npm test", status: "passed", outputSha256: CHECK_OUT_SHA, durationMs: 4200 } },
  { caseId: CASE, kind: "commit", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { sha: "3f2a9c1d0b7e4a5f6c8d9e0f1a2b3c4d5e6f7a8b", subject: "Fix token expiry check", files: ["src/auth.ts"], filesTruncated: false, amend: false, via: "terminal" } },
  { caseId: CASE, kind: "turn_end", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { filesChanged: [{ status: "M", path: "src/auth.ts" }] } },
]);
add(
  "valid-outcome-events",
  "Chain with outcome events (§1.7): a failing then a passing check_run beside their tool results (one marked failed: true), and the agent's commit. Valid; a verifier may summarize outcomes but MUST present them as producer-declared, never as verified.",
  packet({ entries: OUTCOMES.map(full), caseId: CASE, range: { fromSeq: 0, toSeq: 6, prevHashBefore: "genesis" }, head: { seq: 6, hash: OUTCOMES.at(-1).hash } }),
  { valid: true, counts: { entries: 7, recomputed: 7, redacted: 0, stubs: 0 }, timestamp: "none" },
);

// ---- actors and line versions (§1.2.1, §1.2.2) -----------------------------
// Who acted is an open vocabulary, like `kind`: a verifier that keeps a closed
// list rejects packets whose signature, linkage and hashes are all correct.
// The same goes for a line written in a format version it does not know.

const ACTORS = ledger([
  { caseId: CASE, kind: "agent_identity", actor: "agent:urn:example:agent:7f3a", payload: { agentId: "urn:example:agent:7f3a" } },
  { caseId: CASE, kind: "prompt", actor: "human", turnId: "turn-1", termId: "t-1", payload: { prompt: "run the checks", permissionMode: "default" } },
  { caseId: CASE, kind: "snapshot", actor: "system", turnId: "turn-1", termId: "t-1", payload: { commitSha: "3f2a9c1d0b7e4a5f6c8d9e0f1a2b3c4d5e6f7a8b" } },
  { caseId: CASE, kind: "approval_request", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { approvalId: "a-1", tool: "Bash", input: { command: "npm test" }, model: "claude-opus-4-8", contextWindow: 200000 } },
  { caseId: CASE, kind: "approval_decision", actor: "sponsor", turnId: "turn-1", termId: "t-1", payload: { approvalId: "a-1", tool: "Bash", decision: "allow", reason: "within the standing policy" } },
  { caseId: CASE, kind: "budget_reached", actor: "console", turnId: "turn-1", termId: "t-1", payload: { capUsd: 5 } },
  { caseId: CASE, kind: "turn_end", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { filesChanged: [] } },
  { caseId: CASE, kind: "prompt", actor: "robot", payload: { prompt: "an actor no verifier knows" } },
]);
add(
  "valid-actors",
  "Every actor §1.2.1 describes (human, agent, agent:<id>, system, console, sponsor) and one no verifier knows. The vocabulary is open: verifiers MUST NOT fail on an unknown actor, and only the exact value `human` counts as a person acting.",
  packet({ entries: ACTORS.map(full), caseId: CASE, range: { fromSeq: 0, toSeq: 7, prevHashBefore: "genesis" }, head: { seq: 7, hash: ACTORS.at(-1).hash } }),
  { valid: true, counts: { entries: 8, recomputed: 8, redacted: 0, stubs: 0 }, timestamp: "none" },
);

const VERSIONS = ledger([
  { caseId: CASE, kind: "prompt", actor: "human", turnId: "turn-1", termId: "t-1", payload: { prompt: "written before the member existed" } },
  { schemaVersion: 2, caseId: CASE, kind: "turn_end", actor: "agent", turnId: "turn-1", termId: "t-1", payload: { filesChanged: [] } },
  { schemaVersion: 3, caseId: CASE, kind: "prompt", actor: "human", turnId: "turn-2", termId: "t-1", payload: { prompt: "written by a newer producer" } },
]);
add(
  "valid-line-versions",
  "One ledger mixing line format versions (§1.2.2): no schemaVersion member (version 1), version 2, and a version newer than any this spec defines. Hashing covers the raw bytes, so all three link and recompute; verifiers MUST NOT fail on a newer version.",
  packet({ entries: VERSIONS.map(full), caseId: CASE, range: { fromSeq: 0, toSeq: 2, prevHashBefore: "genesis" }, head: { seq: 2, hash: VERSIONS.at(-1).hash } }),
  { valid: true, counts: { entries: 3, recomputed: 3, redacted: 0, stubs: 0 }, timestamp: "none" },
);

// ---- timestamp vectors (need the one-time token fixture) -------------------

if (fs.existsSync(TOKEN_FIXTURE)) {
  const token = Buffer.from(fs.readFileSync(TOKEN_FIXTURE, "utf8").trim(), "base64");
  const base = packet({ entries: BASE.map(full), project: "conformance-ts", range: FULL_RANGE, head: HEAD });
  const imprint = sha256hex(Buffer.from(base.envelope.signatures[0].sig, "base64"));
  if (!token.includes(Buffer.from(imprint, "hex"))) {
    console.error(
      `fixtures/timestamp-token.b64 does not imprint this packet's signature.\n` +
        `The payload changed — fetch a fresh token for digest ${imprint} (see README) and re-run.`,
    );
    process.exit(1);
  }
  const ts = {
    type: "rfc3161",
    tsaUrl: TSA_URL,
    hashAlg: "sha256",
    messageImprint: imprint,
    token: token.toString("base64"),
  };
  add(
    "valid-timestamped",
    "Valid packet carrying a real RFC 3161 token over its signature (§2.5). Verifiers SHOULD report it as declared — and MUST NOT claim cryptographic token verification without a CMS stack.",
    { ...base, timestamp: ts },
    { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "declared" },
  );
  add(
    "invalid-timestamp",
    "Same packet, but the declared messageImprint is not sha256 of this signature. The packet stays VALID (§2.4 steps 1–6 pass; the timestamp sits outside the envelope) — but the timestamp MUST be reported as not matching, never as a proof.",
    { ...base, timestamp: { ...ts, messageImprint: "a".repeat(64) } },
    { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "mismatch" },
  );
  add(
    "valid-timestamp-stripped",
    "The valid-timestamped packet with its timestamp member removed. Stripping loses the existence proof but forges nothing (§2.5): the packet MUST verify as valid with timestamp reported as absent — a verifier that fails a stripped packet is wrong.",
    { ...base },
    { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "none" },
    "Rul1an (corpus cross, cyl-castillo/testigo#1)",
  );
  add(
    "invalid-timestamp-transplant",
    "A valid packet carrying the timestamp member of a DIFFERENT valid packet — token and declared imprint are internally consistent with each other, but imprint a different signature. The splice a relying party actually encounters: the packet stays valid, the timestamp MUST be reported as not matching (it must never migrate between packets).",
    (() => {
      const other = packet({ entries: BASE.map(full), range: FULL_RANGE, head: HEAD });
      return { ...other, timestamp: ts };
    })(),
    { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "mismatch" },
    "Rul1an (corpus cross, cyl-castillo/testigo#1)",
  );
} else {
  const base = packet({ entries: BASE.map(full), project: "conformance-ts", range: FULL_RANGE, head: HEAD });
  const imprint = sha256hex(Buffer.from(base.envelope.signatures[0].sig, "base64"));
  console.error(
    `NOTE: skipping the two timestamp vectors — fixtures/timestamp-token.b64 is missing.\n` +
      `Fetch one (single network call, sends only this digest):\n` +
      `  openssl ts -query -digest ${imprint} -sha256 -cert -out req.tsq\n` +
      `  curl -H 'Content-Type: application/timestamp-query' --data-binary @req.tsq ${TSA_URL} -o resp.tsr\n` +
      `  base64 -w0 resp.tsr > fixtures/timestamp-token.b64\n`,
  );
}

// ---- session-chain subset (predicate/vectors) ------------------------------
// The same rules under the in-toto predicate proposal's conventions
// (predicateType URI + RFC 3339 exportedAt), so a checker of THAT predicate
// has bytes to run against — see predicate/session-chain.md. The subject
// artifact-less examples use the segment subject; artifact/evidence examples
// below exercise the draft's existing subject rule as well.

const SC_OUT = path.join(HERE, "..", "predicate", "vectors");
const SC_TYPE = "https://in-toto.io/attestation/session-chain/v0.1";
const sc = { predicateType: SC_TYPE, exportedAtRfc3339: true };
const scVectors = [];
const scAdd = (name, description, pkt, expect) =>
  scVectors.push({ name, description, pkt, expect });

scAdd(
  "sc-valid-minimal",
  "Full-ledger export under the session-chain predicate conventions: all checks pass.",
  packet({ ...sc, entries: BASE.map(full), range: FULL_RANGE, head: HEAD }),
  { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "none" },
);
scAdd(
  "sc-valid-redacted-stub",
  "Case export with redactions and a stub; redactionCount counts redacted entries only (stubs are pruning, not redaction).",
  packet({ ...sc, entries: caseEntries(), caseId: CASE, range: FULL_RANGE, head: HEAD }),
  { valid: true, counts: { entries: 5, recomputed: 2, redacted: 2, stubs: 1 }, timestamp: "none" },
);
scAdd(
  "sc-invalid-linkage",
  "Producer bug signed over: broken chain linkage at a stub.",
  (() => {
    const entries = caseEntries();
    entries[2].stub.prevHash = "d".repeat(64);
    return packet({ ...sc, entries, caseId: CASE, range: FULL_RANGE, head: HEAD });
  })(),
  { valid: false, firstFailure: "linkage" },
);
scAdd(
  "sc-invalid-redaction-count",
  "Producer bug signed over: redactionCount counts the stub as a redaction (3 instead of 2).",
  packet({
    ...sc,
    entries: caseEntries(),
    caseId: CASE,
    range: FULL_RANGE,
    head: HEAD,
    mutateStatement: (st) => {
      st.predicate.redactionCount = 3;
    },
  }),
  { valid: false, firstFailure: "redactionCount" },
);
scAdd(
  "sc-valid-process-context",
  "Session-chain statement carrying the additive process context (provider, contextArtifacts, session window, owner); the window equals the first/last non-stub line's ts.",
  packet({ ...sc, entries: CTX.map(full), caseId: CASE, range: CTX_RANGE, head: CTX_HEAD, extra: CTX_EXTRA }),
  { valid: true, counts: { entries: 5, recomputed: 5, redacted: 0, stubs: 0 }, timestamp: "none" },
);
// Migration guards (Rul1an, testigo#1 part 2): the two fields that make
// session-chain a distinct predicate must be GUARDED, not just instantiated —
// these negatives are signature-valid on purpose (only the key holder can
// produce them), so they separate a checker that enforces the migration from
// one that silently ignores it.
scAdd(
  "sc-invalid-predicate-type",
  "Signature-valid statement carrying the PARENT testigo v0.1 predicate type URI. A session-chain checker MUST reject it (spec §5: verifiers reject predicate types they don't implement); a checker that ignores predicateType passes it and is thereby caught.",
  packet({ ...sc, predicateType: PREDICATE_TYPE, entries: BASE.map(full), range: FULL_RANGE, head: HEAD }),
  { valid: false, firstFailure: "predicateType" },
);
scAdd(
  "sc-invalid-exported-at",
  "Signature-valid statement carrying exportedAtMs (epoch ms, the parent convention) instead of RFC 3339 exportedAt. A session-chain checker MUST reject it; a checker that ignores the field convention passes it and is thereby caught.",
  packet({ ...sc, exportedAtRfc3339: false, entries: BASE.map(full), range: FULL_RANGE, head: HEAD }),
  { valid: false, firstFailure: "exportedAt" },
);

// ---- write everything ------------------------------------------------------

// Profile validation regressions. All mutations here are signed over; changed
// entries are digested after mutation, and full lines are rehashed/relinked.
// Run common rules in BOTH profiles, selecting the draft explicitly.
function rechain(mutator, initialPrev = "genesis") {
  let prevHash = initialPrev;
  return BASE.map((event, i) => {
    const v = JSON.parse(event.line);
    delete v.hash;
    mutator(v, i);
    const next = makeLine({ ...v, prevHash });
    prevHash = next.hash;
    return full(next);
  });
}
for (const [prefix, addVector, profile] of [["", add, {}], ["sc-", scAdd, sc]]) {
  const build = (opts = {}) => packet({ ...profile, entries: BASE.map(full), range: FULL_RANGE, head: HEAD, ...opts });
  const negative = (name, code, opts) => addVector(prefix + name,
    `Signed-over isolated ${code} defect; the signature remains valid (no transport tamper).`,
    build(opts), { valid: false, firstFailure: code });
  negative("invalid-unknown-predicate-type", "predicateType", { predicateType: "https://example.invalid/unknown/v1" });
  negative("invalid-statement-type", "statementType", { mutateStatement: s => { s._type = "https://in-toto.io/Statement/v0.1"; } });
  negative("invalid-payload-type", "payloadType", { payloadType: "application/json" });
  negative("invalid-range-start", "range", { range: { ...FULL_RANGE, fromSeq: 1 } });
  negative("invalid-range-end", "range", { range: { ...FULL_RANGE, toSeq: 9 } });
  negative("invalid-range-reversed", "range", { range: { ...FULL_RANGE, fromSeq: 5 } });
  negative("invalid-range-genesis", "range", { range: { ...FULL_RANGE, prevHashBefore: "a".repeat(64) }, entries: rechain(() => {}, "a".repeat(64)) });
  negative("invalid-range-missing", "range", { mutateStatement: s => { delete s.predicate.range; } });
  negative("invalid-range-type", "range", { range: { ...FULL_RANGE, fromSeq: "0" } });
  negative("invalid-range-unsafe-integer", "range", { range: { fromSeq: 2 ** 53, toSeq: 2 ** 53, prevHashBefore: BASE[0].hash }, entries: [{ stub: { seq: 2 ** 53, prevHash: BASE[0].hash, hash: BASE[1].hash } }] });
  negative("invalid-partial-range-genesis", "range", { entries: [{ stub: { seq: 2, prevHash: "genesis", hash: BASE[2].hash } }], range: { fromSeq: 2, toSeq: 2, prevHashBefore: "genesis" } });
  negative("invalid-empty-events", "range", { entries: [] });
  negative("invalid-sequence-full", "sequence", { entries: rechain((v, i) => { if (i === 2) v.seq = 3; }) });
  negative("invalid-sequence-redacted", "sequence", { entries: caseEntries().map((e, i) => i === 1 ? { ...e, line: e.line.replace('"seq":1', '"seq":9') } : e) });
  negative("invalid-sequence-stub", "sequence", { entries: caseEntries().map((e, i) => i === 2 ? { stub: { ...e.stub, seq: 3 } } : e) });
  negative("invalid-sequence-type", "sequence", { entries: rechain((v, i) => { if (i === 2) v.seq = "2"; }) });
  negative("invalid-sequence-negative", "sequence", { entries: rechain((v, i) => { if (i === 2) v.seq = -1; }) });
  negative("invalid-sequence-fraction", "sequence", { entries: rechain((v, i) => { if (i === 2) v.seq = 2.5; }) });
  negative("invalid-entry-redacted-type", "entry", { entries: BASE.map(full).map((e, i) => i === 1 ? { ...e, redacted: "false" } : e) });
  negative("invalid-entry-redacted-missing", "entry", { entries: BASE.map(full).map((e, i) => i === 1 ? { line: e.line } : e) });
  negative("invalid-entry-ambiguous", "entry", { entries: BASE.map(full).map((e, i) => i === 1 ? { ...e, stub: stub(BASE[1]).stub } : e) });
  negative("invalid-entry-null", "entry", { entries: [null, ...BASE.slice(1).map(full)] });
  negative("invalid-events-type", "events", { mutateStatement: s => { s.predicate.events = {}; s.subject[0].digest.sha256 = sha256hex(Buffer.from("{}")); } });
  negative("invalid-subject-empty", "subject", { mutateStatement: s => { s.subject = []; } });
  negative("invalid-predicate-null", "predicate", { mutateStatement: s => { s.predicate = null; } });
  negative("invalid-project-type", "predicate", { mutateStatement: s => { s.predicate.project = 42; } });
  negative("invalid-generator-type", "predicate", { mutateStatement: s => { s.predicate.generator = null; } });
  negative("invalid-redaction-count-type", "redactionCount", { mutateStatement: s => { s.predicate.redactionCount = "0"; } });
  negative("invalid-context-artifact-both", "processContext", { extra: { contextArtifacts: [{ uri: "CLAUDE.md", data: "" }] } });
  const positive = (name, opts, counts) => addVector(prefix + name,
    "Compatibility: allowed optional/additive data and ledger segments remain valid.", build(opts),
    { valid: true, ...(counts ? { counts } : {}), timestamp: "none" });
  positive("valid-additive-fields", {
    entries: rechain((v, i) => { v.extension = { future: true }; if (i === 2) v.kind = "future_event"; }),
    extra: { futurePredicateField: { enabled: true } },
    mutateStatement: s => { s.futureStatementField = true; s.predicate.range.futureRangeField = true; },
  });
  positive("valid-partial-range", { entries: BASE.slice(2).map(full), range: { fromSeq: 2, toSeq: 4, prevHashBefore: BASE[1].hash } });
  positive("valid-single-event", { entries: [full(BASE[2])], range: { fromSeq: 2, toSeq: 2, prevHashBefore: BASE[1].hash } });
  positive("valid-all-stubs", { entries: BASE.map(stub) });
  positive("valid-legacy-stub", { entries: BASE.map(e => { const s = stub(e); delete s.stub.kind; return s; }) });
  if (!prefix) {
    for (const field of ["project", "generator", "exportedAtMs"])
      negative(`invalid-missing-${field}`, "predicate", { mutateStatement: s => { delete s.predicate[field]; } });
    negative("invalid-exported-at-ms-type", "predicate", { mutateStatement: s => { s.predicate.exportedAtMs = "1789000100000"; } });
    negative("invalid-session-chain-profile", "predicateType", { predicateType: SC_TYPE });
    positive("valid-legacy-no-redaction-count", { mutateStatement: s => { delete s.predicate.redactionCount; } });
    negative("invalid-missing-nonzero-redaction-count", "redactionCount", { entries: caseEntries(), mutateStatement: s => { delete s.predicate.redactionCount; } });
    // An open vocabulary is still a required, nonempty string; an optional
    // version is still an integer. `null` is not absence (§1.2).
    const line = (mutate) => ({ entries: rechain((v, i) => { if (i === 1) mutate(v); }) });
    negative("invalid-actor-missing", "entry", line(v => { delete v.actor; }));
    negative("invalid-actor-empty", "entry", line(v => { v.actor = ""; }));
    negative("invalid-actor-type", "entry", line(v => { v.actor = ["human"]; }));
    negative("invalid-schema-version-type", "entry", line(v => { v.schemaVersion = "2"; }));
    negative("invalid-schema-version-null", "entry", line(v => { v.schemaVersion = null; }));
    negative("invalid-schema-version-zero", "entry", line(v => { v.schemaVersion = 0; }));
    negative("invalid-schema-version-fraction", "entry", line(v => { v.schemaVersion = 1.5; }));
  } else {
    positive("valid-optional-metadata-absent", { mutateStatement: s => {
      for (const field of ["project", "generator", "caseId", "ledgerHead"]) delete s.predicate[field];
    } });
    negative("invalid-missing-redaction-count", "redactionCount", { mutateStatement: s => { delete s.predicate.redactionCount; } });
    negative("invalid-exported-at-calendar", "exportedAt", { mutateStatement: s => { s.predicate.exportedAt = "2026-02-30T12:00:00Z"; } });
    const artifacts = s => {
      s.predicate.evidence = s.subject[0];
      s.subject = [{ name: "build/result", digest: { sha256: "a".repeat(64) } }];
    };
    positive("valid-artifact-evidence", { mutateStatement: artifacts });
    negative("invalid-evidence-digest", "digest", { mutateStatement: s => { artifacts(s); s.predicate.evidence.digest.sha256 = "b".repeat(64); } });
    negative("invalid-repeated-segment-digest", "digest", { mutateStatement: s => {
      artifacts(s); s.subject.push({ name: s.predicate.evidence.name, digest: { sha256: "c".repeat(64) } });
    } });
  }
}

fs.mkdirSync(OUT, { recursive: true });
const manifest = {
  suite: "testigo-conformance",
  spec: "testigo-proofpack/v0.1 — SPEC.md §2.4/§2.5",
  keyId: KEY_ID,
  note: "Signed with the PUBLISHED throwaway conformance key (seed 0x42×32) — these packets prove nothing and never will.",
  vectors: [],
};
for (const v of vectors) {
  const file = `${v.name}.proofpack.json`;
  fs.writeFileSync(path.join(OUT, file), JSON.stringify(v.pkt, null, 2) + "\n");
  manifest.vectors.push({
    file,
    description: v.description,
    expect: v.expect,
    ...(v.credit ? { credit: v.credit } : {}),
  });
}
fs.writeFileSync(path.join(OUT, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(`wrote ${vectors.length} vectors + manifest.json to ${OUT}`);

fs.mkdirSync(SC_OUT, { recursive: true });
const scManifest = {
  suite: "session-chain-draft-conformance",
  spec: "predicate/session-chain.md (draft) — predicateType " + SC_TYPE,
  keyId: KEY_ID,
  // What a checker of THIS predicate must enforce on top of the packet
  // rules — the migration-guard negatives test exactly these. BINDING on
  // what this corpus asserts; INFORMATIVE as a checker input: a checker
  // derives its expectations from the spec text and cross-checks this block
  // against that reading — one that obeys the block alone is back to
  // trusting the producer's declaration, the exact trust the negatives
  // exist to remove.
  enforce: { predicateType: SC_TYPE, exportedAt: "rfc3339" },
  note: "Instantiates the DRAFT in-toto session-chain predicate (RFC 3339 exportedAt). Sessions here produced no artifacts, so subjects carry the session's own content-addressed descriptor per the draft's subject rule. Same published throwaway key as the main suite. Migration-guard negatives credit: Rul1an (cyl-castillo/testigo#1).",
  vectors: scVectors.map((v) => {
    const file = `${v.name}.proofpack.json`;
    fs.writeFileSync(path.join(SC_OUT, file), JSON.stringify(v.pkt, null, 2) + "\n");
    return { file, description: v.description, expect: v.expect };
  }),
};
fs.writeFileSync(path.join(SC_OUT, "manifest.json"), JSON.stringify(scManifest, null, 2) + "\n");
console.log(`wrote ${scVectors.length} session-chain vectors + manifest.json to ${SC_OUT}`);
