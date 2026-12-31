// Random damage to valid packets, with the reference verifier's verdict on
// each: {packet, verdict}. Most damage is signed over, and often the chain, the
// digest and the window are repaired around it, so every check gets its turn at
// being the first to fail.
import crypto from "node:crypto";
import fs from "node:fs";
import { SMALL_ORDER_KEYS, forged } from "../../../../conformance/small-order.mjs";
import { verifyPacket } from "../../../../conformance/verify.mjs";
import { random } from "./random.mjs";

const { below, chance, pick } = random(Number(process.argv[2]));
const VECTORS = new URL("../../../../conformance/vectors/", import.meta.url);
const read = (file) => JSON.parse(fs.readFileSync(new URL(file, VECTORS), "utf8"));
const BASES = read("manifest.json").vectors.filter((v) => v.expect.valid).map((v) => read(v.file));
// The published conformance key (conformance/README.md).
const KEY = crypto.createPrivateKey({ format: "der", type: "pkcs8",
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 0x42)]) });
const sha256 = (text) => crypto.createHash("sha256").update(text).digest("hex");
const VALUES = [null, true, false, 0, -0, 1, 2, 3, -1, 1.5, 2 ** 53, 2 ** 53 - 1, 1e300, "", "x", "genesis", "human", "a".repeat(64), "A".repeat(64),
  "2026-09-01T10:00:00Z", "2026-09-01T10:00:00.123456Z", [], ["x"], [{}], {}, { sha256: "b".repeat(64) }, { name: "n", version: "1" }];
const MEMBERS = ["schemaVersion", "turnId", "termId", "sessionId", "actor", "stub", "line", "redacted", "provider", "contextArtifacts", "owner",
  "startTimestamp", "endTimestamp", "redactionCount", "caseId", "ledgerHead", "uri", "data", "digest", "tags", "agent", "languageModels", "extra"];

/// Change one thing somewhere inside `root`.
function damage(root) {
  let at = root;
  for (;;) {
    const names = Object.keys(at);
    const name = pick(names);
    if (name !== undefined && at[name] !== null && typeof at[name] === "object" && chance(0.75)) { at = at[name]; continue; }
    if (name === "line" && typeof at.line === "string" && chance(0.8)) return void (at.line = damageLine(at.line));
    if (Array.isArray(at)) {
      const i = below(at.length + 1);
      return void (chance(0.5) ? at.splice(i, 1) : at.splice(i, 0, structuredClone(chance(0.7) && at.length ? pick(at) : pick(VALUES))));
    }
    if (name === undefined || chance(0.25)) at[pick(MEMBERS)] = structuredClone(pick(VALUES));
    else if (chance(0.4)) delete at[name];
    else at[name] = structuredClone(pick(VALUES));
    return;
  }
}
function damageLine(line) {
  if (chance(0.3)) {
    const at = below(line.length + 1);
    return line.slice(0, at) + pick([" ", "\t", "\n", "}", '"', ",", "0", "\\", "ñ", "\u00a0", ""]) + line.slice(at + below(2));
  }
  let event;
  try { event = JSON.parse(line); } catch { return line; }
  if (event === null || typeof event !== "object") return line;
  damage(event);
  return JSON.stringify(event);
}

/// Reseal every line that still parses and relink the chain, as a producer
/// with the damage in its own code would have.
function rechain(predicate) {
  let prevHash = predicate.range?.prevHashBefore;
  for (const entry of predicate.events) {
    if (entry?.stub && typeof entry.stub === "object") { entry.stub.prevHash = prevHash; prevHash = entry.stub.hash; continue; }
    let event;
    try { event = JSON.parse(entry.line); } catch { return; }
    if (event === null || typeof event !== "object" || Array.isArray(event)) return;
    const { hash: _, ...rest } = { ...event, prevHash };
    const hash = sha256(JSON.stringify({ ...rest, hash: "" }));
    entry.line = JSON.stringify({ ...rest, hash });
    prevHash = hash;
  }
}
/// Damage that random changes rarely reach: a chain, a window or a process
/// context that is well-formed on its own and wrong in its place.
const NEAR_MISSES = [
  ({ events }) => {
    const entry = pick(events);
    if (entry.stub) entry.stub.prevHash = pick([sha256("other"), "genesis"]);
    else entry.line = entry.line.replace(/"prevHash":"[0-9a-f]{64}"/, `"prevHash":"${sha256("other")}"`);
  },
  ({ events }) => { [events[0], events[1]] = [events[1], events[0]]; },
  (predicate) => { delete predicate[pick(["startTimestamp", "endTimestamp"])]; },
  (predicate) => { predicate.endTimestamp = pick(["2026-09-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-09-01T00:00:00+00:00", "2026-09-01T00:00:00.Z", 5]); },
  (predicate) => { predicate.provider = pick([{ harness: { name: "h", version: "1" } }, { harness: { name: "", version: "1" } }, { harness: [] },
    { harness: { name: "h", version: "1" }, agent: pick([{}, null, "x"]), languageModels: pick([[], [{}], [1], {}]) }]); },
  (predicate) => { predicate.contextArtifacts = [{ uri: "CLAUDE.md" }, pick([{ data: "x", tags: ["t"] }, { data: "" }, { uri: "u", data: "d" }, { uri: null }, {},
    { uri: "u", digest: pick([{ sha256: "a".repeat(64) }, { sha256: "A".repeat(64) }, {}, null]) }, { uri: "u", tags: pick([[], [""], "t"]) }, 1])]; },
  (predicate) => { predicate.owner = pick(["someone", "", null, 1]); },
];
const attempt = (repair) => { try { repair(); } catch { /* the damage reached what it repairs */ } };

function rewrap(base64) {
  switch (below(4)) {
    case 0: return base64.replaceAll("+", "-").replaceAll("/", "_");
    case 1: return base64.replace(/=+$/, "");
    case 2: return base64.replace(/.{40}/g, "$&\n");
    default: return base64;
  }
}

for (let i = 0; i < Number(process.argv[3]); i++) {
  const packet = structuredClone(pick(BASES));
  const statement = JSON.parse(Buffer.from(packet.envelope.payload, "base64"));
  for (let n = below(3); n > 0; n--) attempt(() => damage(chance(0.1) ? statement : chance(0.3) ? statement.predicate : statement.predicate.events));
  const { predicate } = statement;
  if (chance(0.5)) attempt(() => rechain(predicate));
  if (chance(0.5)) attempt(() => { predicate.range.toSeq = predicate.range.fromSeq + predicate.events.length - 1; });
  if (chance(0.3)) attempt(() => { predicate.redactionCount = predicate.events.filter((e) => e.redacted === true).length; });
  if (chance(0.3)) attempt(() => {
    const times = predicate.events.filter((e) => e.line).map((e) => JSON.parse(e.line).ts);
    predicate.startTimestamp = new Date(times[0]).toISOString();
    predicate.endTimestamp = new Date(times.at(-1)).toISOString();
  });
  if (chance(0.25)) attempt(() => pick(NEAR_MISSES)(predicate));
  if (chance(0.9)) attempt(() => { statement.subject[0].digest.sha256 = sha256(JSON.stringify(predicate.events)); });

  const payload = Buffer.from(JSON.stringify(statement, null, chance(0.2) ? 1 : 0));
  if (chance(0.97)) {
    const { payloadType } = packet.envelope;
    const pae = Buffer.concat([Buffer.from(`DSSEv1 ${payloadType.length} ${payloadType} ${payload.length} `), payload]);
    packet.envelope.signatures[0].sig = crypto.sign(null, pae, KEY).toString("base64");
  }
  packet.envelope.payload = payload.toString("base64");
  if (chance(0.03)) Object.assign(packet, forged(packet, pick(SMALL_ORDER_KEYS)));
  packet.envelope.payload = rewrap(packet.envelope.payload);
  packet.envelope.signatures[0].sig = rewrap(packet.envelope.signatures[0].sig);
  packet.publicKey = rewrap(packet.publicKey);
  if (chance(0.3) && packet.timestamp) damage(packet.timestamp);
  if (chance(0.05)) damage(packet);
  if (chance(0.03)) attempt(() => damage(packet.envelope));

  const { valid, firstFailure, counts, timestamp } = verifyPacket(packet);
  console.log(JSON.stringify({ packet, verdict: valid ? { valid, counts, timestamp } : { valid, firstFailure } }));
}
