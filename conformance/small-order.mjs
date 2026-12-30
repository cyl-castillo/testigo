// Packets no honest signer produces, for the vectors and tests of SPEC §2.4
// step 3. Test support only; the verifiers keep their own tables.
import crypto from "node:crypto";

/// Every 32-byte string a decoder may read as a point of order 1, 2, 4 or 8.
/// Those points are the multiples 0…7 of one of them; `multiple` says which.
/// The last six strings are not canonical: the sign bit set where x is 0, and
/// y written as p or p+1 instead of 0 or 1.
export const SMALL_ORDER_KEYS = [
  ["0100000000000000000000000000000000000000000000000000000000000000", 0],
  ["c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", 1],
  ["0000000000000000000000000000000000000000000000000000000000000080", 2],
  ["26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 3],
  ["ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 4],
  ["26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", 5],
  ["0000000000000000000000000000000000000000000000000000000000000000", 6],
  ["c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", 7],
  ["0100000000000000000000000000000000000000000000000000000000000080", 0],
  ["ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 4],
  ["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 6],
  ["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 2],
  ["eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 0],
  ["eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 0],
].map(([hex, multiple]) => ({ hex, multiple }));

const IDENTITY = Buffer.from(SMALL_ORDER_KEYS[0].hex, "hex");
const BASE = Buffer.from(`58${"66".repeat(31)}`, "hex");
const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const fromLE = (bytes) => BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);
const toLE = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex").reverse();
const sha512 = (...parts) => crypto.createHash("sha512").update(Buffer.concat(parts)).digest();

/// The private scalar of a seed, and its public key.
function scalar(seed) {
  const a = sha512(seed).subarray(0, 32);
  a[0] &= 0xf8;
  a[31] = (a[31] & 0x7f) | 0x40;
  return fromLE(a);
}
function publicKey(seed) {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const key = crypto.createPublicKey(crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" }));
  return key.export({ format: "der", type: "spki" }).subarray(-32);
}

function pae({ payloadType, payload }) {
  const bytes = Buffer.from(payload, "base64");
  return Buffer.concat([Buffer.from(`DSSEv1 ${payloadType.length} ${payloadType} ${bytes.length} `), bytes]);
}

/// `packet` under another key and signature, with the keyid to match.
export function resigned(packet, key, sig) {
  const keyid = crypto.createHash("sha256").update(key).digest("hex");
  return {
    ...packet,
    envelope: { ...packet.envelope, signatures: [{ keyid, sig: sig.toString("base64") }] },
    publicKey: key.toString("base64"),
  };
}

/// `packet` signed by nobody: the key is one of SMALL_ORDER_KEYS. With the
/// base point as R and s = 1, s·B = R + k·key holds whenever k·key is the
/// identity. That is one payload in eight or better, so spaces are added after
/// the payload's JSON until it does. Such an R is above suspicion: only a
/// check on the key can tell.
export function forged(packet, { hex, multiple }) {
  const key = Buffer.from(hex, "hex");
  for (let payload = Buffer.from(packet.envelope.payload, "base64"); ; payload = Buffer.concat([payload, Buffer.from(" ")])) {
    const envelope = { ...packet.envelope, payload: payload.toString("base64") };
    const k = fromLE(sha512(BASE, key, pae(envelope))) % L;
    if ((k * BigInt(multiple)) % 8n === 0n) return resigned({ ...packet, envelope }, key, Buffer.concat([BASE, toLE(1n)]));
  }
}

/// `packet` signed by its own key with the nonce `r`, and `R` where r·B goes.
function signedWith(packet, seed, r, R) {
  const key = Buffer.from(packet.publicKey, "base64");
  const k = fromLE(sha512(R, key, pae(packet.envelope)));
  return resigned(packet, key, Buffer.concat([R, toLE((r + k * scalar(seed)) % L)]));
}

/// With 0 as the nonce. The equation holds, and anyone who sees the signature
/// can work out the private key.
export const signedWithoutNonce = (packet, seed) => signedWith(packet, seed, 0n, IDENTITY);

/// With the point of order 2 added to R, which turns (x, y) into (-x, -y). Of
/// the two equations in RFC 8032 §5.1.7, only the one multiplied by the
/// cofactor holds.
export function signedForCofactor(packet, seed) {
  const nonce = Buffer.alloc(32, 1);
  const point = fromLE(publicKey(nonce));
  const sign = point >> 255n;
  const y = point - (sign << 255n);
  return signedWith(packet, seed, scalar(nonce), toLE(((1n - sign) << 255n) + P - y));
}
