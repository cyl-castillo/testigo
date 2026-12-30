// Random JSON texts, about half of them damaged, with what JavaScript makes of
// each: {text, strict, out}. `out` is JSON.stringify(JSON.parse(text)), or null
// when it does not parse. `strict` is false when it does not parse or escapes an
// unpaired surrogate, which `out` then shows as U+FFFD.
import { random } from "./random.mjs";

const { below, chance, pick } = random(Number(process.argv[2]));
const NUMBERS = ["0", "-0", "7", "-1", "1.0", "0.10", "1e3", "1E+2", "25e-1", "1e21", "123456789012345678901234567890", "9007199254740993",
  "0.000001", "1e-7", "1.7976931348623157e308", "2e308", "5e-324", "1e-400", "0.1e1", "3.141592653589793238", "4.35", "1784112000000"];
const PIECES = ["a", "ñ", "🔒", " ", "/", "{}", ",", "\\n", "\\\"", "\\\\", "\\/", "\\b", "\\u0041", "\\u00f1", "\\ud83d\\udd12", "\\ud83d", "\\udd12",
  "\\u0000", "\\u001f", "\u2028", "\u007f"];
const NAMES = ["a", "b", "hash", "\\u0061", "ñ", "a b", "__proto__", "constructor"];

const space = () => (chance(0.2) ? pick([" ", "\n", "\t", "\r", "  "]) : "");
const string = () => `"${Array.from({ length: below(4) }, () => pick(PIECES)).join("")}"`;
// Doubles are unevenly spaced around a power of two, so its digits are special.
const power = () => (2 ** (below(2098) - 1074)).toExponential(chance(0.5) ? undefined : 20);
const number = () => (chance(0.4) ? pick(NUMBERS) : chance(0.2) ? power() : String((below(2 ** 31) - 2 ** 30) / 10 ** below(12)) + pick(["", "", "e5", "E-9", "e+300"]));
function value(depth) {
  const list = (item) => Array.from({ length: below(4) }, () => space() + item() + space()).join(",");
  switch (below(depth > 0 ? 7 : 4)) {
    case 0: return pick(["null", "true", "false"]);
    case 1: case 2: return number();
    case 3: return string();
    case 4: case 5: return `{${list(() => `"${pick(NAMES)}"${space()}:${space()}${value(depth - 1)}`)}}`;
    default: return `[${list(() => value(depth - 1))}]`;
  }
}
function damage(text) {
  const at = below(text.length + 1);
  const noise = pick([..."{}[]\",:\\/ \n\t019.eE+-tfnu", "\u0000", "\u00a0", "\ufeff", "\\u", "ñ"]);
  // By code point, so the text itself stays valid Unicode.
  const chars = [...text];
  chars.splice(Math.min(at, chars.length), below(2), ...(chance(0.7) ? [noise] : []));
  return chars.join("");
}

// JavaScript moves names like "1" to the front; the spec keeps member order.
const reordered = (v) => v !== null && typeof v === "object" &&
  Object.entries(v).some(([name, item]) => (!Array.isArray(v) && /^(0|[1-9]\d*)$/.test(name)) || reordered(item));

for (let i = 0; i < Number(process.argv[3]); ) {
  let text = space() + value(4) + space();
  for (let n = chance(0.5) ? 1 + below(3) : 0; n > 0; n--) text = damage(text);
  let parsed;
  try { parsed = JSON.parse(text); } catch { console.log(JSON.stringify({ text, strict: false, out: null })); i++; continue; }
  if (reordered(parsed)) continue;
  // Every string in the text counts, also those a repeated name overwrites.
  const strict = text.match(/"(?:[^"\\]|\\.)*"/gs)?.every((s) => JSON.parse(s).isWellFormed()) ?? true;
  const out = JSON.stringify(parsed, (_, v) => (typeof v === "string" ? v.toWellFormed() : v));
  console.log(JSON.stringify({ text, strict, out }));
  i++;
}
