#!/usr/bin/env node
// testigo — witness CLI: ambient intent-to-proof capture from Claude Code
// hooks, chain verification, and signed proof-packet export. Witness, not
// gatekeeper: it records; it never orchestrates or blocks.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { append, ledgerPath, readLedger, verifyChain } from "../vendor/core/ledger.mjs";
import { handleHook, hooksConfig } from "../lib/hook.mjs";
import { exportPacket, keyInfo, prepareStatement, writeReview } from "../vendor/core/export.mjs";
import { attachEvidence, SOURCES } from "../vendor/core/evidence.mjs";
import { verifyPacket } from "../vendor/core/verify.mjs";
import { hookCommand } from "../lib/command.mjs";
import { installHooks } from "../lib/init.mjs";

const HELP = `testigo — witness CLI for the Testigo protocol (spec: github.com/cyl-castillo/testigo)

usage: testigo <command> [options]

  init [--user] [--print] [--shell bash|powershell] [--command CMD]
        Install the seven capture hooks into Claude Code settings
        (./.claude/settings.json; --user targets ~/.claude/settings.json;
        --print only shows the JSON). Existing settings are merged, a .bak
        is written first. Commands use sh/Git Bash by default; choose
        --shell powershell for PowerShell. --command is passed verbatim.
  hook  Hook entrypoint (reads the Claude Code hook JSON from stdin).
        Wired by init; never breaks a session — errors exit 0
        (TESTIGO_DEBUG=1 to see them).
  log [--case ID] [-n N] [--root DIR]
        Show recent ledger events (newest last).
  link <caseId> [--term ID] [--root DIR]
        Bind a session to a case (e.g. jira:FIXY-12, github:org/repo#5).
        Defaults to the most recently active session.
  attach <file-or-url> [--source S] [--note TEXT] [--term ID] [--root DIR]
        Commit the chain to an external record: its location and the sha256
        of its bytes (never the bytes). --source is one of
        claude-code-transcript, anthropic-compliance-api, github-agent-logs,
        file (default), url. Use it for a Compliance API export, a GitHub
        agent session log you downloaded, or any artefact an auditor will
        hold a copy of. Stop hooks already attach the Claude Code transcript.
  verify [--root DIR]
        Walk the project ledger's hash chain.
  export [--case ID] [--out DIR] [--redact s1,s2] [--tsa URL] [--yes] [--root DIR]
         [--owner LOGIN|EMAIL] [--model PROVIDER/NAME]
  export --review FILE [--yes] [--out DIR] [--tsa URL] [--root DIR]
  export --review - [--case ID] [--redact s1,s2] [--owner LOGIN|EMAIL]
         [--model PROVIDER/NAME] [--root DIR]
        Without --yes, save a complete unsigned statement for review.
        Open that file, or use --review FILE to print it in full. Then use
        --review FILE --yes to sign those exact bytes after matching them
        against the verified project ledger (use the same --root).
        --review - prints a fresh statement without writing a file; it
        cannot be combined with --yes. New redactions or
        declarations require a new review. --yes alone skips review and
        exports the current ledger. --tsa requests an RFC 3161 timestamp
        (e.g. https://freetsa.org/tsr; sends the TSA a signature hash only).
        The packet declares the process context (spec §2.6) derived from
        the ledger: harness, engine, models seen, instruction-file digests,
        session window. --owner (default: git user.email) and --model (the
        model you requested) are declared on top.
  verify-packet <file>
        Verify any proof packet per spec §2.4 (offline).
  key   Show this machine's signing key id + public key (created on first use).

Captured via hooks: session starts (engine + model when sent), prompts (with
the digests of CLAUDE.md / .claude/CLAUDE.md / AGENTS.md present in cwd),
tool calls, tool results (failed ones too), test/check runs (check_run),
model switches, turn ends — bound by the engine's
session id. NOT captured: human approval decisions (Claude Code
hooks don't expose the permission dialog); producers in the permission path,
like agent-console, add those.`;

const args = process.argv.slice(2);
const cmd = args[0];

function flag(name) {
  const i = args.indexOf(name);
  return i !== -1;
}
function opt(name, dflt = undefined) {
  const i = args.indexOf(name);
  return i !== -1 && args[i + 1] !== undefined ? args[i + 1] : dflt;
}
const ROOT = path.resolve(opt("--root", process.cwd()));

function die(msg) {
  console.error(`testigo: ${msg}`);
  process.exit(1);
}

switch (cmd) {
  case "hook": {
    let raw = "";
    process.stdin.setEncoding("utf8");
    for await (const chunk of process.stdin) raw += chunk;
    try {
      handleHook(JSON.parse(raw));
    } catch (e) {
      if (process.env.TESTIGO_DEBUG) console.error(`testigo hook: ${e.message}`);
      // exit 0 regardless: witnessing must never break the session
    }
    break;
  }

  case "init": {
    const shell = opt("--shell", "bash");
    if (!["bash", "powershell"].includes(shell)) die("--shell must be bash or powershell");
    const self = fileURLToPath(import.meta.url);
    const command = opt("--command", hookCommand(process.execPath, self, shell));
    const config = { hooks: hooksConfig(command, shell) };
    if (flag("--print")) {
      console.log(JSON.stringify(config, null, 2));
      break;
    }
    const target = flag("--user")
      ? path.join(os.homedir(), ".claude", "settings.json")
      : path.join(ROOT, ".claude", "settings.json");
    let existing = {};
    if (fs.existsSync(target)) {
      existing = JSON.parse(fs.readFileSync(target, "utf8"));
    }
    existing.hooks ??= {};
    const { installed, replaced, removed } = installHooks(existing.hooks, config.hooks, self, ROOT);
    if (installed || replaced || removed) {
      const backup = fs.existsSync(target);
      if (backup) fs.copyFileSync(target, `${target}.bak`);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, JSON.stringify(existing, null, 2) + "\n");
      const actions = [installed && `installed ${installed} entries`, replaced && `replaced ${replaced} legacy entries`,
        removed && `removed ${removed} duplicate entries`].filter(Boolean).join("; ");
      console.log(`hooks: ${actions} in ${target}${backup ? " (previous saved as .bak)" : ""}`);
    } else {
      console.log(`hooks already installed in ${target}`);
    }
    console.log(`ledger will be written to ${ledgerPath(ROOT)}`);
    console.log(`note: running Claude Code sessions pick hooks up on restart.`);
    break;
  }

  case "log": {
    const { parsed } = readLedger(ROOT);
    const caseId = opt("--case");
    const n = parseInt(opt("-n", "20"), 10);
    const rows = parsed.filter((e) => !caseId || e.caseId === caseId).slice(-n);
    if (!rows.length) {
      console.log("no events recorded yet");
      break;
    }
    for (const e of rows) {
      const p = e.payload ?? {};
      const detail =
        e.kind === "prompt"
          ? (p.prompt ?? "").slice(0, 80)
          : e.kind === "tool_call" || e.kind === "tool_result"
            ? `tool=${p.tool}`
            : e.kind === "case_link"
              ? e.caseId
              : e.kind === "external_evidence"
              ? `${p.source} ${p.sha256?.slice(0, 12)}… ${p.uri}`
              : e.kind === "session_start"
                ? `${p.engine ?? ""}${p.model ? " model=" + p.model : ""}`
                : e.kind === "model_switch"
                  ? `${p.from ?? "?"} → ${p.to ?? "?"}`
                  : "";
      console.log(
        `${String(e.seq).padStart(4)}  ${new Date(e.ts).toISOString()}  ${e.caseId.padEnd(20)} ${e.kind.padEnd(12)} ${e.actor.padEnd(6)} ${detail}`,
      );
    }
    break;
  }

  case "link": {
    const caseId = args[1];
    if (!caseId || caseId.startsWith("--")) die("usage: testigo link <caseId> [--term ID]");
    let termId = opt("--term");
    const event = append(ROOT, (state) => {
      if (!termId) {
        const sessions = Object.entries(state.sessions);
        sessions.sort((a, b) => (b[1].lastTs ?? 0) - (a[1].lastTs ?? 0));
        termId = sessions[0]?.[0];
        if (!termId) return; // report outside the lock; die() would skip finally
      }
      return { caseId, kind: "case_link", termId, actor: "system", payload: {} };
    });
    if (!event) die("no active session found — pass --term <sessionId>");
    console.log(`linked session ${termId} → ${caseId}`);
    break;
  }

  case "attach": {
    const target = args[1];
    if (!target || target.startsWith("--")) die("usage: testigo attach <file-or-url> [--source S] [--note TEXT] [--term ID]");
    const source = opt("--source", /^https?:\/\//i.test(target) ? "url" : "file");
    if (!SOURCES.includes(source)) die(`--source must be one of: ${SOURCES.join(", ")}`);
    const ev = await attachEvidence(ROOT, { target, source, note: opt("--note"), termId: opt("--term") });
    console.log(`attached ${ev.payload.source} evidence to ${ev.caseId} (seq ${ev.seq})`);
    console.log(`  ${ev.payload.uri}`);
    console.log(`  sha256 ${ev.payload.sha256} · ${ev.payload.bytes} bytes`);
    break;
  }

  case "verify": {
    const r = verifyChain(ROOT);
    if (r.ok) console.log(`chain ok: ${r.total} events${r.tornTail ? " (torn tail tolerated)" : ""}`);
    else console.log(`chain BROKEN at seq ${r.brokenAtSeq} (${r.total} lines)`);
    if (r.newerVersionAtSeq !== undefined) {
      console.log(`note: seq ${r.newerVersionAtSeq} has a newer version than this testigo implements; its hashes were checked, what it means was not. Nothing more is recorded in this ledger until testigo is updated`);
    }
    if (!r.ok) process.exit(1);
    break;
  }

  case "export": {
    const reviewFile = opt("--review", null);
    if (flag("--review") && (!reviewFile || reviewFile.startsWith("--"))) die("--review requires a file path");
    if (reviewFile === "-" && flag("--yes")) die("--review - is print-only; save and inspect a review file before signing");
    if (reviewFile && reviewFile !== "-" && ["--case", "--redact", "--owner", "--model"].some(flag)) {
      die("--review already fixes content and metadata; omit --review and generate a new review to change them");
    }
    const caseId = opt("--case", null);
    const outDir = path.resolve(opt("--out", path.join(ROOT, "proofpacks")));
    const redactSeqs = (opt("--redact", "") || "")
      .split(",")
      .filter(Boolean)
      .map((s) => parseInt(s, 10));
    const tsa = opt("--tsa", null);
    const owner = opt("--owner", null);
    const model = opt("--model", null);
    if (!flag("--yes")) {
      if (reviewFile === "-") {
        process.stdout.write(JSON.stringify(prepareStatement(ROOT, { caseId, redactSeqs, owner, model }), null, 2) + "\n");
        break;
      }
      if (reviewFile) {
        process.stdout.write(fs.readFileSync(reviewFile));
        break;
      }
      const review = writeReview(ROOT, { caseId, outDir, redactSeqs, owner, model });
      const pred = review.statement.predicate;
      console.log(`pre-sign review saved: ${review.path}`);
      console.log(`entries: ${pred.events.length} · stubs: ${pred.events.filter((e) => e.stub).length} · redactions: ${pred.redactionCount}`);
      console.log(
        `\nNothing signed. Open the saved JSON to inspect ALL final event lines, stubs, and metadata.` +
        `\nThis summary is not the review. To print the complete file: export --review "${review.path}"` +
        `\nTo change payload redactions, rerun the original export with --redact seq,seq and inspect the NEW review.` +
        `\nManual redaction keeps event metadata (including paths or identifiers outside payload).` +
        `\nAfter review, sign the saved bytes: export --review "${review.path}" --yes --root "${ROOT}" --out "${outDir}"${tsa ? ` --tsa "${tsa}"` : ""}` +
        `\nSigning adds the public key and signature; optional --tsa adds a timestamp outside the signed statement.`,
      );
      break;
    }
    const sum = await exportPacket(ROOT, { caseId, outDir, redactSeqs, tsa, owner, model, reviewFile });
    console.log(`packet:   ${sum.path}`);
    console.log(`verifier: ${sum.verifier}`);
    console.log(
      `events: ${sum.events} · stubs: ${sum.stubs} · redactions: ${sum.redactions}` +
        (sum.timestamped ? ` · timestamped (RFC 3161)` : ""),
    );
    console.log(`key id: ${sum.keyId}  (share out-of-band — it is the receiver's trust anchor)`);
    break;
  }

  case "verify-packet": {
    const file = args[1];
    if (!file) die("usage: testigo verify-packet <file>");
    const r = verifyPacket(JSON.parse(fs.readFileSync(file, "utf8")));
    console.log(JSON.stringify({ ...r, statement: undefined }, null, 2));
    process.exit(r.valid ? 0 : 1);
    break;
  }

  case "key": {
    const k = keyInfo();
    console.log(`key id:     ${k.keyId}`);
    console.log(`public key: ${k.publicKey}`);
    console.log(`seed file:  ${k.file}  (0600 — treat like an SSH key)`);
    break;
  }

  default:
    console.log(HELP);
    process.exit(cmd && cmd !== "help" && cmd !== "--help" ? 1 : 0);
}
