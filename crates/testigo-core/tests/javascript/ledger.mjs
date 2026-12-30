// The JavaScript core on the ledger of the project directory argv[3].
import { append, ledgerPath, verifyChain, withLock } from "../../../../packages/core/ledger.mjs";

const [command, root, writer, count] = process.argv.slice(2);
const print = (value) => console.log(JSON.stringify(value));
switch (command) {
  case "path":
    print(ledgerPath(root));
    break;
  case "verify":
    print(verifyChain(root));
    break;
  // Says it is ready, and appends once its input is closed.
  case "append":
    print("ready");
    process.stdin.resume().on("end", () => {
      for (let i = 0; i < Number(count); i++) {
        append(root, { caseId: "case", kind: "prompt", actor: "agent", payload: { text: `${writer}-${i}` } });
      }
    });
    break;
  // Exits without releasing the lock.
  case "crash":
    withLock(ledgerPath(root), () => process.exit());
}
