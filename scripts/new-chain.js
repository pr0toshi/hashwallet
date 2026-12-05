// Creates a key chain for one wallet on one network and stores it as an encrypted keystore.
//
//   node scripts/new-chain.js --chain-id 1 --out treasury.keystore.json
//   node scripts/new-chain.js --chain-id 8453 --out ops.keystore.json --length 2000 --interval 200
//
// The password is asked for twice, or read from HASHWALLET_KEYSTORE_PASSWORD. The keystore is the
// only copy of the chain's keys: back it up before the wallet holds anything, and keep the
// password somewhere else. Prints the tip address to deploy the wallet with (scripts/deploy.js).

import { open, readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { decryptChain, encryptChain, generateChain, verifyChain } from "../src/hashChain.mjs";

const MIN_PASSWORD_LENGTH = 12;

function fail(message) {
  console.error(`new-chain: ${message}`);
  process.exit(1);
}

function integerOption(name, text) {
  if (!/^[1-9][0-9]*$/.test(text)) fail(`--${name} must be a positive integer, got "${text}"`);
  const value = Number(text);
  if (!Number.isSafeInteger(value)) fail(`--${name} is too large`);
  return value;
}

// One line from the terminal, not echoed.
function askHidden(question) {
  return new Promise((resolve, reject) => {
    const { stdin, stderr } = process;
    let typed = "";
    const finish = (settle, value) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off("data", onData);
      stderr.write("\n");
      settle(value);
    };
    const onData = (chunk) => {
      for (const char of chunk.toString("utf8")) {
        if (char === "\r" || char === "\n") return finish(resolve, typed);
        if (char === "\u0003") return finish(reject, new Error("Cancelled"));
        if (char === "\u007f" || char === "\b") typed = typed.slice(0, -1);
        else typed += char;
      }
    };
    stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on("data", onData);
  });
}

async function readPassword() {
  const fromEnv = process.env.HASHWALLET_KEYSTORE_PASSWORD;
  if (fromEnv !== undefined) return fromEnv;
  if (!process.stdin.isTTY) fail("no terminal to ask for the password on. Set HASHWALLET_KEYSTORE_PASSWORD.");
  const password = await askHidden("Keystore password: ");
  if ((await askHidden("Again: ")) !== password) fail("the two passwords differ");
  return password;
}

const { values } = parseArgs({
  options: {
    "chain-id": { type: "string" },
    out: { type: "string" },
    length: { type: "string", default: "10000" },
    interval: { type: "string", default: "1000" },
    help: { type: "boolean", short: "h", default: false },
  },
});

if (values.help || values["chain-id"] === undefined || values.out === undefined) {
  console.error(
    "Usage: node scripts/new-chain.js --chain-id <id> --out <file> [--length 10000] [--interval 1000]\n\n" +
      "  --chain-id   chain id of the one network the wallet will live on\n" +
      "  --out        keystore file to create. An existing file is never overwritten.\n" +
      "  --length     number of signatures the chain is good for, the last of them a rotation\n" +
      "  --interval   keys between checkpoints: smaller signs faster and makes a larger file"
  );
  process.exit(values.help ? 0 : 1);
}

const chainId = integerOption("chain-id", values["chain-id"]);
const length = integerOption("length", values.length);
const interval = integerOption("interval", values.interval);
if (length < 2) fail("--length must be at least 2: the last key is kept for the rotation");

const password = await readPassword();
if (password.length < MIN_PASSWORD_LENGTH) {
  fail(`the password must be at least ${MIN_PASSWORD_LENGTH} characters: it is all that protects the keys`);
}

// Claim the file before doing the work, so that nothing is ever overwritten.
let file;
try {
  file = await open(values.out, "wx", 0o600);
} catch (error) {
  fail(error.code === "EEXIST" ? `${values.out} already exists. Keystores are never overwritten.` : error.message);
}

console.error(`Generating ${length} keys for chain id ${chainId}...`);
const chain = verifyChain(generateChain(length, interval, chainId));
const keystore = await encryptChain(chain, password);
await file.writeFile(JSON.stringify(keystore, null, 2) + "\n");
await file.sync();
await file.close();

// Read the file back the way it will be read when it matters.
const restored = await decryptChain(await readFile(values.out, "utf8"), password);
if (JSON.stringify(restored) !== JSON.stringify(chain))
  fail(`${values.out} did not read back as written. Do not use it.`);

console.log(`Keystore:    ${values.out}`);
console.log(`Chain id:    ${chain.chainId}`);
console.log(`Signatures:  ${chain.length}`);
console.log(`Tip address: ${chain.tipAddress}`);
console.error(
  "\nBack up the keystore and its password separately before the wallet holds anything.\n" +
    "Deploy with: HASHWALLET_KEYSTORE=" +
    values.out +
    " npm run deploy -- --network target"
);
