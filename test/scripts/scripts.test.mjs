// The command-line scripts, run the way an operator runs them: as child processes.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { decryptChain, verifyChain } from "../../src/hashChain.mjs";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const PASSWORD = "correct horse battery staple";
// The chain id of Hardhat's in-process network, which a deploy without --network goes to.
const LOCAL_CHAIN_ID = "31337";

// Runs a command in the repository and resolves to how it ended, whether or not it failed.
function run(command, args, env = {}) {
  return new Promise((resolve) => {
    const options = { cwd: ROOT, env: { ...process.env, ...env }, maxBuffer: 16 * 1024 * 1024 };
    execFile(command, args, options, (error, stdout, stderr) => {
      resolve({ code: error === null ? 0 : (error.code ?? 1), stdout, stderr });
    });
  });
}

const newChain = (args, password = PASSWORD) =>
  run(process.execPath, ["scripts/new-chain.js", ...args], { HASHWALLET_KEYSTORE_PASSWORD: password });

const deploy = (env) =>
  run("npx", ["hardhat", "run", "scripts/deploy.js"], { HASHWALLET_KEYSTORE: "", HASHWALLET_TIP: "", ...env });

async function exists(path) {
  return stat(path).then(
    () => true,
    () => false
  );
}

test("new-chain writes a keystore that opens, and deploy puts a wallet on its tip", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "hashwallet-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const keystorePath = join(dir, "local.keystore.json");

  const made = await newChain([
    "--chain-id",
    LOCAL_CHAIN_ID,
    "--out",
    keystorePath,
    "--length",
    "20",
    "--interval",
    "5",
  ]);
  assert.equal(made.code, 0, made.stderr);

  const text = await readFile(keystorePath, "utf8");
  const keystore = JSON.parse(text);
  assert.deepEqual([keystore.type, keystore.chainId, keystore.length], ["hashwallet-chain", LOCAL_CHAIN_ID, 20]);
  assert.match(made.stdout, new RegExp(`Tip address: ${keystore.tipAddress}`));
  // Readable by its owner alone.
  assert.equal((await stat(keystorePath)).mode & 0o777, 0o600);

  const chain = verifyChain(await decryptChain(text, PASSWORD));
  assert.deepEqual([chain.chainId, chain.length, chain.tipAddress], [LOCAL_CHAIN_ID, 20, keystore.tipAddress]);
  // No key reaches the terminal.
  for (const pk of Object.values(chain.checkpoints)) {
    assert.equal((made.stdout + made.stderr).includes(pk.slice(2)), false);
  }

  // A keystore is never overwritten.
  const again = await newChain(["--chain-id", LOCAL_CHAIN_ID, "--out", keystorePath]);
  assert.equal(again.code, 1);
  assert.match(again.stderr, /already exists/);
  assert.equal(await readFile(keystorePath, "utf8"), text);

  // A dry run: the wallet is deployed to the in-process chain and checked against the SDK.
  const dryRun = await deploy({ HASHWALLET_KEYSTORE: keystorePath });
  assert.equal(dryRun.code, 0, dryRun.stderr);
  assert.match(dryRun.stdout, new RegExp(`Tip:\\s+${keystore.tipAddress}`));
  assert.match(dryRun.stdout, /Wallet:\s+0x[0-9a-fA-F]{40}/);
  assert.match(dryRun.stdout, /Dry run/);
  assert.equal(await exists(join(ROOT, "deployments")), false);

  // The same tip given directly, and a tip that disagrees with the keystore.
  const byTip = await deploy({ HASHWALLET_TIP: keystore.tipAddress.toLowerCase() });
  assert.equal(byTip.code, 0, byTip.stderr);
  const disagree = await deploy({ HASHWALLET_KEYSTORE: keystorePath, HASHWALLET_TIP: "0x" + "00".repeat(19) + "aa" });
  assert.equal(disagree.code, 1);
  assert.match(disagree.stderr, /is not the keystore's tip/);
});

test("new-chain refuses a weak password and bad arguments, and leaves no file behind", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "hashwallet-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const out = join(dir, "never.keystore.json");

  const refused = [
    [await newChain(["--chain-id", "1", "--out", out], "short"), /at least 12 characters/],
    [await newChain(["--chain-id", "0", "--out", out]), /--chain-id must be a positive integer/],
    [await newChain(["--chain-id", "mainnet", "--out", out]), /--chain-id must be a positive integer/],
    [await newChain(["--chain-id", "1", "--out", out, "--length", "1"]), /--length must be at least 2/],
    [await newChain(["--chain-id", "1", "--out", out, "--interval", "0"]), /--interval must be a positive integer/],
    [await newChain(["--out", out]), /Usage:/],
    [await newChain(["--chain-id", "1"]), /Usage:/],
  ];
  for (const [result, message] of refused) {
    assert.equal(result.code, 1);
    assert.match(result.stderr, message);
  }
  assert.equal(await exists(out), false);
});

test("deploy refuses a keystore for another network, an unbound one, and no tip at all", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "hashwallet-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const elsewhere = join(dir, "mainnet.keystore.json");
  assert.equal((await newChain(["--chain-id", "1", "--out", elsewhere, "--length", "4", "--interval", "2"])).code, 0);

  const wrongNetwork = await deploy({ HASHWALLET_KEYSTORE: elsewhere });
  assert.equal(wrongNetwork.code, 1);
  assert.match(wrongNetwork.stderr, /bound to chain id 1, and this network is chain id 31337/);

  const unbound = join(dir, "unbound.keystore.json");
  await writeFile(unbound, JSON.stringify({ ...JSON.parse(await readFile(elsewhere, "utf8")), chainId: null }));
  const noNetwork = await deploy({ HASHWALLET_KEYSTORE: unbound });
  assert.equal(noNetwork.code, 1);
  assert.match(noNetwork.stderr, /bound to no network/);

  const notAKeystore = join(dir, "other.json");
  await writeFile(notAKeystore, "{}");
  const other = await deploy({ HASHWALLET_KEYSTORE: notAKeystore });
  assert.equal(other.code, 1);
  assert.match(other.stderr, /not a hashwallet chain keystore/);

  const nothing = await deploy({});
  assert.equal(nothing.code, 1);
  assert.match(nothing.stderr, /Set HASHWALLET_KEYSTORE/);

  const zero = await deploy({ HASHWALLET_TIP: "0x" + "00".repeat(20) });
  assert.equal(zero.code, 1);
  assert.match(zero.stderr, /zero address/);
});
