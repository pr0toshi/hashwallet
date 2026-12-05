// Deploys a HashChainWallet for one key chain.
//
//   HASHWALLET_KEYSTORE=treasury.keystore.json npm run deploy -- --network target
//
// The tip comes from the keystore made by scripts/new-chain.js, whose public part names the tip
// address and the network. No password is needed and no chain key is read. For a chain held
// somewhere else, set HASHWALLET_TIP to its tip address instead.
//
// The `target` network takes HASHWALLET_RPC_URL and HASHWALLET_DEPLOYER_KEY from the environment
// or from `npx hardhat keystore set`. Without --network the wallet goes to a throwaway in-process
// chain, which is a dry run.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { network } from "hardhat";
import { DOMAIN_NAME, DOMAIN_VERSION } from "../src/hashChain.mjs";

// Stops with the reason alone: a refusal here is an answer, not a crash to trace.
function fail(message) {
  console.error(`deploy: ${message}`);
  process.exit(1);
}

const connection = await network.create();
const { ethers, networkName } = connection;
const { chainId } = await ethers.provider.getNetwork();

// Where the tip comes from, and the check that it belongs on this network.
async function readTip() {
  const { HASHWALLET_KEYSTORE: keystorePath, HASHWALLET_TIP: rawTip } = process.env;
  if (!keystorePath && !rawTip)
    fail("Set HASHWALLET_KEYSTORE to a chain keystore, or HASHWALLET_TIP to a tip address.");

  let tip = rawTip ? ethers.getAddress(rawTip) : undefined;
  if (keystorePath) {
    const keystore = JSON.parse(await readFile(keystorePath, "utf8"));
    if (keystore?.type !== "hashwallet-chain") fail(`${keystorePath} is not a hashwallet chain keystore`);
    if (keystore.chainId === null) {
      fail(
        `${keystorePath} holds a chain bound to no network. Make one with scripts/new-chain.js --chain-id ${chainId}.`
      );
    }
    if (BigInt(keystore.chainId) !== chainId) {
      fail(`${keystorePath} is bound to chain id ${keystore.chainId}, and this network is chain id ${chainId}`);
    }
    const keystoreTip = ethers.getAddress(keystore.tipAddress);
    if (tip !== undefined && tip !== keystoreTip)
      fail(`HASHWALLET_TIP ${tip} is not the keystore's tip ${keystoreTip}`);
    tip = keystoreTip;
  }
  if (tip === ethers.ZeroAddress) fail("The tip must not be the zero address");
  return tip;
}

const tip = await readTip();
const [deployer] = await ethers.getSigners();
if (deployer === undefined) fail(`Network ${networkName} has no account to deploy from`);

console.log(`Network:   ${networkName} (chain id ${chainId})`);
console.log(`Deployer:  ${deployer.address}`);
console.log(`Tip:       ${tip}`);

const wallet = await ethers.deployContract("HashChainWallet", [tip], deployer);
const transaction = wallet.deploymentTransaction();
console.log(`Sent:      ${transaction.hash}`);
const receipt = await transaction.wait();
const address = await wallet.getAddress();

// The wallet as deployed must be the wallet the SDK signs for.
const domain = { name: DOMAIN_NAME, version: DOMAIN_VERSION, chainId, verifyingContract: address };
const [currentTip, nonce, separator] = await Promise.all([
  wallet.currentTip(),
  wallet.nonce(),
  wallet.domainSeparator(),
]);
if (currentTip !== tip) fail(`The wallet at ${address} holds tip ${currentTip}, not ${tip}`);
if (nonce !== 0n) fail(`The wallet at ${address} starts at nonce ${nonce}`);
if (separator !== ethers.TypedDataEncoder.hashDomain(domain))
  fail(`The wallet at ${address} reports a domain the SDK does not sign for`);

console.log(`Wallet:    ${address}`);
console.log(`Block:     ${receipt.blockNumber} (${receipt.gasUsed} gas)`);

if (networkName === "default") {
  console.log("\nDry run on an in-process chain. Nothing was deployed anywhere.");
} else {
  const record = {
    address,
    chainId: chainId.toString(),
    initialTip: tip,
    deployer: deployer.address,
    transactionHash: transaction.hash,
    blockNumber: receipt.blockNumber,
  };
  await mkdir("deployments", { recursive: true });
  const recordPath = `deployments/${chainId}-${address}.json`;
  await writeFile(recordPath, JSON.stringify(record, null, 2) + "\n");
  console.log(`Record:    ${recordPath}`);
  console.log(
    "\nThe wallet is not safe to sign for until its deployment is final.\n" +
      `Verify the source with:\n  npx hardhat verify --network ${networkName} --build-profile production ${address} ${tip}`
  );
}

await connection.close();
