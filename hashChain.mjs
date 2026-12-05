// Off-chain key chain generator and EIP-712 signer for contracts/HashChainWallet.sol.
// Node.js 18+, ethers v6.
//
// A chain is built forward from a secret seed pk[0]:
//
//   addr[i]   = address(pk[i])
//   pk[i + 1] = keccak256(bytes20(addr[i])) mod N
//
// The wallet is deployed holding addr[length]. Keys are spent backward: nonce 0 is signed by
// pk[length - 1], nonce 1 by pk[length - 2], down to pk[0]. A signature publishes its signer's
// address, and with it every key above that one, but never a key below it.
//
// Four rules follow from that. The wallet cannot enforce any of them, so this file does what it
// can:
//
//   - One chain, one wallet, one network. A second wallet holding the same chain is open to
//     anyone as soon as the first has moved two steps past it, and a wallet on another network
//     counts. `deriveChain` hashes the network's chain id into the seed, and the chain it
//     returns refuses to sign for any other network.
//   - One call at a time. Signing for nonce k + 1 publishes the key that signed nonce k. Until
//     call k is final (two epochs, about 12.8 minutes, on Ethereum) a reorg can reopen nonce k
//     to whoever holds that key. `finalitySigner` signs only when every earlier call is final,
//     and `signExecuteBatch` puts the steps of one action behind a single signature.
//   - Keep nothing at the chain's own addresses. Their private keys become public.
//   - Spend pk[0] on rotateTip. After any other use the wallet has no valid signer left.
//
// signExecute, signExecuteBatch and signRotate themselves check no chain state. They are for
// callers that have established finality some other way.

import { ethers } from "ethers";

if (!/^6\./.test(ethers.version ?? "")) {
  throw new Error(`hashChain.mjs needs ethers v6, found ${ethers.version ?? "an unknown version"}`);
}

export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export const DOMAIN_NAME = "HashChainWallet";
export const DOMAIN_VERSION = "1";

export const EXECUTE_TYPES = {
  Execute: [
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "data", type: "bytes" },
    { name: "nonce", type: "uint96" },
    { name: "deadline", type: "uint256" },
  ],
};

export const EXECUTE_BATCH_TYPES = {
  ExecuteBatch: [
    { name: "calls", type: "Call[]" },
    { name: "nonce", type: "uint96" },
    { name: "deadline", type: "uint256" },
  ],
  Call: [
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "data", type: "bytes" },
  ],
};

export const ROTATE_TYPES = {
  RotateTip: [
    { name: "newTip", type: "address" },
    { name: "nonce", type: "uint96" },
    { name: "deadline", type: "uint256" },
  ],
};

export const HASH_CHAIN_WALLET_ABI = [
  "constructor(address initialTip)",
  "receive() payable",
  "function currentTip() view returns (address)",
  "function nonce() view returns (uint96)",
  "function domainSeparator() view returns (bytes32)",
  "function deriveAddress(uint256 pk) pure returns (address)",
  "function EXECUTE_TYPEHASH() view returns (bytes32)",
  "function CALL_TYPEHASH() view returns (bytes32)",
  "function EXECUTE_BATCH_TYPEHASH() view returns (bytes32)",
  "function ROTATE_TYPEHASH() view returns (bytes32)",
  "function execute(address to, uint256 value, bytes data, uint256 deadline, uint8 v, bytes32 r, bytes32 s) returns (bytes result)",
  "function executeBatch((address to, uint256 value, bytes data)[] calls, uint256 deadline, uint8 v, bytes32 r, bytes32 s) returns (bytes[] results)",
  "function rotateTip(address newTip, uint256 deadline, uint8 v, bytes32 r, bytes32 s)",
  "event Executed(address indexed to, uint256 value, uint96 indexed nonce, address newTip)",
  "event BatchExecuted(uint96 indexed nonce, uint256 calls, address newTip)",
  "event TipRotated(address indexed oldTip, address indexed newTip, uint96 indexed nonce)",
  "error ZeroAddress()",
  "error ZeroPrivateKey()",
  "error ExpiredDeadline()",
  "error InvalidSignature()",
  "error InvalidChainLink()",
  "error CallFailed(bytes reason)",
  "error EmptyBatch()",
  "error BatchCallFailed(uint256 index, bytes reason)",
];

class ZeroKeyError extends Error {}

/** A chain bound to one network was asked to sign for another. */
export class WrongNetworkError extends Error {
  name = "WrongNetworkError";
}

/** A call the wallet has run, or its deployment, is not final yet. Nothing may be signed. */
export class NotFinalError extends Error {
  name = "NotFinalError";
}

function positiveInteger(label, value) {
  if (!Number.isSafeInteger(value) || value < 1) throw new RangeError(`${label} must be a positive integer`);
  return value;
}

function bytes32(label, value) {
  if (!ethers.isHexString(value, 32)) throw new TypeError(`${label} must be 32 bytes of 0x-prefixed hex`);
  return value;
}

// A network's chain id as a bigint in [1, 2^256 - 1], however it was written.
function networkId(chainId) {
  let id = 0n;
  if (["bigint", "number", "string"].includes(typeof chainId)) {
    try {
      id = BigInt(chainId);
    } catch {
      // Not an integer. Falls through to the range error.
    }
  }
  if (id < 1n || id >= 2n ** 256n) throw new RangeError(`chainId must be a positive integer, got ${chainId}`);
  return id;
}

/** Ethereum address of a 32-byte private key. */
export function deriveAddress(pkHex) {
  return ethers.computeAddress(new ethers.SigningKey(pkHex));
}

/**
 * One step up the chain: the address of `pkHex`, and the key that address hashes to.
 * The hash covers the 20 raw address bytes, as abi.encodePacked(signer) does in the contract.
 */
export function stepForward(pkHex) {
  const addr = deriveAddress(pkHex);
  const nextPk = BigInt(ethers.solidityPackedKeccak256(["address"], [addr])) % SECP256K1_N;
  if (nextPk === 0n) throw new ZeroKeyError("Hit degenerate zero key");
  return { addr, nextPkHex: ethers.toBeHex(nextPk, 32) };
}

function randomSeed() {
  for (;;) {
    const seed = BigInt(ethers.hexlify(ethers.randomBytes(32)));
    if (seed !== 0n && seed < SECP256K1_N) return ethers.toBeHex(seed, 32);
  }
}

/** A fresh 32-byte master seed for `deriveChain`. It is the root of every chain: keep it offline. */
export function generateMasterSeed() {
  return ethers.hexlify(ethers.randomBytes(32));
}

/**
 * The seed pk[0] of the chain for one network:
 *
 *   keccak256(masterSeed ‖ uint256(chainId) ‖ salt) mod N
 *
 * `masterSeed` and `salt` are 32 bytes each. The chain id is hashed in, so no two networks get
 * the same chain from one master seed. `salt` tells apart the chains of one network: use a new
 * one for every wallet and for every rotation.
 */
export function deriveChainSeed({ masterSeed, chainId, salt }) {
  bytes32("masterSeed", masterSeed);
  if (BigInt(masterSeed) === 0n) throw new TypeError("masterSeed must not be zero");
  bytes32("salt", salt);
  const words = ethers.AbiCoder.defaultAbiCoder().encode(
    ["bytes32", "uint256", "bytes32"],
    [masterSeed, networkId(chainId), salt]
  );
  const seed = BigInt(ethers.keccak256(words)) % SECP256K1_N;
  if (seed === 0n) throw new ZeroKeyError("Derived a zero seed. Use another salt.");
  return ethers.toBeHex(seed, 32);
}

/**
 * The chain for one network, derived from the master seed and bound to that network: the record
 * carries `chainId`, and no signer in this file will use it for any other. `masterSeed`,
 * `chainId`, `salt` and `length` are a complete backup.
 */
export function deriveChain({ masterSeed, chainId, salt, length = 10_000, checkpointInterval = 1_000 }) {
  return chainFromSeed(deriveChainSeed({ masterSeed, chainId, salt }), length, checkpointInterval, chainId);
}

/**
 * Rebuilds the chain that starts at `seed` (pk[0]). The same seed, length and interval always
 * give the same chain, so `checkpoints[0]` and `length` are a complete backup.
 *
 * With a `chainId` the chain is bound to that network, as `deriveChain` does.
 */
export function chainFromSeed(seed, length = 10_000, checkpointInterval = 1_000, chainId) {
  positiveInteger("length", length);
  positiveInteger("checkpointInterval", checkpointInterval);
  const first = BigInt(seed);
  if (first < 1n || first >= SECP256K1_N) throw new RangeError("seed must be in [1, N - 1]");
  const bound = chainId === undefined ? {} : { chainId: networkId(chainId).toString() };

  let pk = ethers.toBeHex(first, 32);
  const checkpoints = {};
  for (let i = 0; i < length; i++) {
    if (i % checkpointInterval === 0) checkpoints[i] = pk;
    pk = stepForward(pk).nextPkHex;
  }
  return { ...bound, length, checkpointInterval, tipAddress: deriveAddress(pk), checkpoints };
}

/**
 * Generates a chain good for `length` signatures (key indices 0..length - 1) and returns the
 * `tipAddress` (addr[length]) to deploy the wallet with, plus a checkpoint every
 * `checkpointInterval` keys.
 *
 * `checkpoints` holds raw private keys, and `checkpoints[0]` is the seed of the whole chain.
 * Store them encrypted. Only `tipAddress` is public.
 */
export function generateChain(length = 10_000, checkpointInterval = 1_000, chainId) {
  for (;;) {
    try {
      return chainFromSeed(randomSeed(), length, checkpointInterval, chainId);
    } catch (error) {
      // A key that reduces to zero cannot sign. Start over from a new seed.
      if (!(error instanceof ZeroKeyError)) throw error;
    }
  }
}

/**
 * Recomputes pk[index] from the nearest checkpoint below it: at most checkpointInterval - 1
 * steps. `index` is in [0, length - 1]. The tip's own key pk[length] never signs.
 */
export function getKeyAtIndex(chain, index) {
  if (!Number.isSafeInteger(index) || index < 0 || index >= chain.length) {
    throw new RangeError(`Index ${index} out of bounds (0..${chain.length - 1})`);
  }
  const cpIndex = Math.floor(index / chain.checkpointInterval) * chain.checkpointInterval;
  let pk = chain.checkpoints[cpIndex];
  if (!pk) throw new Error(`Missing checkpoint at index ${cpIndex}`);

  for (let i = cpIndex; i < index; i++) {
    pk = stepForward(pk).nextPkHex;
  }
  return pk;
}

/**
 * Index of the key that signs for wallet `nonce`. `chainOffset` is the wallet nonce at which
 * this chain took over: 0 for the chain the wallet was deployed with, and the nonce right after
 * the rotateTip that installed it for any later one.
 */
export function signingIndex(chain, nonce, chainOffset = chain.chainOffset ?? 0) {
  const spent = BigInt(nonce) - BigInt(chainOffset);
  if (spent < 0n) {
    throw new RangeError(`Nonce ${nonce} is before this chain's offset ${chainOffset}`);
  }
  const index = BigInt(chain.length) - 1n - spent;
  if (index < 0n) {
    throw new RangeError(`Chain exhausted: nonce ${nonce} is past its last key (length ${chain.length})`);
  }
  return Number(index);
}

// The signing index for a call that spends funds. pk[0] is held back for the rotation.
function spendingIndex(chain, nonce, chainOffset, allowFinalKey) {
  const keyIndex = signingIndex(chain, nonce, chainOffset);
  if (keyIndex === 0 && !allowFinalKey) {
    throw new Error(
      "Key 0 is the last key of this chain. Spend it on signRotate, or pass allowFinalKey: true " +
        "to make this the wallet's final call."
    );
  }
  return keyIndex;
}

// The one place a chain key meets a message. A bound chain signs for its own network only.
function signTyped(chain, keyIndex, chainId, walletAddress, types, message) {
  if (chain.chainId !== undefined && networkId(chain.chainId) !== networkId(chainId)) {
    throw new WrongNetworkError(
      `This chain is bound to chain id ${chain.chainId} and must not sign for chain id ${chainId}`
    );
  }
  const key = new ethers.SigningKey(getKeyAtIndex(chain, keyIndex));
  const domain = { name: DOMAIN_NAME, version: DOMAIN_VERSION, chainId, verifyingContract: walletAddress };
  // ethers signs with low s, which the wallet requires.
  const { v, r, s } = key.sign(ethers.TypedDataEncoder.hash(domain, types, message));
  return { signerAddress: ethers.computeAddress(key), v, r, s };
}

/**
 * Signs an `execute` call for the wallet's current `nonce`.
 *
 * Refuses to spend the chain's last key, pk[0]: once it has signed an execute the wallet can
 * never accept another signature. Rotate with `signRotate` instead, or pass
 * `allowFinalKey: true` when this call is meant to be the wallet's last.
 */
export async function signExecute({
  chain,
  chainId,
  walletAddress,
  to,
  value = 0n,
  data = "0x",
  nonce,
  deadline,
  chainOffset,
  allowFinalKey = false,
}) {
  const keyIndex = spendingIndex(chain, nonce, chainOffset, allowFinalKey);
  const message = { to, value, data, nonce, deadline };
  const signed = signTyped(chain, keyIndex, chainId, walletAddress, EXECUTE_TYPES, message);
  return { keyIndex, ...signed };
}

/**
 * Signs an `executeBatch` call for the wallet's current `nonce`: every call in `calls`
 * ({ to, value, data }), run in order and all or nothing, for one signature and one key.
 *
 * This is how an action of several steps is sent. Two wallet transactions in a row are only
 * safe once the first is final, because the second signature publishes the first one's key.
 *
 * Returns `calls` as signed, with defaults filled in, ready to pass to `executeBatch`. Keeps
 * the chain's last key back the way `signExecute` does.
 */
export async function signExecuteBatch({
  chain,
  chainId,
  walletAddress,
  calls,
  nonce,
  deadline,
  chainOffset,
  allowFinalKey = false,
}) {
  if (!Array.isArray(calls) || calls.length === 0) {
    throw new RangeError("calls must be an array of at least one { to, value, data }");
  }
  const keyIndex = spendingIndex(chain, nonce, chainOffset, allowFinalKey);
  const message = {
    calls: calls.map(({ to, value = 0n, data = "0x" }) => ({ to, value, data })),
    nonce,
    deadline,
  };
  const signed = signTyped(chain, keyIndex, chainId, walletAddress, EXECUTE_BATCH_TYPES, message);
  return { keyIndex, calls: message.calls, ...signed };
}

/**
 * Signs a `rotateTip` call that moves the wallet onto `newTip`, the tipAddress of a fresh chain.
 * `nextChainOffset` is the offset to sign with on that chain from then on.
 */
export async function signRotate({ chain, chainId, walletAddress, newTip, nonce, deadline, chainOffset }) {
  const keyIndex = signingIndex(chain, nonce, chainOffset);
  const message = { newTip, nonce, deadline };
  const signed = signTyped(chain, keyIndex, chainId, walletAddress, ROTATE_TYPES, message);
  return { keyIndex, ...signed, nextChainOffset: BigInt(nonce) + 1n };
}

// What counts as final: the node's "finalized" block, or a block `confirmations` below the head.
function finalityRule(finality = "finalized") {
  if (finality === "finalized") return { confirmations: null };
  const confirmations = finality?.confirmations;
  if (Number.isSafeInteger(confirmations) && confirmations >= 1) return { confirmations };
  throw new TypeError('finality must be "finalized" or { confirmations: n } with n at least 1');
}

// An ethers v6 Provider as it is, or an EIP-1193 provider wrapped in one that caches nothing.
function asProvider(provider) {
  if (typeof provider?.getBlock === "function" && typeof provider?.call === "function") return provider;
  if (typeof provider?.request === "function") {
    return new ethers.BrowserProvider(provider, undefined, { cacheTimeout: -1 });
  }
  throw new TypeError("provider must be an ethers v6 Provider or an EIP-1193 provider");
}

// Numbers of the head block and of the last final block, which is -1 while no block is final.
async function blockNumbers(provider, rule) {
  const head = (await provider.getBlock("latest")).number;
  if (rule.confirmations !== null) return { head, final: head - rule.confirmations };
  const finalized = await provider.getBlock("finalized");
  return { head, final: finalized === null ? -1 : Math.min(finalized.number, head) };
}

// The wallet's nonce and tip as of one block, or null where it is not deployed yet.
async function walletAt(provider, walletAddress, blockNumber) {
  if (blockNumber < 0 || (await provider.getCode(walletAddress, blockNumber)) === "0x") return null;
  const wallet = new ethers.Contract(walletAddress, HASH_CHAIN_WALLET_ABI, provider);
  const [nonce, tip] = await Promise.all([
    wallet.nonce({ blockTag: blockNumber }),
    wallet.currentTip({ blockTag: blockNumber }),
  ]);
  return { blockNumber, nonce, tip };
}

/**
 * A signer that reads the wallet's nonce from the chain and signs for it only while every call
 * the wallet has run is final. Use it instead of the bare sign functions above.
 *
 * Signing for nonce k + 1 publishes the key that signed nonce k. Until the block holding call k
 * is final, a reorg can reopen nonce k, and whoever holds that key then spends from the wallet.
 * So one call at a time: sign, relay, `waitForFinality`, sign again. Put the steps of one
 * action in a single `signExecuteBatch`.
 *
 *   - `provider`: an ethers v6 Provider or an EIP-1193 provider, for a node you trust.
 *   - `chain`: must be bound to the provider's network (see `deriveChain`).
 *   - `chainOffset`: as for `signingIndex`.
 *   - `finality`: "finalized" (default) waits for the node's finalized block: two epochs, about
 *     12.8 minutes, on Ethereum. On a network without one, pass { confirmations: n } to treat a
 *     block as final once n blocks are on top of it.
 *
 * `ready()` resolves to { chainId, nonce, keyIndex } when signing is allowed and rejects with
 * `NotFinalError` when it is not. `signExecute`, `signExecuteBatch` and `signRotate` take the
 * arguments of their namesakes without `chain`, `chainId`, `walletAddress`, `nonce` and
 * `chainOffset`, and add the `nonce` they signed for to the result.
 */
export function finalitySigner({ chain, provider, walletAddress, chainOffset, finality }) {
  const rule = finalityRule(finality);
  const rpc = asProvider(provider);

  async function ready() {
    const { chainId } = await rpc.getNetwork();
    if (chain.chainId === undefined || networkId(chain.chainId) !== chainId) {
      throw new WrongNetworkError(
        `This chain is bound to ${chain.chainId === undefined ? "no network" : `chain id ${chain.chainId}`} ` +
          `and must not sign for chain id ${chainId}`
      );
    }

    const blocks = await blockNumbers(rpc, rule);
    const [latest, final] = await Promise.all([
      walletAt(rpc, walletAddress, blocks.head),
      walletAt(rpc, walletAddress, blocks.final),
    ]);
    if (latest === null) throw new Error(`No wallet at ${walletAddress} on chain id ${chainId}`);
    if (final === null) {
      throw new NotFinalError(`The deployment of ${walletAddress} is not final yet (final block ${blocks.final})`);
    }
    if (final.nonce !== latest.nonce) {
      throw new NotFinalError(
        `The call for nonce ${latest.nonce - 1n} is not final yet: the wallet nonce is ${latest.nonce} at ` +
          `block ${blocks.head} and ${final.nonce} at final block ${blocks.final}. Signing for nonce ` +
          `${latest.nonce} now would publish the key of that call.`
      );
    }

    // The wallet's own test: the signing key's address must hash to the key of the current tip.
    // A wrong chain, length or offset fails here, before a signature can publish the right key.
    const keyIndex = signingIndex(chain, final.nonce, chainOffset);
    const tip = deriveAddress(stepForward(getKeyAtIndex(chain, keyIndex)).nextPkHex);
    if (tip !== final.tip) {
      throw new Error(
        `Key ${keyIndex} of this chain does not lead to the wallet's tip ${final.tip} at nonce ` +
          `${final.nonce}. Wrong chain, length or chainOffset.`
      );
    }
    return { chainId, nonce: final.nonce, keyIndex };
  }

  const guarded = (sign) => async (request) => {
    const { chainId, nonce } = await ready();
    return { nonce, ...(await sign({ ...request, chain, chainId, walletAddress, nonce, chainOffset })) };
  };

  return {
    ready,
    signExecute: guarded(signExecute),
    signExecuteBatch: guarded(signExecuteBatch),
    signRotate: guarded(signRotate),
  };
}

/**
 * Resolves once the call the wallet ran for `nonce` is final, with the wallet's { nonce,
 * blockNumber } as of the final block. Checks every `pollMs` and rejects with `NotFinalError`
 * after `timeoutMs`: a call that was dropped or reorganised away never becomes final.
 * `provider` and `finality` are as for `finalitySigner`.
 */
export async function waitForFinality({
  provider,
  walletAddress,
  nonce,
  finality,
  pollMs = 12_000,
  timeoutMs = 30 * 60_000,
}) {
  const rule = finalityRule(finality);
  const rpc = asProvider(provider);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const final = await walletAt(rpc, walletAddress, (await blockNumbers(rpc, rule)).final);
    if (final !== null && final.nonce > BigInt(nonce)) {
      return { nonce: final.nonce, blockNumber: final.blockNumber };
    }
    const left = deadline - Date.now();
    if (left <= 0) throw new NotFinalError(`The call for nonce ${nonce} was not final after ${timeoutMs} ms`);
    await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, left)));
  }
}
