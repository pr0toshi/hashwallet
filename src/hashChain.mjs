// Off-chain key chain generator and EIP-712 signer for contracts/HashChainWallet.sol.
// ethers v6, on Node.js 22+ or in a browser.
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
//
// Anyone may relay a signature, and whoever does chooses the transaction's gas. `minGas` on an
// execute or a batch is the least gas the wallet must have left when it makes the calls. Set it
// when a target could survive running out of gas inside itself and settle for a worse result.
//
// A chain record holds private keys. `encryptChain` and `decryptChain` keep it under a password
// at rest, and `verifyChain` proves a record whole before a wallet is deployed or rotated onto it.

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
    { name: "minGas", type: "uint256" },
    { name: "nonce", type: "uint96" },
    { name: "deadline", type: "uint256" },
  ],
};

export const EXECUTE_BATCH_TYPES = {
  ExecuteBatch: [
    { name: "calls", type: "Call[]" },
    { name: "minGas", type: "uint256" },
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
  "function eip712Domain() view returns (bytes1 fields, string name, string version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] extensions)",
  "function supportsInterface(bytes4 interfaceId) pure returns (bool)",
  "function onERC721Received(address, address, uint256, bytes) pure returns (bytes4)",
  "function onERC1155Received(address, address, uint256, uint256, bytes) pure returns (bytes4)",
  "function onERC1155BatchReceived(address, address, uint256[], uint256[], bytes) pure returns (bytes4)",
  "function execute(address to, uint256 value, bytes data, uint256 minGas, uint256 deadline, uint8 v, bytes32 r, bytes32 s) returns (bytes result)",
  "function executeBatch((address to, uint256 value, bytes data)[] calls, uint256 minGas, uint256 deadline, uint8 v, bytes32 r, bytes32 s) returns (bytes[] results)",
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
  "error SelfCall()",
  "error InsufficientGas()",
  "error UnsupportedEcrecover()",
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

/** A chain record is malformed, or its keys do not lead to its tip. It must not be used. */
export class InvalidChainError extends Error {
  name = "InvalidChainError";
}

/** A call targets the wallet itself. The wallet rejects those, and for good reason. */
export class SelfCallError extends Error {
  name = "SelfCallError";
}

function positiveInteger(label, value) {
  if (!Number.isSafeInteger(value) || value < 1) throw new RangeError(`${label} must be a positive integer`);
  return value;
}

function bytes32(label, value) {
  if (!ethers.isHexString(value, 32)) throw new TypeError(`${label} must be 32 bytes of 0x-prefixed hex`);
  return value;
}

// A value as it should appear in an error message.
function shown(value) {
  if (typeof value === "string") return JSON.stringify(value);
  if (value === null || ["undefined", "bigint", "number", "boolean"].includes(typeof value)) return String(value);
  return Array.isArray(value) ? "an array" : `a value of type ${typeof value}`;
}

// A non-negative integer as a bigint, however it was written: a bigint, a safe-integer number, or
// a string of decimal digits or of 0x-prefixed hex. Nothing else is read. BigInt() alone takes
// "", " ", false and [] for zero, and a zero where a nonce or an offset was meant picks the
// wrong key.
function unsigned(label, value) {
  let parsed = -1n;
  if (typeof value === "bigint") parsed = value;
  else if (typeof value === "number" && Number.isSafeInteger(value)) parsed = BigInt(value);
  else if (typeof value === "string" && /^(?:[0-9]+|0x[0-9a-fA-F]+)$/.test(value)) parsed = BigInt(value);
  if (parsed < 0n) throw new TypeError(`${label} must be a non-negative integer, got ${shown(value)}`);
  return parsed;
}

// A network's chain id as a bigint in [1, 2^256 - 1], however it was written.
function networkId(chainId) {
  let id = 0n;
  try {
    id = unsigned("chainId", chainId);
  } catch {
    // Not an integer. Falls through to the range error.
  }
  if (id < 1n || id >= 2n ** 256n) throw new RangeError(`chainId must be a positive integer, got ${shown(chainId)}`);
  return id;
}

// A deadline is a Unix time in seconds. Date.now() is in milliseconds, and a deadline taken from
// it is tens of thousands of years away: a signature that in practice never expires, which
// anyone may relay on the day a call that fails now would succeed.
const DEADLINE_LIMIT = 2n ** 32n;

function signedDeadline(deadline) {
  const seconds = unsigned("deadline", deadline);
  if (seconds === 0n || seconds >= DEADLINE_LIMIT) {
    throw new RangeError(
      `deadline must be a Unix time in seconds, before the year 2106, got ${shown(deadline)}. ` +
        "Date.now() is in milliseconds."
    );
  }
  return seconds;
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

// A stored private key as a bigint in [1, N - 1].
function storedKey(label, value) {
  if (!ethers.isHexString(value, 32)) throw new InvalidChainError(`${label} is not a 32-byte private key`);
  const key = BigInt(value);
  if (key === 0n || key >= SECP256K1_N) throw new InvalidChainError(`${label} is not a private key in [1, N - 1]`);
  return key;
}

// The fields of a chain record, checked for type and range but not against each other.
function chainShape(chain) {
  if (chain === null || typeof chain !== "object") throw new InvalidChainError("chain must be a chain record");
  const { length, checkpointInterval, checkpoints, tipAddress, chainId, chainOffset } = chain;
  for (const [label, value] of Object.entries({ length, checkpointInterval })) {
    if (!Number.isSafeInteger(value) || value < 1) throw new InvalidChainError(`${label} must be a positive integer`);
  }
  if (!ethers.isAddress(tipAddress)) throw new InvalidChainError("tipAddress must be an address");
  if (checkpoints === null || typeof checkpoints !== "object") {
    throw new InvalidChainError("checkpoints must map key indices to private keys");
  }
  const wanted = Math.ceil(length / checkpointInterval);
  const found = Object.keys(checkpoints).length;
  if (found !== wanted) throw new InvalidChainError(`Expected ${wanted} checkpoints, found ${found}`);
  for (let i = 0; i < length; i += checkpointInterval) storedKey(`Checkpoint ${i}`, checkpoints[i]);
  if (chainId !== undefined) {
    try {
      networkId(chainId);
    } catch {
      throw new InvalidChainError(`chainId must be a positive integer, got ${shown(chainId)}`);
    }
  }
  if (chainOffset !== undefined) {
    try {
      unsigned("chainOffset", chainOffset);
    } catch {
      throw new InvalidChainError(`chainOffset must be a non-negative integer, got ${shown(chainOffset)}`);
    }
  }
  return chain;
}

// Walks a chain record from its seed, checking every checkpoint and the tip against it, and
// shows `visit` each key on the way: pk[0] up to pk[length], the key of the tip.
function walkChain(chain, visit = () => {}) {
  const { length, checkpointInterval, checkpoints, tipAddress } = chainShape(chain);
  let pk = ethers.toBeHex(storedKey("Checkpoint 0", checkpoints[0]), 32);
  for (let i = 0; i < length; i++) {
    if (i % checkpointInterval === 0 && BigInt(checkpoints[i]) !== BigInt(pk)) {
      throw new InvalidChainError(`Checkpoint ${i} does not follow from the seed`);
    }
    visit(pk);
    pk = stepForward(pk).nextPkHex;
  }
  visit(pk);
  if (deriveAddress(pk) !== ethers.getAddress(tipAddress)) {
    throw new InvalidChainError(`tipAddress ${tipAddress} is not the address this chain leads to`);
  }
  return chain;
}

/**
 * Walks `chain` from its seed and checks every checkpoint and the tip against it, as well as the
 * shape of the record. Returns the chain, or throws `InvalidChainError`.
 *
 * Run it on any chain that is about to hold funds: before deploying a wallet with its
 * `tipAddress`, before rotating onto it, and after restoring it from a backup. The wallet cannot
 * check its own tip, and one deployed with or rotated to an address its chain does not lead to
 * is locked for good.
 *
 * Takes `length` steps: a few seconds for 10,000 keys.
 */
export function verifyChain(chain) {
  return walkChain(chain);
}

/**
 * Index of the key that signs for wallet `nonce`. `chainOffset` is the wallet nonce at which
 * this chain took over: 0 for the chain the wallet was deployed with, and the nonce right after
 * the rotateTip that installed it for any later one.
 *
 * `chainOffset` defaults to the one the chain record carries, and to 0 without one. An offset
 * that disagrees with the record's is refused: a signature made with the wrong key does nothing
 * on-chain, and publishes the key that should have signed.
 */
export function signingIndex(chain, nonce, chainOffset) {
  const recorded =
    chain?.chainOffset === undefined ? undefined : unsigned("The chain's chainOffset", chain.chainOffset);
  const given = chainOffset === undefined ? undefined : unsigned("chainOffset", chainOffset);
  if (recorded !== undefined && given !== undefined && recorded !== given) {
    throw new RangeError(`chainOffset ${given} is not the offset ${recorded} that the chain record carries`);
  }
  const offset = given ?? recorded ?? 0n;
  const spent = unsigned("nonce", nonce) - offset;
  if (spent < 0n) {
    throw new RangeError(`Nonce ${nonce} is before this chain's offset ${offset}`);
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

// The wallet rejects calls to itself. Every function that changes it takes a chain signature,
// and one of those inside another call would publish that call's key before the call has run.
function notTheWallet(to, walletAddress) {
  if (ethers.getAddress(to) === ethers.getAddress(walletAddress)) {
    throw new SelfCallError(
      "The wallet cannot call itself. A rotation takes a signature of its own: use signRotate " +
        "once this call is final."
    );
  }
}

// The one place a chain key meets a message, so the one place everything is checked: every
// signature publishes its signer's address, whether or not the wallet accepts it. A bound chain
// signs for its own network only.
function signTyped(chain, keyIndex, chainId, walletAddress, types, message) {
  chainShape(chain);
  const network = networkId(chainId);
  if (chain.chainId !== undefined && networkId(chain.chainId) !== network) {
    throw new WrongNetworkError(
      `This chain is bound to chain id ${chain.chainId} and must not sign for chain id ${chainId}`
    );
  }
  signedDeadline(message.deadline);
  // Given in full: ethers leaves a missing field out of the domain, and signs for no wallet.
  const domain = {
    name: DOMAIN_NAME,
    version: DOMAIN_VERSION,
    chainId: network,
    verifyingContract: ethers.getAddress(walletAddress),
  };
  const key = new ethers.SigningKey(getKeyAtIndex(chain, keyIndex));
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
 *
 * Refuses a call to the wallet itself with `SelfCallError`, as the wallet does.
 *
 * `minGas` is the least gas the wallet must have left when it makes the call: with less, the
 * transaction reverts and the signature stays unspent. It is 0, no floor, by default. The call
 * itself gets at most 63/64 of what is left, so allow for that, and for the same again at every
 * call the target makes in turn. Pass the same `minGas` to `execute`.
 */
export async function signExecute({
  chain,
  chainId,
  walletAddress,
  to,
  value = 0n,
  data = "0x",
  minGas = 0n,
  nonce,
  deadline,
  chainOffset,
  allowFinalKey = false,
}) {
  notTheWallet(to, walletAddress);
  const keyIndex = spendingIndex(chain, nonce, chainOffset, allowFinalKey);
  const message = { to, value, data, minGas, nonce, deadline };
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
 *
 * `minGas` is as for `signExecute`, for all the calls together: the least gas the wallet must
 * have left when it makes the first of them.
 */
export async function signExecuteBatch({
  chain,
  chainId,
  walletAddress,
  calls,
  minGas = 0n,
  nonce,
  deadline,
  chainOffset,
  allowFinalKey = false,
}) {
  if (!Array.isArray(calls) || calls.length === 0) {
    throw new RangeError("calls must be an array of at least one { to, value, data }");
  }
  for (const call of calls) notTheWallet(call?.to, walletAddress);
  const keyIndex = spendingIndex(chain, nonce, chainOffset, allowFinalKey);
  const message = {
    calls: calls.map(({ to, value = 0n, data = "0x" }) => ({ to, value, data })),
    minGas,
    nonce,
    deadline,
  };
  const signed = signTyped(chain, keyIndex, chainId, walletAddress, EXECUTE_BATCH_TYPES, message);
  return { keyIndex, calls: message.calls, ...signed };
}

/**
 * Signs a `rotateTip` call that moves the wallet onto a fresh chain. Meant for the old chain's
 * last key, pk[0], and valid with any key before it.
 *
 * Pass the chain itself as `newChain`. It is verified end to end first (`verifyChain`), must not
 * be bound to another network, and must share no key with the chain being left: the wallet
 * cannot check its new tip, a rotation to an address no chain leads to locks it for good, and
 * one onto keys the old chain has published hands it to anyone. Both chains are walked for this,
 * which takes several seconds for chains of 10,000 keys. `newTip` alone is accepted for a chain
 * that is held, and has been verified, somewhere else.
 *
 * Returns the signature, the `newTip` it covers and `nextChainOffset`, the offset to sign with
 * on the new chain from then on. With `newChain` it also returns `nextChain`: the new chain
 * record carrying that offset, ready to be stored in place of the old one.
 */
export async function signRotate({ chain, chainId, walletAddress, newChain, newTip, nonce, deadline, chainOffset }) {
  const keyIndex = signingIndex(chain, nonce, chainOffset);
  const nextChainOffset = unsigned("nonce", nonce) + 1n;

  let nextChain;
  if (newChain !== undefined) {
    // Two chains that share one key share every key above it, and once the old chain's last key
    // has signed, every other key of the old chain is public. So neither seed may be a key of
    // the other chain.
    const oldSeed = storedKey("Checkpoint 0", chainShape(chain).checkpoints[0]);
    walkChain(newChain, (pk) => {
      if (BigInt(pk) === oldSeed) {
        throw new InvalidChainError(
          "The new chain holds the seed of the chain being left. Derive it with a fresh salt."
        );
      }
    });
    if (newChain.chainId !== undefined && networkId(newChain.chainId) !== networkId(chainId)) {
      throw new WrongNetworkError(
        `The new chain is bound to chain id ${newChain.chainId} and must not take over a wallet on chain id ${chainId}`
      );
    }
    if (newTip !== undefined && ethers.getAddress(newTip) !== ethers.getAddress(newChain.tipAddress)) {
      throw new InvalidChainError(`newTip ${newTip} is not the tip of newChain`);
    }
    const newSeed = BigInt(newChain.checkpoints[0]);
    walkChain(chain, (pk) => {
      if (BigInt(pk) === newSeed) {
        throw new InvalidChainError(
          "The new chain starts from a key of the chain being left. Derive it with a fresh salt."
        );
      }
    });
    newTip = newChain.tipAddress;
    nextChain = { ...newChain, chainOffset: nextChainOffset.toString() };
  }
  if (newTip === undefined)
    throw new TypeError("signRotate needs newChain, or the newTip of a chain verified elsewhere");
  newTip = ethers.getAddress(newTip);
  if (newTip === ethers.ZeroAddress) throw new InvalidChainError("newTip must not be the zero address");

  const message = { newTip, nonce, deadline };
  const signed = signTyped(chain, keyIndex, chainId, walletAddress, ROTATE_TYPES, message);
  return { keyIndex, ...signed, newTip, nextChainOffset, ...(nextChain && { nextChain }) };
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
 * `chainOffset`, and add the `nonce` they signed for to the result. `signRotate` takes a
 * `newChain` only if it is bound to this network too.
 *
 * After a rotation this signer no longer matches the wallet. Make a new one from the
 * `nextChain` that `signRotate` returned.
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
    signRotate: guarded((request) => {
      // The chain being left is bound to this network. The chain taking over must be too.
      if (request.newChain !== undefined && request.newChain?.chainId === undefined) {
        throw new WrongNetworkError(
          `The new chain is bound to no network and must not take over a wallet on chain id ${request.chainId}`
        );
      }
      return signRotate(request);
    }),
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
  // Checked before the first request: a timeout that is not a number never comes.
  const awaited = unsigned("nonce", nonce);
  if (typeof pollMs !== "number" || !Number.isFinite(pollMs) || pollMs < 1) {
    throw new RangeError(`pollMs must be a number of milliseconds, 1 or more, got ${shown(pollMs)}`);
  }
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs < 0) {
    throw new RangeError(`timeoutMs must be a number of milliseconds, 0 or more, got ${shown(timeoutMs)}`);
  }
  const rule = finalityRule(finality);
  const rpc = asProvider(provider);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const final = await walletAt(rpc, walletAddress, (await blockNumbers(rpc, rule)).final);
    if (final !== null && final.nonce > awaited) {
      return { nonce: final.nonce, blockNumber: final.blockNumber };
    }
    const left = deadline - Date.now();
    if (left <= 0) throw new NotFinalError(`The call for nonce ${nonce} was not final after ${timeoutMs} ms`);
    await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, left)));
  }
}

const KEYSTORE_TYPE = "hashwallet-chain";
const KEYSTORE_VERSION = 1;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MIN_N = 2 ** 14;
// The most the scrypt implementation will run at r = 8: a gibibyte of memory.
const SCRYPT_MAX_N = 2 ** 20;

function webCrypto() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("encryptChain and decryptChain need WebCrypto: Node.js 22+, or a browser on a secure origin");
  }
  return subtle;
}

function scryptCost(label, value) {
  const valid = Number.isSafeInteger(value) && value >= SCRYPT_MIN_N && value <= SCRYPT_MAX_N;
  if (!valid || (value & (value - 1)) !== 0) {
    throw new RangeError(`${label} must be a power of two from ${SCRYPT_MIN_N} to ${SCRYPT_MAX_N}`);
  }
  return value;
}

// The AES-256-GCM key a password stretches to. NFKC, so the same password typed on another
// keyboard gives the same key.
async function keystoreKey(password, salt, cost, usage) {
  if (typeof password !== "string" || password.length === 0) throw new TypeError("password must be a non-empty string");
  const stretched = await ethers.scrypt(
    ethers.toUtf8Bytes(password.normalize("NFKC")),
    salt,
    cost,
    SCRYPT_R,
    SCRYPT_P,
    32
  );
  return webCrypto().importKey("raw", ethers.getBytes(stretched), "AES-GCM", false, [usage]);
}

// The public fields of a keystore. They are authenticated with the ciphertext: changing one
// makes the keystore fail to decrypt.
function keystoreHeader({ tipAddress, chainId, length }) {
  return {
    type: KEYSTORE_TYPE,
    version: KEYSTORE_VERSION,
    tipAddress: ethers.getAddress(tipAddress),
    chainId: chainId === undefined ? null : networkId(chainId).toString(),
    length,
  };
}

function headerBytes(header) {
  const { type, version, tipAddress, chainId, length } = header;
  return ethers.toUtf8Bytes(JSON.stringify([type, version, tipAddress, chainId, length]));
}

// Whether two chain records, both of a valid shape, hold the same chain.
function sameChain(a, b) {
  const id = (chain) => (chain.chainId === undefined ? null : networkId(chain.chainId));
  const offset = (chain) => (chain.chainOffset === undefined ? null : unsigned("chainOffset", chain.chainOffset));
  if (a.length !== b.length || a.checkpointInterval !== b.checkpointInterval) return false;
  if (ethers.getAddress(a.tipAddress) !== ethers.getAddress(b.tipAddress)) return false;
  if (id(a) !== id(b) || offset(a) !== offset(b)) return false;
  for (let i = 0; i < a.length; i += a.checkpointInterval) {
    if (BigInt(a.checkpoints[i]) !== BigInt(b.checkpoints[i])) return false;
  }
  return true;
}

// A chain record as the JSON text a keystore holds, checked in the form it will be read back
// in. Checking the object alone is not enough: a record with a toJSON of its own, with getters,
// or with a bigint in it passes as an object and is stored as something else, or not at all.
function storedText(chain) {
  chainShape(chain);
  let stored;
  let text;
  try {
    text = JSON.stringify(chain);
    stored = chainShape(JSON.parse(text));
  } catch (error) {
    throw new InvalidChainError(`The chain record cannot be stored as JSON: ${error.message}`);
  }
  if (!sameChain(stored, chain)) {
    throw new InvalidChainError("The chain record cannot be stored as JSON: it reads back as a different chain");
  }
  return text;
}

/**
 * Encrypts a chain record under `password`: scrypt, then AES-256-GCM. Returns a plain object
 * to store as JSON. Nothing in it but the ciphertext is secret: `tipAddress`, `chainId` and
 * `length` are in the clear, so a keystore can be matched to its wallet without the password.
 *
 * The record must be plain JSON, and is refused with `InvalidChainError` if it would not read
 * back as the same chain.
 *
 * The password is all that protects the keys, and it is tried offline by whoever holds the
 * file. `scryptN` sets the cost of each try: a power of two from 2^14 to 2^20, 131072 (2^17) by
 * default, which takes about a second.
 */
export async function encryptChain(chain, password, { scryptN = 2 ** 17 } = {}) {
  const text = storedText(chain);
  const cost = scryptCost("scryptN", scryptN);
  const header = keystoreHeader(chain);
  const salt = ethers.randomBytes(32);
  const iv = ethers.randomBytes(12);
  const key = await keystoreKey(password, salt, cost, "encrypt");
  const ciphertext = await webCrypto().encrypt(
    { name: "AES-GCM", iv, additionalData: headerBytes(header) },
    key,
    ethers.toUtf8Bytes(text)
  );
  return {
    ...header,
    kdf: { name: "scrypt", N: cost, r: SCRYPT_R, p: SCRYPT_P, salt: ethers.hexlify(salt) },
    cipher: { name: "aes-256-gcm", iv: ethers.hexlify(iv), ciphertext: ethers.hexlify(new Uint8Array(ciphertext)) },
  };
}

/**
 * Decrypts a keystore made by `encryptChain`, given as the object or as its JSON text, and
 * returns the chain record. Rejects when the password is wrong or any part of the keystore has
 * been changed, its public fields included.
 *
 * The record's shape is checked. Its keys are not walked: use `verifyChain` for that.
 */
export async function decryptChain(keystore, password) {
  const stored = typeof keystore === "string" ? JSON.parse(keystore) : keystore;
  if (stored?.type !== KEYSTORE_TYPE) throw new TypeError("Not a hashwallet chain keystore");
  if (stored.version !== KEYSTORE_VERSION) throw new TypeError(`Unsupported keystore version ${stored.version}`);
  const { kdf, cipher } = stored;
  if (kdf?.name !== "scrypt" || kdf.r !== SCRYPT_R || kdf.p !== SCRYPT_P || !ethers.isHexString(kdf.salt, 32)) {
    throw new TypeError("Unsupported keystore key derivation");
  }
  const cost = scryptCost("The keystore's scrypt N", kdf.N);
  if (cipher?.name !== "aes-256-gcm" || !ethers.isHexString(cipher.iv, 12) || !ethers.isHexString(cipher.ciphertext)) {
    throw new TypeError("Unsupported keystore cipher");
  }

  const key = await keystoreKey(password, ethers.getBytes(kdf.salt), cost, "decrypt");
  let plaintext;
  try {
    plaintext = await webCrypto().decrypt(
      { name: "AES-GCM", iv: ethers.getBytes(cipher.iv), additionalData: headerBytes(stored) },
      key,
      ethers.getBytes(cipher.ciphertext)
    );
  } catch {
    throw new Error("Wrong password, or the keystore has been altered");
  }

  const chain = chainShape(JSON.parse(ethers.toUtf8String(new Uint8Array(plaintext))));
  const header = keystoreHeader(chain);
  for (const field of ["tipAddress", "chainId", "length"]) {
    if (header[field] !== stored[field])
      throw new InvalidChainError(`The keystore's ${field} is not that of the chain inside it`);
  }
  return chain;
}
