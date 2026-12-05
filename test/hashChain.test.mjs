import { test } from "node:test";
import assert from "node:assert/strict";
import { ethers } from "ethers";
import {
  SECP256K1_N,
  DOMAIN_NAME,
  DOMAIN_VERSION,
  EXECUTE_TYPES,
  ROTATE_TYPES,
  HASH_CHAIN_WALLET_ABI,
  WrongNetworkError,
  deriveAddress,
  chainFromSeed,
  generateChain,
  generateMasterSeed,
  deriveChainSeed,
  deriveChain,
  getKeyAtIndex,
  signExecute,
  signExecuteBatch,
  signRotate,
} from "../hashChain.mjs";

const WALLET = "0x00000000000000000000000000000000000000aa";
const RECIPIENT = "0x00000000000000000000000000000000000000bb";
const HALF_N = SECP256K1_N >> 1n;

// keccak256 over three 32-byte words (master seed, chain id, salt), computed with ethers v5.
const MASTER = "0x" + "11".repeat(32);
const SALT = "0x" + "22".repeat(32);
const SEED_CHAIN_1 = "0xb640eb9093769a484fecbdb9643bed7d2e3650408e381ad593b23dfb00fc5639";
const SEED_CHAIN_10 = "0xfbdbfa0d839106a3577985175f76ef9d0de72552092968414c09183f5219e12b";
const SEED_CHAIN_1_SALT_23 = "0x9c7b04d72a58c3b148afeeeffd875bea4ad067da5efaa70358758a61bdb6070b";

// The chain rule, written without the SDK: keccak256 over the 20 address bytes, reduced mod N.
function nextKey(address) {
  return ethers.toBeHex(BigInt(ethers.keccak256(ethers.getBytes(address))) % SECP256K1_N, 32);
}

function walk(seedHex, length) {
  const keys = [seedHex];
  for (let i = 0; i < length; i++) keys.push(nextKey(new ethers.Wallet(keys[i]).address));
  return keys; // keys[i] is pk[i], up to and including the tip key pk[length]
}

function domain(chainId = 1n) {
  return { name: DOMAIN_NAME, version: DOMAIN_VERSION, chainId, verifyingContract: WALLET };
}

// The digest HashChainWallet.executeBatch recovers the signer from, built field by field.
function batchDigest(chainId, calls, nonce, deadline) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const callType = ethers.id("Call(address to,uint256 value,bytes data)");
  const batchType = ethers.id(
    "ExecuteBatch(Call[] calls,uint96 nonce,uint256 deadline)Call(address to,uint256 value,bytes data)"
  );
  const callHashes = calls.map((call) =>
    ethers.keccak256(
      coder.encode(
        ["bytes32", "address", "uint256", "bytes32"],
        [callType, call.to, call.value, ethers.keccak256(call.data)]
      )
    )
  );
  const structHash = ethers.keccak256(
    coder.encode(
      ["bytes32", "bytes32", "uint96", "uint256"],
      [batchType, ethers.keccak256(ethers.concat(callHashes)), nonce, deadline]
    )
  );
  const domainSeparator = ethers.keccak256(
    coder.encode(
      ["bytes32", "bytes32", "bytes32", "uint256", "address"],
      [
        ethers.id("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
        ethers.id("HashChainWallet"),
        ethers.id("1"),
        chainId,
        WALLET,
      ]
    )
  );
  return ethers.keccak256(ethers.concat(["0x1901", domainSeparator, structHash]));
}

test("builds the chain forward from the seed", () => {
  const seed = ethers.toBeHex(1n, 32);
  const keys = walk(seed, 7);
  const chain = chainFromSeed(seed, 7, 3);

  assert.deepEqual(Object.keys(chain).sort(), ["checkpointInterval", "checkpoints", "length", "tipAddress"]);
  assert.equal(new ethers.Wallet(seed).address, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
  assert.deepEqual(chain.checkpoints, { 0: keys[0], 3: keys[3], 6: keys[6] });
  assert.equal(chain.tipAddress, new ethers.Wallet(keys[7]).address);
  for (let i = 0; i < 7; i++) assert.equal(getKeyAtIndex(chain, i), keys[i]);
});

test("every address hashes to the key of the address above it", () => {
  const chain = generateChain(12, 5);
  for (let i = 1; i < chain.length; i++) {
    const below = deriveAddress(getKeyAtIndex(chain, i - 1));
    assert.equal(nextKey(below), getKeyAtIndex(chain, i));
  }
  const last = deriveAddress(getKeyAtIndex(chain, chain.length - 1));
  assert.equal(deriveAddress(nextKey(last)), chain.tipAddress);
});

test("generates a fresh seed in range each time, with a checkpoint per interval", () => {
  const a = generateChain(10, 4);
  const b = generateChain(10, 4);
  assert.notEqual(a.checkpoints[0], b.checkpoints[0]);
  assert.notEqual(a.tipAddress, b.tipAddress);
  assert.deepEqual(Object.keys(a.checkpoints), ["0", "4", "8"]);
  for (const pk of Object.values(a.checkpoints)) {
    assert.match(pk, /^0x[0-9a-f]{64}$/);
    assert.ok(BigInt(pk) >= 1n && BigInt(pk) < SECP256K1_N);
  }
  assert.throws(() => generateChain(0), RangeError);
  assert.throws(() => generateChain(10, 0), RangeError);
  assert.throws(() => chainFromSeed(0n, 4), RangeError);
  assert.throws(() => chainFromSeed(SECP256K1_N, 4), RangeError);
});

test("getKeyAtIndex rejects indices outside the chain", () => {
  const chain = generateChain(6, 4);
  for (const index of [-1, 6, 7, 1.5, NaN, "2"]) {
    assert.throws(() => getKeyAtIndex(chain, index), RangeError);
  }
});

test("a chain survives a JSON round trip", () => {
  const chain = generateChain(9, 4);
  const restored = JSON.parse(JSON.stringify(chain));
  for (let i = 0; i < chain.length; i++) assert.equal(getKeyAtIndex(restored, i), getKeyAtIndex(chain, i));
});

test("signExecute signs with the key the nonce selects", async () => {
  const chain = generateChain(8, 3);
  const message = { to: RECIPIENT, value: 5n, data: "0x1234", nonce: 2n, deadline: 1_900_000_000n };
  const sig = await signExecute({ chain, chainId: 1n, walletAddress: WALLET, ...message });

  assert.deepEqual(Object.keys(sig), ["keyIndex", "signerAddress", "v", "r", "s"]);
  assert.equal(sig.keyIndex, 5);
  assert.equal(sig.signerAddress, deriveAddress(getKeyAtIndex(chain, 5)));
  assert.ok(sig.v === 27 || sig.v === 28);
  assert.ok(BigInt(sig.s) <= HALF_N);
  assert.equal(ethers.verifyTypedData(domain(), EXECUTE_TYPES, message, sig), sig.signerAddress);

  // The signature is bound to the chain id and to every field of the call.
  assert.notEqual(ethers.verifyTypedData(domain(5n), EXECUTE_TYPES, message, sig), sig.signerAddress);
  assert.notEqual(ethers.verifyTypedData(domain(), EXECUTE_TYPES, { ...message, value: 6n }, sig), sig.signerAddress);
});

test("signExecute defaults to no value and no data", async () => {
  const chain = generateChain(4, 2);
  const sig = await signExecute({ chain, chainId: 1n, walletAddress: WALLET, to: RECIPIENT, nonce: 0n, deadline: 9n });
  const message = { to: RECIPIENT, value: 0n, data: "0x", nonce: 0n, deadline: 9n };
  assert.equal(ethers.verifyTypedData(domain(), EXECUTE_TYPES, message, sig), sig.signerAddress);
});

test("signExecuteBatch signs all the calls with the one key the nonce selects", async () => {
  const seed = ethers.toBeHex(1n, 32);
  const keys = walk(seed, 8);
  const chain = chainFromSeed(seed, 8, 3);
  const calls = [
    { to: RECIPIENT, value: 5n, data: "0x1234" },
    { to: WALLET, value: 0n, data: "0x" },
    { to: RECIPIENT, value: 2n ** 200n, data: "0xdeadbeef" },
  ];
  const sig = await signExecuteBatch({
    chain,
    chainId: 1n,
    walletAddress: WALLET,
    calls,
    nonce: 2n,
    deadline: 1_900_000_000n,
  });

  assert.deepEqual(Object.keys(sig), ["keyIndex", "calls", "signerAddress", "v", "r", "s"]);
  assert.equal(sig.keyIndex, 5);
  assert.equal(sig.signerAddress, new ethers.Wallet(keys[5]).address);
  assert.deepEqual(sig.calls, calls);
  assert.ok(sig.v === 27 || sig.v === 28);
  assert.ok(BigInt(sig.s) <= HALF_N);
  assert.equal(ethers.recoverAddress(batchDigest(1n, calls, 2n, 1_900_000_000n), sig), sig.signerAddress);

  // Bound to the chain id, the nonce, and the order of the calls.
  const reordered = [calls[1], calls[0], calls[2]];
  assert.notEqual(ethers.recoverAddress(batchDigest(5n, calls, 2n, 1_900_000_000n), sig), sig.signerAddress);
  assert.notEqual(ethers.recoverAddress(batchDigest(1n, calls, 3n, 1_900_000_000n), sig), sig.signerAddress);
  assert.notEqual(ethers.recoverAddress(batchDigest(1n, reordered, 2n, 1_900_000_000n), sig), sig.signerAddress);
});

test("signExecuteBatch fills in no value and no data, and returns the calls it signed", async () => {
  const chain = generateChain(4, 2);
  const sig = await signExecuteBatch({
    chain,
    chainId: 1n,
    walletAddress: WALLET,
    calls: [{ to: RECIPIENT }, { to: WALLET, value: 3n }],
    nonce: 0n,
    deadline: 9n,
  });
  const signed = [
    { to: RECIPIENT, value: 0n, data: "0x" },
    { to: WALLET, value: 3n, data: "0x" },
  ];
  assert.deepEqual(sig.calls, signed);
  assert.equal(ethers.recoverAddress(batchDigest(1n, signed, 0n, 9n), sig), sig.signerAddress);
});

test("signExecuteBatch refuses an empty batch, and the last key unless asked", async () => {
  const chain = generateChain(3, 2);
  const batch = { chain, chainId: 1n, walletAddress: WALLET, calls: [{ to: RECIPIENT }], deadline: 9n };
  await assert.rejects(signExecuteBatch({ ...batch, calls: [], nonce: 0n }), RangeError);
  await assert.rejects(signExecuteBatch({ ...batch, calls: undefined, nonce: 0n }), RangeError);

  await assert.rejects(signExecuteBatch({ ...batch, nonce: 2n }), /last key/);
  assert.equal((await signExecuteBatch({ ...batch, nonce: 2n, allowFinalKey: true })).keyIndex, 0);
  await assert.rejects(signExecuteBatch({ ...batch, nonce: 3n }), RangeError);
});

test("the last key signs a rotation, and an execute only when asked", async () => {
  const chain = generateChain(3, 2);
  const call = { chain, chainId: 1n, walletAddress: WALLET, to: RECIPIENT, nonce: 2n, deadline: 9n };
  await assert.rejects(signExecute(call), /last key/);
  assert.equal((await signExecute({ ...call, allowFinalKey: true })).keyIndex, 0);

  const newTip = generateChain(3, 2).tipAddress;
  const rotation = await signRotate({ chain, chainId: 1n, walletAddress: WALLET, newTip, nonce: 2n, deadline: 9n });
  assert.equal(rotation.keyIndex, 0);
  assert.equal(rotation.nextChainOffset, 3n);
  assert.equal(rotation.signerAddress, deriveAddress(chain.checkpoints[0]));
  const message = { newTip, nonce: 2n, deadline: 9n };
  assert.equal(ethers.verifyTypedData(domain(), ROTATE_TYPES, message, rotation), rotation.signerAddress);
});

test("signing follows the chain offset after a rotation", async () => {
  const chain = generateChain(5, 2);
  const call = { chain, chainId: 1n, walletAddress: WALLET, to: RECIPIENT, deadline: 9n };
  assert.equal((await signExecute({ ...call, nonce: 40n, chainOffset: 40n })).keyIndex, 4);
  assert.equal((await signExecute({ ...call, nonce: 43n, chainOffset: 40n })).keyIndex, 1);
  // The offset can also live on the stored chain record.
  assert.equal((await signExecute({ ...call, chain: { ...chain, chainOffset: 40 }, nonce: 41n })).keyIndex, 3);

  await assert.rejects(signExecute({ ...call, nonce: 39n, chainOffset: 40n }), RangeError);
  await assert.rejects(signExecute({ ...call, nonce: 45n, chainOffset: 40n }), RangeError);
  await assert.rejects(signExecute({ ...call, nonce: 5n }), RangeError);
});

test("deriveChainSeed is keccak256(masterSeed, chainId, salt): a different seed per network", () => {
  assert.equal(deriveChainSeed({ masterSeed: MASTER, chainId: 1n, salt: SALT }), SEED_CHAIN_1);
  assert.equal(deriveChainSeed({ masterSeed: MASTER, chainId: 10n, salt: SALT }), SEED_CHAIN_10);
  assert.equal(
    deriveChainSeed({ masterSeed: MASTER, chainId: 1n, salt: "0x" + "23".repeat(32) }),
    SEED_CHAIN_1_SALT_23
  );
  // The chain id is a number however it is written.
  assert.equal(deriveChainSeed({ masterSeed: MASTER, chainId: 1, salt: SALT }), SEED_CHAIN_1);
  assert.equal(deriveChainSeed({ masterSeed: MASTER, chainId: "10", salt: SALT }), SEED_CHAIN_10);
  assert.equal(deriveChainSeed({ masterSeed: MASTER, chainId: "0xa", salt: SALT }), SEED_CHAIN_10);
});

test("deriveChainSeed rejects a master seed, salt or chain id that is not what it should be", () => {
  const good = { masterSeed: MASTER, chainId: 1n, salt: SALT };
  const badSeeds = [undefined, "0x1234", "11".repeat(32), "0x" + "11".repeat(31), "0x" + "11".repeat(33)];
  for (const masterSeed of [...badSeeds, "0x" + "00".repeat(32)]) {
    assert.throws(() => deriveChainSeed({ ...good, masterSeed }), TypeError);
  }
  for (const salt of [undefined, "0x", "treasury", "0x" + "22".repeat(31)]) {
    assert.throws(() => deriveChainSeed({ ...good, salt }), TypeError);
  }
  for (const chainId of [undefined, null, 0, 0n, -1, 1.5, 2n ** 256n, "mainnet"]) {
    assert.throws(() => deriveChainSeed({ ...good, chainId }), RangeError);
  }
});

test("generateMasterSeed returns 32 fresh random bytes", () => {
  const a = generateMasterSeed();
  const b = generateMasterSeed();
  assert.match(a, /^0x[0-9a-f]{64}$/);
  assert.notEqual(a, b);
  assert.match(deriveChainSeed({ masterSeed: a, chainId: 1n, salt: SALT }), /^0x[0-9a-f]{64}$/);
});

test("deriveChain builds a separate chain per network from one master seed", () => {
  const sized = { length: 8, checkpointInterval: 3 };
  const mainnet = deriveChain({ masterSeed: MASTER, chainId: 1n, salt: SALT, ...sized });
  const optimism = deriveChain({ masterSeed: MASTER, chainId: 10n, salt: SALT, ...sized });

  const keys = walk(SEED_CHAIN_1, 8);
  assert.deepEqual(mainnet, {
    chainId: "1",
    length: 8,
    checkpointInterval: 3,
    tipAddress: new ethers.Wallet(keys[8]).address,
    checkpoints: { 0: keys[0], 3: keys[3], 6: keys[6] },
  });
  assert.equal(optimism.chainId, "10");
  assert.equal(optimism.checkpoints[0], SEED_CHAIN_10);

  // Nothing one network publishes is a key on the other.
  const keysOf = (chain) => Array.from({ length: chain.length }, (_, i) => getKeyAtIndex(chain, i));
  const onOptimism = new Set(keysOf(optimism));
  assert.deepEqual(keysOf(mainnet).filter((pk) => onOptimism.has(pk)), []);
  assert.notEqual(mainnet.tipAddress, optimism.tipAddress);

  // Same inputs, same chain: the master seed, chain id and salt are the whole backup.
  assert.deepEqual(deriveChain({ masterSeed: MASTER, chainId: 1, salt: SALT, ...sized }), mainnet);
  // A second wallet on the same network takes its own salt.
  const second = deriveChain({ masterSeed: MASTER, chainId: 1n, salt: "0x" + "23".repeat(32), ...sized });
  assert.equal(second.checkpoints[0], SEED_CHAIN_1_SALT_23);
  assert.notEqual(second.tipAddress, mainnet.tipAddress);
});

test("a chain bound to a network signs for that network and no other", async () => {
  const chain = deriveChain({ masterSeed: MASTER, chainId: 1n, salt: SALT, length: 4, checkpointInterval: 2 });
  const common = { chain, walletAddress: WALLET, nonce: 0n, deadline: 9n };
  const execute = { ...common, to: RECIPIENT };
  const batch = { ...common, calls: [{ to: RECIPIENT }] };
  const rotate = { ...common, newTip: RECIPIENT };

  await assert.rejects(signExecute({ ...execute, chainId: 10n }), WrongNetworkError);
  await assert.rejects(signExecuteBatch({ ...batch, chainId: 10n }), WrongNetworkError);
  await assert.rejects(signRotate({ ...rotate, chainId: 10n }), WrongNetworkError);

  for (const chainId of [1n, 1, "1"]) {
    assert.equal((await signExecute({ ...execute, chainId })).keyIndex, 3);
  }
  assert.equal((await signExecuteBatch({ ...batch, chainId: 1n })).keyIndex, 3);
  assert.equal((await signRotate({ ...rotate, chainId: 1n })).keyIndex, 3);

  // The binding is part of the stored record.
  const restored = JSON.parse(JSON.stringify(chain));
  await assert.rejects(signExecute({ ...execute, chain: restored, chainId: 10n }), WrongNetworkError);
  assert.equal((await signExecute({ ...execute, chain: restored, chainId: 1n })).keyIndex, 3);
});

test("generateChain and chainFromSeed bind the chain to a network when given one", async () => {
  const call = { walletAddress: WALLET, to: RECIPIENT, nonce: 0n, deadline: 9n };
  for (const bound of [generateChain(4, 2, 137n), chainFromSeed(SEED_CHAIN_1, 4, 2, 137)]) {
    assert.equal(bound.chainId, "137");
    await assert.rejects(signExecute({ ...call, chain: bound, chainId: 1n }), WrongNetworkError);
    assert.equal((await signExecute({ ...call, chain: bound, chainId: 137n })).keyIndex, 3);
  }
  assert.equal("chainId" in generateChain(4, 2), false);
  assert.throws(() => generateChain(4, 2, 0n), RangeError);
  assert.throws(() => chainFromSeed(SEED_CHAIN_1, 4, 2, -5), RangeError);
});

test("the default chain is 10,000 keys with a checkpoint every 1,000", () => {
  const chain = generateChain();
  assert.equal(chain.length, 10_000);
  assert.equal(chain.checkpointInterval, 1_000);
  assert.deepEqual(
    Object.keys(chain.checkpoints).map(Number),
    [0, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000]
  );
  const last = deriveAddress(getKeyAtIndex(chain, 9_999));
  assert.equal(deriveAddress(nextKey(last)), chain.tipAddress);

  const derived = deriveChain({ masterSeed: MASTER, chainId: 1n, salt: SALT });
  assert.equal(derived.length, 10_000);
  assert.equal(Object.keys(derived.checkpoints).length, 10);
});

test("the exported ABI encodes an executeBatch call from what signExecuteBatch returns", async () => {
  const wallet = new ethers.Interface(HASH_CHAIN_WALLET_ABI);
  const chain = generateChain(4, 2);
  const calls = [{ to: RECIPIENT, value: 7n, data: "0xabcd" }, { to: WALLET }];
  const sig = await signExecuteBatch({ chain, chainId: 1n, walletAddress: WALLET, calls, nonce: 0n, deadline: 9n });

  const data = wallet.encodeFunctionData("executeBatch", [sig.calls, 9n, sig.v, sig.r, sig.s]);
  assert.equal(
    data.slice(0, 10),
    ethers.id("executeBatch((address,uint256,bytes)[],uint256,uint8,bytes32,bytes32)").slice(0, 10)
  );
  const [decoded] = wallet.decodeFunctionData("executeBatch", data);
  assert.deepEqual(
    decoded.map((call) => [call.to.toLowerCase(), call.value, call.data]),
    [
      [RECIPIENT, 7n, "0xabcd"],
      [WALLET, 0n, "0x"],
    ]
  );
  assert.equal(
    wallet.getError("BatchCallFailed").selector,
    ethers.id("BatchCallFailed(uint256,bytes)").slice(0, 10)
  );
});

test("the exported ABI parses and encodes an execute call", async () => {
  const wallet = new ethers.Interface(HASH_CHAIN_WALLET_ABI);
  assert.ok(wallet.receive);
  const chain = generateChain(4, 2);
  const sig = await signExecute({ chain, chainId: 1n, walletAddress: WALLET, to: RECIPIENT, nonce: 0n, deadline: 9n });
  const data = wallet.encodeFunctionData("execute", [RECIPIENT, 0n, "0x", 9n, sig.v, sig.r, sig.s]);
  assert.equal(data.slice(0, 10), wallet.getFunction("execute").selector);
  assert.equal(wallet.getError("InvalidChainLink").selector, ethers.id("InvalidChainLink()").slice(0, 10));
});
