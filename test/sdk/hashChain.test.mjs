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
  InvalidChainError,
  SelfCallError,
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
  verifyChain,
  waitForFinality,
  encryptChain,
  decryptChain,
} from "../../src/hashChain.mjs";

const WALLET = "0x00000000000000000000000000000000000000aa";
const RECIPIENT = "0x00000000000000000000000000000000000000bb";
const OTHER = "0x00000000000000000000000000000000000000cc";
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
function batchDigest(chainId, calls, minGas, nonce, deadline) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const callType = ethers.id("Call(address to,uint256 value,bytes data)");
  const batchType = ethers.id(
    "ExecuteBatch(Call[] calls,uint256 minGas,uint96 nonce,uint256 deadline)Call(address to,uint256 value,bytes data)"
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
      ["bytes32", "bytes32", "uint256", "uint96", "uint256"],
      [batchType, ethers.keccak256(ethers.concat(callHashes)), minGas, nonce, deadline]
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
  const message = { to: RECIPIENT, value: 5n, data: "0x1234", minGas: 250_000n, nonce: 2n, deadline: 1_900_000_000n };
  const sig = await signExecute({ chain, chainId: 1n, walletAddress: WALLET, ...message });

  assert.deepEqual(Object.keys(sig), ["keyIndex", "signerAddress", "v", "r", "s"]);
  assert.equal(sig.keyIndex, 5);
  assert.equal(sig.signerAddress, deriveAddress(getKeyAtIndex(chain, 5)));
  assert.ok(sig.v === 27 || sig.v === 28);
  assert.ok(BigInt(sig.s) <= HALF_N);
  assert.equal(ethers.verifyTypedData(domain(), EXECUTE_TYPES, message, sig), sig.signerAddress);

  // The signature is bound to the chain id and to every field of the call.
  assert.notEqual(ethers.verifyTypedData(domain(5n), EXECUTE_TYPES, message, sig), sig.signerAddress);
  for (const changed of [
    { to: OTHER },
    { value: 6n },
    { data: "0x1235" },
    { minGas: 0n },
    { nonce: 3n },
    { deadline: 9n },
  ]) {
    assert.notEqual(
      ethers.verifyTypedData(domain(), EXECUTE_TYPES, { ...message, ...changed }, sig),
      sig.signerAddress
    );
  }
});

test("signExecute defaults to no value, no data and no gas floor", async () => {
  const chain = generateChain(4, 2);
  const sig = await signExecute({ chain, chainId: 1n, walletAddress: WALLET, to: RECIPIENT, nonce: 0n, deadline: 9n });
  const message = { to: RECIPIENT, value: 0n, data: "0x", minGas: 0n, nonce: 0n, deadline: 9n };
  assert.equal(ethers.verifyTypedData(domain(), EXECUTE_TYPES, message, sig), sig.signerAddress);
});

test("signExecuteBatch signs all the calls with the one key the nonce selects", async () => {
  const seed = ethers.toBeHex(1n, 32);
  const keys = walk(seed, 8);
  const chain = chainFromSeed(seed, 8, 3);
  const calls = [
    { to: RECIPIENT, value: 5n, data: "0x1234" },
    { to: OTHER, value: 0n, data: "0x" },
    { to: RECIPIENT, value: 2n ** 200n, data: "0xdeadbeef" },
  ];
  const sig = await signExecuteBatch({
    chain,
    chainId: 1n,
    walletAddress: WALLET,
    calls,
    minGas: 250_000n,
    nonce: 2n,
    deadline: 1_900_000_000n,
  });

  assert.deepEqual(Object.keys(sig), ["keyIndex", "calls", "signerAddress", "v", "r", "s"]);
  assert.equal(sig.keyIndex, 5);
  assert.equal(sig.signerAddress, new ethers.Wallet(keys[5]).address);
  assert.deepEqual(sig.calls, calls);
  assert.ok(sig.v === 27 || sig.v === 28);
  assert.ok(BigInt(sig.s) <= HALF_N);
  const signerOf = (...fields) => ethers.recoverAddress(batchDigest(...fields), sig);
  assert.equal(signerOf(1n, calls, 250_000n, 2n, 1_900_000_000n), sig.signerAddress);

  // Bound to the chain id, the gas floor, the nonce, and the order of the calls.
  const reordered = [calls[1], calls[0], calls[2]];
  assert.notEqual(signerOf(5n, calls, 250_000n, 2n, 1_900_000_000n), sig.signerAddress);
  assert.notEqual(signerOf(1n, calls, 0n, 2n, 1_900_000_000n), sig.signerAddress);
  assert.notEqual(signerOf(1n, calls, 250_000n, 3n, 1_900_000_000n), sig.signerAddress);
  assert.notEqual(signerOf(1n, reordered, 250_000n, 2n, 1_900_000_000n), sig.signerAddress);
});

test("signExecuteBatch fills in no value, no data and no gas floor, and returns the calls it signed", async () => {
  const chain = generateChain(4, 2);
  const sig = await signExecuteBatch({
    chain,
    chainId: 1n,
    walletAddress: WALLET,
    calls: [{ to: RECIPIENT }, { to: OTHER, value: 3n }],
    nonce: 0n,
    deadline: 9n,
  });
  const signed = [
    { to: RECIPIENT, value: 0n, data: "0x" },
    { to: OTHER, value: 3n, data: "0x" },
  ];
  assert.deepEqual(sig.calls, signed);
  assert.equal(ethers.recoverAddress(batchDigest(1n, signed, 0n, 0n, 9n), sig), sig.signerAddress);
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
  assert.deepEqual(Object.keys(rotation), ["keyIndex", "signerAddress", "v", "r", "s", "newTip", "nextChainOffset"]);
  assert.equal(rotation.keyIndex, 0);
  assert.equal(rotation.newTip, newTip);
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
  assert.deepEqual(
    keysOf(mainnet).filter((pk) => onOptimism.has(pk)),
    []
  );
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
  const calls = [{ to: RECIPIENT, value: 7n, data: "0xabcd" }, { to: OTHER }];
  const batch = { chain, chainId: 1n, walletAddress: WALLET, calls, minGas: 90_000n, nonce: 0n, deadline: 9n };
  const sig = await signExecuteBatch(batch);

  const data = wallet.encodeFunctionData("executeBatch", [sig.calls, 90_000n, 9n, sig.v, sig.r, sig.s]);
  assert.equal(
    data.slice(0, 10),
    ethers.id("executeBatch((address,uint256,bytes)[],uint256,uint256,uint8,bytes32,bytes32)").slice(0, 10)
  );
  const [decoded, minGas] = wallet.decodeFunctionData("executeBatch", data);
  assert.equal(minGas, 90_000n);
  assert.deepEqual(
    decoded.map((call) => [call.to.toLowerCase(), call.value, call.data]),
    [
      [RECIPIENT, 7n, "0xabcd"],
      [OTHER, 0n, "0x"],
    ]
  );
  assert.equal(wallet.getError("BatchCallFailed").selector, ethers.id("BatchCallFailed(uint256,bytes)").slice(0, 10));
});

test("the exported ABI parses and encodes an execute call", async () => {
  const wallet = new ethers.Interface(HASH_CHAIN_WALLET_ABI);
  assert.ok(wallet.receive);
  const chain = generateChain(4, 2);
  const sig = await signExecute({ chain, chainId: 1n, walletAddress: WALLET, to: RECIPIENT, nonce: 0n, deadline: 9n });
  const data = wallet.encodeFunctionData("execute", [RECIPIENT, 0n, "0x", 0n, 9n, sig.v, sig.r, sig.s]);
  assert.equal(data.slice(0, 10), wallet.getFunction("execute").selector);
  assert.equal(
    data.slice(0, 10),
    ethers.id("execute(address,uint256,bytes,uint256,uint256,uint8,bytes32,bytes32)").slice(0, 10)
  );
  assert.equal(wallet.getError("InvalidChainLink").selector, ethers.id("InvalidChainLink()").slice(0, 10));
  assert.equal(wallet.getError("InsufficientGas").selector, ethers.id("InsufficientGas()").slice(0, 10));
});

test("signExecute and signExecuteBatch refuse a gas floor that is not a whole number of gas", async () => {
  const chain = generateChain(4, 2);
  const common = { chain, chainId: 1n, walletAddress: WALLET, nonce: 0n, deadline: 9n };
  for (const minGas of [-1n, -1, 1.5, "lots", null, 2n ** 256n]) {
    await assert.rejects(signExecute({ ...common, to: RECIPIENT, minGas }), TypeError);
    await assert.rejects(signExecuteBatch({ ...common, calls: [{ to: RECIPIENT }], minGas }), TypeError);
  }
  // A number, a bigint and a string all name the same floor.
  const signers = [];
  for (const minGas of [100_000, 100_000n, "100000", "0x186a0"]) {
    const sig = await signExecute({ ...common, to: RECIPIENT, minGas });
    signers.push(sig.r + sig.s.slice(2));
  }
  assert.equal(new Set(signers).size, 1);
});

test("signExecute and signExecuteBatch refuse a call to the wallet itself", async () => {
  const chain = generateChain(4, 2);
  const common = { chain, chainId: 1n, walletAddress: WALLET, nonce: 0n, deadline: 9n };
  await assert.rejects(signExecute({ ...common, to: WALLET }), SelfCallError);
  // However the address is written.
  await assert.rejects(signExecute({ ...common, to: ethers.getAddress(WALLET) }), SelfCallError);
  await assert.rejects(signExecute({ ...common, to: WALLET.toUpperCase().replace("0X", "0x") }), SelfCallError);
  await assert.rejects(signExecuteBatch({ ...common, calls: [{ to: RECIPIENT }, { to: WALLET }] }), SelfCallError);
  await assert.rejects(signExecuteBatch({ ...common, calls: [{ to: WALLET, data: "0x12" }] }), SelfCallError);

  // A target that is not an address at all is refused too, before any key is touched.
  await assert.rejects(signExecute({ ...common, to: "treasury.eth" }), /invalid address/);
  await assert.rejects(signExecuteBatch({ ...common, calls: [{}] }), /invalid address/);
  await assert.rejects(signExecuteBatch({ ...common, calls: [null] }), /invalid address/);
});

test("verifyChain accepts a chain that leads from its seed to its tip", () => {
  const generated = generateChain(11, 4);
  assert.equal(verifyChain(generated), generated);
  verifyChain(generateChain(8, 4, 5n));
  verifyChain(generateChain(1, 1));
  verifyChain(generateChain(3, 10));
  verifyChain(deriveChain({ masterSeed: MASTER, chainId: 1n, salt: SALT, length: 9, checkpointInterval: 2 }));
  // As it comes back from storage, with an offset from a rotation.
  verifyChain(JSON.parse(JSON.stringify({ ...generated, chainOffset: "40" })));
  verifyChain({ ...generated, chainOffset: 40 });
  // Hex in upper case and an address without its checksum are the same values.
  verifyChain({
    ...generated,
    tipAddress: generated.tipAddress.toLowerCase(),
    checkpoints: { ...generated.checkpoints, 4: "0x" + generated.checkpoints[4].slice(2).toUpperCase() },
  });
});

test("verifyChain rejects a chain whose keys do not lead to its tip", () => {
  const chain = generateChain(11, 4);
  const other = generateChain(11, 4);
  const broken = [
    // A tip from elsewhere, a seed from elsewhere, a checkpoint from elsewhere.
    { ...chain, tipAddress: other.tipAddress },
    { ...chain, checkpoints: { ...chain.checkpoints, 0: other.checkpoints[0] } },
    { ...chain, checkpoints: { ...chain.checkpoints, 8: other.checkpoints[8] } },
    // Checkpoints one step out of place.
    { ...chain, checkpoints: { ...chain.checkpoints, 4: getKeyAtIndex(chain, 5) } },
    // The right keys under the wrong length or interval.
    { ...chain, length: 12 },
    { ...chain, length: 10 },
    { ...chain, checkpointInterval: 3 },
  ];
  for (const record of broken) assert.throws(() => verifyChain(record), InvalidChainError);
});

test("verifyChain rejects a record that is not a chain", () => {
  const chain = generateChain(6, 4);
  const { 4: dropped, ...missing } = chain.checkpoints;
  const malformed = [
    undefined,
    null,
    "chain",
    {},
    { ...chain, length: 0 },
    { ...chain, length: "6" },
    { ...chain, length: 6.5 },
    { ...chain, checkpointInterval: 0 },
    { ...chain, tipAddress: undefined },
    { ...chain, tipAddress: "0x1234" },
    // A checksummed address with one letter in the wrong case.
    { ...chain, tipAddress: "0x7e5F4552091A69125d5DfCb7b8C2659029395Bdf" },
    { ...chain, checkpoints: undefined },
    { ...chain, checkpoints: missing },
    { ...chain, checkpoints: { ...chain.checkpoints, 5: chain.checkpoints[4] } },
    { ...chain, checkpoints: { ...chain.checkpoints, 4: "0x1234" } },
    { ...chain, checkpoints: { ...chain.checkpoints, 4: "0x" + "00".repeat(32) } },
    { ...chain, checkpoints: { ...chain.checkpoints, 4: ethers.toBeHex(SECP256K1_N, 32) } },
    { ...chain, chainId: 0 },
    { ...chain, chainId: "mainnet" },
    { ...chain, chainOffset: -1 },
    { ...chain, chainOffset: "soon" },
  ];
  for (const record of malformed) assert.throws(() => verifyChain(record), InvalidChainError);
});

test("signRotate with newChain verifies the chain and hands back the record to store", async () => {
  const chain = generateChain(3, 2, 1n);
  const next = deriveChain({ masterSeed: MASTER, chainId: 1n, salt: SALT, length: 6, checkpointInterval: 4 });
  const rotate = { chain, chainId: 1n, walletAddress: WALLET, nonce: 2n, deadline: 9n };

  const rotation = await signRotate({ ...rotate, newChain: next });
  assert.equal(rotation.keyIndex, 0);
  assert.equal(rotation.newTip, next.tipAddress);
  assert.equal(rotation.nextChainOffset, 3n);
  assert.deepEqual(rotation.nextChain, { ...next, chainOffset: "3" });
  const message = { newTip: next.tipAddress, nonce: 2n, deadline: 9n };
  assert.equal(ethers.verifyTypedData(domain(), ROTATE_TYPES, message, rotation), rotation.signerAddress);

  // The stored record signs for the nonces after the rotation, and survives storage.
  const stored = JSON.parse(JSON.stringify(rotation.nextChain));
  const spend = { chain: stored, chainId: 1n, walletAddress: WALLET, to: RECIPIENT, deadline: 9n };
  assert.equal((await signExecute({ ...spend, nonce: 3n })).keyIndex, 5);
  assert.equal((await signExecute({ ...spend, nonce: 7n })).keyIndex, 1);
  await assert.rejects(signExecute({ ...spend, nonce: 2n }), RangeError);

  // A newTip that agrees with the chain is fine. One that does not is a mistake.
  assert.equal((await signRotate({ ...rotate, newChain: next, newTip: next.tipAddress })).newTip, next.tipAddress);
  await assert.rejects(signRotate({ ...rotate, newChain: next, newTip: RECIPIENT }), InvalidChainError);
});

test("signRotate refuses a new chain that would lock or open the wallet", async () => {
  const chain = deriveChain({ masterSeed: MASTER, chainId: 1n, salt: SALT, length: 3, checkpointInterval: 2 });
  const next = generateChain(6, 4, 1n);
  const rotate = { chain, chainId: 1n, walletAddress: WALLET, nonce: 2n, deadline: 9n };

  // A record whose keys do not lead to its tip: the wallet would be locked.
  const wrongTip = { ...next, tipAddress: generateChain(2, 1).tipAddress };
  await assert.rejects(signRotate({ ...rotate, newChain: wrongTip }), InvalidChainError);
  await assert.rejects(signRotate({ ...rotate, newChain: { ...next, length: 7 } }), InvalidChainError);
  await assert.rejects(signRotate({ ...rotate, newChain: {} }), InvalidChainError);

  // A chain made for another network.
  await assert.rejects(signRotate({ ...rotate, newChain: generateChain(6, 4, 10n) }), WrongNetworkError);

  // The old chain again, or the old seed grown longer: every key above the old tip is public.
  await assert.rejects(signRotate({ ...rotate, newChain: chain }), InvalidChainError);
  const grown = chainFromSeed(chain.checkpoints[0], 9, 2, 1n);
  await assert.rejects(signRotate({ ...rotate, newChain: grown }), /seed of the chain being left/);

  // A chain cut from the old one. Its seed is a key the old chain publishes, the tip's included.
  const cut = chainFromSeed(getKeyAtIndex(chain, 1), 5, 5, 1n);
  await assert.rejects(signRotate({ ...rotate, newChain: cut }), /starts from a key of the chain being left/);
  const tipKey = nextKey(deriveAddress(getKeyAtIndex(chain, 2)));
  assert.equal(deriveAddress(tipKey), chain.tipAddress);
  const above = chainFromSeed(tipKey, 4, 2, 1n);
  await assert.rejects(signRotate({ ...rotate, newChain: above }), /starts from a key of the chain being left/);

  // And a chain the old one was cut from, which runs through the old seed.
  const longer = generateChain(8, 4, 1n);
  const tail = chainFromSeed(getKeyAtIndex(longer, 3), 5, 2, 1n);
  await assert.rejects(
    signRotate({ ...rotate, chain: tail, nonce: 4n, newChain: longer }),
    /seed of the chain being left/
  );

  // The chain being left must itself be whole.
  const brokenOld = { ...chain, tipAddress: next.tipAddress };
  await assert.rejects(signRotate({ ...rotate, chain: brokenOld, newChain: next }), InvalidChainError);

  // No tip at all, or the zero address.
  await assert.rejects(signRotate(rotate), TypeError);
  await assert.rejects(signRotate({ ...rotate, newTip: ethers.ZeroAddress }), InvalidChainError);

  // An unbound new chain is the caller's responsibility, as an unbound chain always is.
  assert.equal((await signRotate({ ...rotate, newChain: generateChain(6, 4) })).keyIndex, 0);
});

test("a nonce or an offset that is not an integer is refused, never read as zero", async () => {
  const chain = generateChain(12, 4);
  const call = { chainId: 1n, walletAddress: WALLET, to: RECIPIENT, deadline: 9n };
  // This chain took over at nonce 7, so nonce 7 belongs to its top key.
  const rotated = { ...chain, chainOffset: "7" };
  assert.equal((await signExecute({ ...call, chain: rotated, nonce: 7n })).keyIndex, 11);

  // Values BigInt() takes for 0 or 1. Read that way, a key further down the chain would sign,
  // and its signature would publish the key that should have.
  const junk = ["", " ", false, true, [], null, -1, 1.5, "7 ", "seven"];
  for (const chainOffset of junk) {
    await assert.rejects(signExecute({ ...call, chain: { ...chain, chainOffset }, nonce: 7n }), TypeError);
    await assert.rejects(signExecute({ ...call, chain, chainOffset, nonce: 7n }), TypeError);
    assert.throws(() => verifyChain({ ...chain, chainOffset }), InvalidChainError);
  }
  for (const nonce of [...junk, undefined]) {
    await assert.rejects(signExecute({ ...call, chain, nonce }), TypeError);
    await assert.rejects(signRotate({ ...call, chain, newTip: OTHER, nonce }), TypeError);
  }

  // An offset given by hand must be the one the record carries, in whatever notation.
  await assert.rejects(signExecute({ ...call, chain: rotated, chainOffset: 0, nonce: 7n }), /is not the offset 7/);
  assert.equal((await signExecute({ ...call, chain: rotated, chainOffset: 7n, nonce: "0x7" })).keyIndex, 11);
  assert.equal((await signExecute({ ...call, chain, chainOffset: "7", nonce: 8 })).keyIndex, 10);
});

test("nothing is signed for a network or a wallet that is not named in full", async () => {
  const chain = generateChain(4, 2);
  const call = { chain, to: RECIPIENT, nonce: 0n, deadline: 9n };
  // An unbound chain signs for any network, but for one network: ethers would leave a missing
  // chain id or wallet address out of the domain and sign for no wallet at all.
  for (const chainId of [undefined, null, "", " ", false, 0, "mainnet"]) {
    await assert.rejects(signExecute({ ...call, chainId, walletAddress: WALLET }), RangeError);
    await assert.rejects(signRotate({ ...call, chainId, walletAddress: WALLET, newTip: OTHER }), RangeError);
    // A record with no chain id at all is an unbound chain. Any other of these is not a chain.
    if (chainId !== undefined) assert.throws(() => verifyChain({ ...chain, chainId }), InvalidChainError);
  }
  for (const walletAddress of [undefined, null, "", "0x1234", "wallet.eth"]) {
    await assert.rejects(signExecute({ ...call, chainId: 1n, walletAddress }), /invalid address/);
    await assert.rejects(signExecuteBatch({ ...call, calls: [call], chainId: 1n, walletAddress }), /invalid address/);
    await assert.rejects(signRotate({ ...call, chainId: 1n, walletAddress, newTip: OTHER }), /invalid address/);
  }
});

test("a deadline is a Unix time in seconds, and one in milliseconds is refused", async () => {
  const chain = generateChain(4, 2);
  const common = { chain, chainId: 1n, walletAddress: WALLET, nonce: 0n };
  const sign = (deadline) => [
    signExecute({ ...common, to: RECIPIENT, deadline }),
    signExecuteBatch({ ...common, calls: [{ to: RECIPIENT }], deadline }),
    signRotate({ ...common, newTip: OTHER, deadline }),
  ];

  // Date.now() is the usual mistake. Signed as it stands, it would never expire.
  const inMilliseconds = Date.now() + 3_600_000;
  for (const deadline of [inMilliseconds, BigInt(inMilliseconds), 0, 0n, 2n ** 32n, 2n ** 256n - 1n]) {
    for (const signing of sign(deadline)) await assert.rejects(signing, RangeError);
  }
  for (const deadline of [undefined, null, "", "soon", 1.5, -1, false]) {
    for (const signing of sign(deadline)) await assert.rejects(signing, TypeError);
  }
  for (const deadline of [Math.floor(Date.now() / 1000) + 600, 2n ** 32n - 1n, "1900000000"]) {
    for (const signing of sign(deadline)) assert.equal((await signing).keyIndex, 3);
  }
});

test("waitForFinality checks its arguments before it asks the network anything", async () => {
  const provider = {
    getBlock() {
      throw new Error("asked the network");
    },
    call() {},
  };
  const wait = { provider, walletAddress: WALLET, nonce: 0n };
  // A timeout from an environment variable is a string, and adding a string to a time never ends.
  for (const timeoutMs of ["300", NaN, -1, Infinity, null]) {
    await assert.rejects(waitForFinality({ ...wait, timeoutMs }), RangeError);
  }
  for (const pollMs of [0, 0.5, "12000", NaN, -5, Infinity, null]) {
    await assert.rejects(waitForFinality({ ...wait, pollMs }), RangeError);
  }
  for (const nonce of [-1, "", undefined, null, 1.5, false]) {
    await assert.rejects(waitForFinality({ ...wait, nonce }), TypeError);
  }
  // With its arguments in order, asking is the first thing it does.
  await assert.rejects(waitForFinality(wait), /asked the network/);
});

// The lowest cost the keystore accepts, to keep these tests quick.
const QUICK = { scryptN: 2 ** 14 };

test("encryptChain and decryptChain round-trip a chain under a password", async () => {
  const chain = deriveChain({ masterSeed: MASTER, chainId: 10n, salt: SALT, length: 9, checkpointInterval: 4 });
  const keystore = await encryptChain(chain, "correct horse battery staple", QUICK);

  assert.deepEqual(Object.keys(keystore), ["type", "version", "tipAddress", "chainId", "length", "kdf", "cipher"]);
  assert.equal(keystore.type, "hashwallet-chain");
  assert.equal(keystore.version, 1);
  assert.equal(keystore.tipAddress, chain.tipAddress);
  assert.equal(keystore.chainId, "10");
  assert.equal(keystore.length, 9);
  assert.deepEqual(Object.keys(keystore.kdf), ["name", "N", "r", "p", "salt"]);
  assert.deepEqual([keystore.kdf.name, keystore.kdf.N, keystore.kdf.r, keystore.kdf.p], ["scrypt", 2 ** 14, 8, 1]);
  assert.equal(keystore.cipher.name, "aes-256-gcm");

  // No key of the chain appears in the keystore.
  const text = JSON.stringify(keystore);
  for (let i = 0; i < chain.length; i++) assert.equal(text.includes(getKeyAtIndex(chain, i).slice(2)), false);

  assert.deepEqual(await decryptChain(keystore, "correct horse battery staple"), chain);
  assert.deepEqual(await decryptChain(text, "correct horse battery staple"), chain);

  // Fresh salt and nonce every time.
  const again = await encryptChain(chain, "correct horse battery staple", QUICK);
  assert.notEqual(again.kdf.salt, keystore.kdf.salt);
  assert.notEqual(again.cipher.iv, keystore.cipher.iv);
  assert.notEqual(again.cipher.ciphertext, keystore.cipher.ciphertext);
});

test("a keystore keeps an unbound chain, a rotation offset, and a password in any script", async () => {
  const unbound = { ...generateChain(5, 2), chainOffset: "17" };
  const keystore = await encryptChain(unbound, "pässwörd ﬁ 密码", QUICK);
  assert.equal(keystore.chainId, null);
  assert.deepEqual(await decryptChain(keystore, "pässwörd ﬁ 密码"), unbound);
  // The same password, composed differently by another keyboard.
  assert.deepEqual(await decryptChain(keystore, "pa\u0308sswo\u0308rd fi 密码"), unbound);
});

test("decryptChain rejects a wrong password and a keystore changed in any part", async () => {
  const chain = generateChain(6, 4, 1n);
  const other = generateChain(6, 4, 1n);
  const keystore = await encryptChain(chain, "password one", QUICK);
  const flip = (hex) => hex.slice(0, -1) + (hex.endsWith("0") ? "1" : "0");

  const altered = [
    { ...keystore, tipAddress: other.tipAddress },
    { ...keystore, chainId: "10" },
    { ...keystore, chainId: null },
    { ...keystore, length: 7 },
    { ...keystore, kdf: { ...keystore.kdf, salt: flip(keystore.kdf.salt) } },
    { ...keystore, kdf: { ...keystore.kdf, N: 2 ** 15 } },
    { ...keystore, cipher: { ...keystore.cipher, iv: flip(keystore.cipher.iv) } },
    { ...keystore, cipher: { ...keystore.cipher, ciphertext: flip(keystore.cipher.ciphertext) } },
    { ...keystore, cipher: { ...keystore.cipher, ciphertext: keystore.cipher.ciphertext.slice(0, -2) } },
  ];
  for (const changed of altered) {
    await assert.rejects(decryptChain(changed, "password one"), /Wrong password, or the keystore has been altered/);
  }
  for (const password of ["password two", "Password one", "password one "]) {
    await assert.rejects(decryptChain(keystore, password), /Wrong password/);
  }
  assert.deepEqual(await decryptChain(keystore, "password one"), chain);
});

test("encryptChain refuses a record that would not be stored as the chain it is", async () => {
  const chain = generateChain(9, 4);

  // A record that keeps its keys out of the logs. It is a sound chain, and its JSON has no keys.
  const redacting = {
    ...chain,
    toJSON() {
      return { ...this, checkpoints: "[redacted]" };
    },
  };
  verifyChain(redacting);
  await assert.rejects(encryptChain(redacting, "password", QUICK), InvalidChainError);

  // Keys behind a getter, which JSON does not see.
  class Guarded {
    #checkpoints;
    constructor({ checkpoints, ...rest }) {
      Object.assign(this, rest);
      this.#checkpoints = checkpoints;
    }
    get checkpoints() {
      return this.#checkpoints;
    }
  }
  const guarded = new Guarded(chain);
  verifyChain(guarded);
  await assert.rejects(encryptChain(guarded, "password", QUICK), InvalidChainError);

  // Checkpoints in a sparse array, which JSON fills with nulls.
  const sparse = [];
  for (const [index, pk] of Object.entries(chain.checkpoints)) sparse[index] = pk;
  verifyChain({ ...chain, checkpoints: sparse });
  await assert.rejects(encryptChain({ ...chain, checkpoints: sparse }, "password", QUICK), InvalidChainError);

  // A bigint offset, which JSON cannot hold: refused, and before the password is stretched.
  await assert.rejects(
    encryptChain({ ...chain, chainOffset: 3n }, "password", { scryptN: 2 ** 20 }),
    InvalidChainError
  );

  // The record signRotate hands back is stored as it is.
  const old = generateChain(3, 2);
  const rotation = await signRotate({
    chain: old,
    chainId: 1n,
    walletAddress: WALLET,
    newChain: chain,
    nonce: 2n,
    deadline: 9n,
  });
  const keystore = await encryptChain(rotation.nextChain, "password", QUICK);
  assert.deepEqual(await decryptChain(keystore, "password"), { ...chain, chainOffset: "3" });
});

test("the keystore refuses what it cannot protect or does not understand", async () => {
  const chain = generateChain(6, 4, 1n);
  await assert.rejects(encryptChain(chain, ""), TypeError);
  await assert.rejects(encryptChain(chain, undefined), TypeError);
  await assert.rejects(encryptChain(chain, 12345678), TypeError);
  await assert.rejects(encryptChain({ ...chain, checkpoints: {} }, "password"), InvalidChainError);
  for (const scryptN of [2 ** 13, 2 ** 14 + 1, 2 ** 21, 2 ** 25, 1.5, "131072"]) {
    await assert.rejects(encryptChain(chain, "password", { scryptN }), RangeError);
  }

  const keystore = await encryptChain(chain, "password", QUICK);
  const unreadable = [
    {},
    null,
    { ...keystore, type: "keystore" },
    { ...keystore, version: 2 },
    { ...keystore, kdf: { ...keystore.kdf, name: "pbkdf2" } },
    { ...keystore, kdf: { ...keystore.kdf, r: 1 } },
    { ...keystore, kdf: { ...keystore.kdf, salt: "0x00" } },
    { ...keystore, kdf: undefined },
    { ...keystore, cipher: { ...keystore.cipher, name: "aes-128-ctr" } },
    { ...keystore, cipher: { ...keystore.cipher, iv: "0x00" } },
    { ...keystore, cipher: undefined },
  ];
  for (const stored of unreadable) await assert.rejects(decryptChain(stored, "password"), TypeError);
  // A cost a hostile file could use to stall whoever opens it.
  await assert.rejects(decryptChain({ ...keystore, kdf: { ...keystore.kdf, N: 2 ** 30 } }, "password"), RangeError);
  await assert.rejects(decryptChain({ ...keystore, kdf: { ...keystore.kdf, N: 2 ** 21 } }, "password"), RangeError);
  await assert.rejects(decryptChain({ ...keystore, kdf: { ...keystore.kdf, N: 2 ** 10 } }, "password"), RangeError);
  await assert.rejects(decryptChain("not json", "password"), SyntaxError);
  await assert.rejects(decryptChain(keystore, ""), TypeError);
});
