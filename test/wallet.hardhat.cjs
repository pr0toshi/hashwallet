// End-to-end tests for contracts/HashChainWallet.sol, signed by the ethers v6 SDK in
// ../hashChain.mjs. Run from the repository root:
//
//   npx hardhat test hashchain/test/wallet.hardhat.cjs
//
// Hardhat here runs on ethers v5, so the SDK is loaded as its own ES module and the two only
// exchange plain values: addresses, hex strings and integers.

const { expect } = require("chai");
const { ethers, artifacts, network } = require("hardhat");

const N = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
const HALF_N = N >> 1n;
const GX = BigInt("0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
const ONE = ethers.utils.parseEther("1");

const big = (value) => BigInt(value.toString());
const key = (value) => ethers.utils.hexZeroPad(ethers.BigNumber.from(value).toHexString(), 32);

// Calls as the (to, value, data) rows of the wallet's Call[] argument.
const tuples = (calls) => calls.map((call) => [call.to, (call.value ?? 0).toString(), call.data ?? "0x"]);

// What anyone can compute from a published signer address: the key of the address above it.
const keyAbove = (address) => key(big(ethers.utils.keccak256(address)) % N);

describe("HashChainWallet", function () {
  let sdk, Wallet, relayer, attacker, recipient, chainId;

  before(async () => {
    sdk = await import("../hashChain.mjs");
    [relayer, attacker, recipient] = await ethers.getSigners();
    Wallet = await ethers.getContractFactory("HashChainWallet");
    ({ chainId } = await ethers.provider.getNetwork());
  });

  async function soon() {
    return (await ethers.provider.getBlock("latest")).timestamp + 3600;
  }

  async function deployWallet(length = 6, checkpointInterval = 4) {
    const chain = sdk.generateChain(length, checkpointInterval, chainId);
    const wallet = await Wallet.deploy(chain.tipAddress);
    await wallet.deployed();
    await relayer.sendTransaction({ to: wallet.address, value: ONE.mul(10) });
    return { wallet, chain };
  }

  // An execute signed by the SDK for the wallet's current nonce, as arguments ready to submit.
  async function signedExecute(wallet, chain, { to, value = 0, data = "0x", deadline, nonce, ...options }) {
    deadline = deadline ?? (await soon());
    nonce = nonce ?? (await wallet.nonce());
    const sig = await sdk.signExecute({
      chain,
      chainId,
      walletAddress: wallet.address,
      to,
      value: big(value),
      data,
      nonce: big(nonce),
      deadline: BigInt(deadline),
      ...options,
    });
    return { sig, deadline, args: [to, value, data, deadline, sig.v, sig.r, sig.s] };
  }

  // An executeBatch signed by the SDK for the wallet's current nonce. `calls` are { to, value, data }.
  async function signedBatch(wallet, chain, calls, { deadline, nonce, ...options } = {}) {
    deadline = deadline ?? (await soon());
    nonce = nonce ?? (await wallet.nonce());
    const sig = await sdk.signExecuteBatch({
      chain,
      chainId,
      walletAddress: wallet.address,
      calls: calls.map((call) => ({ ...call, value: big(call.value ?? 0) })),
      nonce: big(nonce),
      deadline: BigInt(deadline),
      ...options,
    });
    return { sig, deadline, args: [tuples(sig.calls), deadline, sig.v, sig.r, sig.s] };
  }

  // A signature from an arbitrary private key, made with ethers v5 rather than the SDK.
  async function signWith(pk, wallet, types, message) {
    const domain = {
      name: sdk.DOMAIN_NAME,
      version: sdk.DOMAIN_VERSION,
      chainId,
      verifyingContract: wallet.address,
    };
    return ethers.utils.splitSignature(await new ethers.Wallet(pk)._signTypedData(domain, types, message));
  }

  // The error a promise rejects with.
  async function rejection(promise) {
    try {
      await promise;
    } catch (error) {
      return error;
    }
    throw new Error("promise did not reject");
  }

  async function mine(blocks) {
    await network.provider.request({ method: "hardhat_mine", params: [ethers.utils.hexValue(blocks)] });
  }

  // The custom error a call reverts with, decoded against the wallet's ABI.
  async function revertOf(wallet, call) {
    const hex = (value) => (typeof value === "string" && /^0x([0-9a-f]{2})*$/i.test(value) ? value : null);
    const find = (error, depth = 0) =>
      !error || typeof error !== "object" || depth > 4
        ? null
        : hex(error.data) || find(error.data, depth + 1) || find(error.error, depth + 1);
    try {
      await call;
    } catch (error) {
      if (error.errorName) return { name: error.errorName, args: error.errorArgs };
      const data = find(error);
      if (!data) throw error;
      return wallet.interface.parseError(data);
    }
    throw new Error("call did not revert");
  }

  describe("deriveAddress", function () {
    it("matches the address of a private key, for high and low s alike", async () => {
      const { wallet } = await deployWallet();
      const keys = [1n, 2n, 3n, N - 1n, N + 1n, 2n ** 256n - 1n];
      for (let i = 0; i < 24; i++) keys.push(big(ethers.utils.hexlify(ethers.utils.randomBytes(32))));

      let high = 0;
      for (const pk of keys) {
        const want = ethers.utils.computeAddress(key(pk % N));
        expect(await wallet.deriveAddress(pk.toString())).to.equal(want);
        // s = k * Gx mod N is what the contract hands to ecrecover. It is not kept below N/2.
        if ((((pk % N) * GX) % N) > HALF_N) high += 1;
      }
      expect(high).to.be.greaterThan(0);
      expect(high).to.be.lessThan(keys.length);
    });

    it("rejects a key that is zero mod N", async () => {
      const { wallet } = await deployWallet();
      await expect(wallet.deriveAddress(0)).to.be.revertedWith("ZeroPrivateKey");
      await expect(wallet.deriveAddress(N.toString())).to.be.revertedWith("ZeroPrivateKey");
    });
  });

  describe("deployment", function () {
    it("starts at the chain tip with nonce 0, both in slot 0", async () => {
      const { wallet, chain } = await deployWallet();
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);
      expect(await wallet.nonce()).to.equal(0);
      await expect(Wallet.deploy(ethers.constants.AddressZero)).to.be.revertedWith("ZeroAddress");

      const { sig, args } = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });
      await wallet.execute(...args);
      const packed = ethers.utils.hexConcat([ethers.utils.hexZeroPad("0x01", 12), sig.signerAddress]);
      expect(await ethers.provider.getStorageAt(wallet.address, 0)).to.equal(packed.toLowerCase());
      expect(await ethers.provider.getStorageAt(wallet.address, 1)).to.equal(ethers.constants.HashZero);
    });

    it("uses the EIP-712 domain and types the SDK signs", async () => {
      const { wallet } = await deployWallet();
      const domain = {
        name: sdk.DOMAIN_NAME,
        version: sdk.DOMAIN_VERSION,
        chainId,
        verifyingContract: wallet.address,
      };
      expect(await wallet.domainSeparator()).to.equal(ethers.utils._TypedDataEncoder.hashDomain(domain));
      expect(await wallet.EXECUTE_TYPEHASH()).to.equal(
        ethers.utils.id("Execute(address to,uint256 value,bytes data,uint96 nonce,uint256 deadline)")
      );
      expect(await wallet.ROTATE_TYPEHASH()).to.equal(
        ethers.utils.id("RotateTip(address newTip,uint96 nonce,uint256 deadline)")
      );
    });

    it("has the interface the SDK exports", async () => {
      const { abi } = await artifacts.readArtifact("HashChainWallet");
      const { minimal } = ethers.utils.FormatTypes;
      const fragments = (source) =>
        new ethers.utils.Interface(source).fragments.map((fragment) => fragment.format(minimal)).sort();

      // ethers v5 keeps no fragment for receive(), so that one is compared on its own.
      const exported = sdk.HASH_CHAIN_WALLET_ABI.filter((fragment) => !fragment.startsWith("receive"));
      expect(fragments(exported)).to.deep.equal(fragments(abi));
      expect(sdk.HASH_CHAIN_WALLET_ABI.length - exported.length).to.equal(1);
      expect(abi.filter((entry) => entry.type === "receive").length).to.equal(1);
    });
  });

  describe("execute", function () {
    it("sends ETH for a signature from the key below the tip, relayed by anyone", async () => {
      const { wallet, chain } = await deployWallet(6);
      const { sig, args } = await signedExecute(wallet, chain, { to: recipient.address, value: ONE });
      expect(sig.keyIndex).to.equal(5);

      const before = await recipient.getBalance();
      await expect(wallet.connect(attacker).execute(...args))
        .to.emit(wallet, "Executed")
        .withArgs(recipient.address, ONE, 0, sig.signerAddress);
      expect(await recipient.getBalance()).to.equal(before.add(ONE));
      expect(await wallet.currentTip()).to.equal(sig.signerAddress);
      expect(await wallet.nonce()).to.equal(1);
    });

    it("walks down the chain one key per call", async () => {
      const { wallet, chain } = await deployWallet(5, 2);
      for (const keyIndex of [4, 3, 2, 1]) {
        const { sig, args } = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });
        expect(sig.keyIndex).to.equal(keyIndex);
        await wallet.execute(...args);
        expect(await wallet.currentTip()).to.equal(sig.signerAddress);
      }
      expect(await wallet.nonce()).to.equal(4);
    });

    it("calls contracts as the wallet and returns their result", async () => {
      const { wallet, chain } = await deployWallet();
      const Token = await ethers.getContractFactory("MockERC20");
      const token = await Token.deploy("Mock USD", "mUSD", 18);
      await token.deployed();
      await token.mint(wallet.address, 1000);

      const data = token.interface.encodeFunctionData("transfer", [recipient.address, 400]);
      const { args } = await signedExecute(wallet, chain, { to: token.address, data });
      expect(await wallet.callStatic.execute(...args)).to.equal(ethers.utils.hexZeroPad("0x01", 32));
      await wallet.execute(...args);
      expect(await token.balanceOf(recipient.address)).to.equal(400);
      expect(await token.balanceOf(wallet.address)).to.equal(600);
    });

    it("accepts a signature made outside the SDK with the same key", async () => {
      const { wallet, chain } = await deployWallet(4);
      const message = { to: recipient.address, value: 7, data: "0x", nonce: 0, deadline: await soon() };
      const sig = await signWith(sdk.getKeyAtIndex(chain, 3), wallet, sdk.EXECUTE_TYPES, message);
      await wallet.execute(message.to, message.value, message.data, message.deadline, sig.v, sig.r, sig.s);
      expect(await wallet.nonce()).to.equal(1);
    });

    it("binds the signature to every field of the call", async () => {
      const { wallet, chain } = await deployWallet();
      const { args } = await signedExecute(wallet, chain, { to: recipient.address, value: ONE });
      const [to, value, data, deadline, v, r, s] = args;
      const tampered = [
        [attacker.address, value, data, deadline, v, r, s],
        [to, value.mul(2), data, deadline, v, r, s],
        [to, value, "0x01", deadline, v, r, s],
        [to, value, data, deadline + 1, v, r, s],
      ];
      for (const attempt of tampered) {
        await expect(wallet.execute(...attempt)).to.be.revertedWith("InvalidChainLink");
      }
      expect(await wallet.nonce()).to.equal(0);
      await wallet.execute(...args);
    });

    it("refuses a spent signature, a stranger's, and one made for another wallet", async () => {
      const { wallet, chain } = await deployWallet();
      const { args } = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });
      await wallet.execute(...args);
      await expect(wallet.execute(...args)).to.be.revertedWith("InvalidChainLink");

      const message = { to: attacker.address, value: 1, data: "0x", nonce: 1, deadline: await soon() };
      const stranger = await signWith(key(12345), wallet, sdk.EXECUTE_TYPES, message);
      await expect(
        wallet.execute(message.to, 1, "0x", message.deadline, stranger.v, stranger.r, stranger.s)
      ).to.be.revertedWith("InvalidChainLink");

      // Same chain, different contract: the domain keeps one wallet's signature off the other.
      const twin = await Wallet.deploy(chain.tipAddress);
      await twin.deployed();
      const forTwin = await signedExecute(twin, chain, { to: recipient.address });
      const forWallet = await signedExecute(wallet, chain, { to: recipient.address, nonce: 0 });
      await expect(twin.execute(...forWallet.args)).to.be.revertedWith("InvalidChainLink");
      await twin.execute(...forTwin.args);
    });

    it("rejects expired, malleated and malformed signatures", async () => {
      const { wallet, chain } = await deployWallet();
      const now = (await ethers.provider.getBlock("latest")).timestamp;
      const late = await signedExecute(wallet, chain, { to: recipient.address, deadline: now });
      await expect(wallet.execute(...late.args)).to.be.revertedWith("ExpiredDeadline");

      const { sig, args } = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });
      const call = args.slice(0, 4);
      const flippedV = sig.v === 27 ? 28 : 27;
      const highS = key(N - big(sig.s));
      // (v', N - s) is the other valid signature for the same message and key.
      await expect(wallet.execute(...call, flippedV, sig.r, highS)).to.be.revertedWith("InvalidSignature");
      await expect(wallet.execute(...call, sig.v - 27, sig.r, sig.s)).to.be.revertedWith("InvalidSignature");
      await expect(wallet.execute(...call, 29, sig.r, sig.s)).to.be.revertedWith("InvalidSignature");
      await expect(
        wallet.execute(...call, sig.v, ethers.constants.HashZero, sig.s)
      ).to.be.revertedWith("InvalidSignature");
      await expect(
        wallet.execute(...call, sig.v, sig.r, ethers.constants.HashZero)
      ).to.be.revertedWith("InvalidSignature");

      await wallet.execute(...args);
      expect(await wallet.nonce()).to.equal(1);
    });

    it("gives no authority to the keys a signature reveals", async () => {
      const { wallet, chain } = await deployWallet(5);
      const pending = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });

      // Watching the mempool: the signer's address hashes to the private key of the current tip.
      const signer = ethers.utils.verifyTypedData(
        { name: sdk.DOMAIN_NAME, version: sdk.DOMAIN_VERSION, chainId, verifyingContract: wallet.address },
        sdk.EXECUTE_TYPES,
        { to: recipient.address, value: 1, data: "0x", nonce: 0, deadline: pending.deadline },
        { v: pending.sig.v, r: pending.sig.r, s: pending.sig.s }
      );
      expect(signer).to.equal(pending.sig.signerAddress);
      const tipKey = keyAbove(signer);
      expect(ethers.utils.computeAddress(tipKey)).to.equal(await wallet.currentTip());

      async function drainWith(pk) {
        const message = {
          to: attacker.address,
          value: ONE,
          data: "0x",
          nonce: (await wallet.nonce()).toNumber(),
          deadline: await soon(),
        };
        const sig = await signWith(pk, wallet, sdk.EXECUTE_TYPES, message);
        return wallet
          .connect(attacker)
          .execute(message.to, message.value, message.data, message.deadline, sig.v, sig.r, sig.s);
      }

      // Front-running the pending call with the tip's own key fails, and so does using it after.
      await expect(drainWith(tipKey)).to.be.revertedWith("InvalidChainLink");
      await wallet.execute(...pending.args);
      await expect(drainWith(tipKey)).to.be.revertedWith("InvalidChainLink");
      await expect(drainWith(keyAbove(ethers.utils.computeAddress(tipKey)))).to.be.revertedWith(
        "InvalidChainLink"
      );
      expect(await ethers.provider.getBalance(wallet.address)).to.equal(ONE.mul(10).sub(1));
    });

    it("reverts whole when the call fails, leaving the signature live", async () => {
      const { wallet, chain } = await deployWallet();
      const Token = await ethers.getContractFactory("MockERC20");
      const token = await Token.deploy("Mock USD", "mUSD", 18);
      await token.deployed();

      const data = token.interface.encodeFunctionData("transfer", [recipient.address, 400]);
      const { args } = await signedExecute(wallet, chain, { to: token.address, data });
      const failure = await revertOf(wallet, wallet.callStatic.execute(...args));
      expect(failure.name).to.equal("CallFailed");
      // The token's own revert, Error(string), is carried inside the wallet's error.
      const { reason } = failure.args;
      expect(ethers.utils.hexDataSlice(reason, 0, 4)).to.equal("0x08c379a0");
      const [text] = ethers.utils.defaultAbiCoder.decode(["string"], ethers.utils.hexDataSlice(reason, 4));
      expect(text).to.equal("MockERC20: balance");

      await expect(wallet.execute(...args)).to.be.revertedWith("CallFailed");
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);
      expect(await wallet.nonce()).to.equal(0);

      // Nothing was consumed: once the call can succeed, the same signature goes through.
      await token.mint(wallet.address, 400);
      await wallet.connect(attacker).execute(...args);
      expect(await token.balanceOf(recipient.address)).to.equal(400);
      expect(await wallet.nonce()).to.equal(1);
    });

    it("lets a call reenter with the next key, but not with the current one", async () => {
      const { wallet, chain } = await deployWallet(6);
      const encode = (args) => wallet.interface.encodeFunctionData("execute", args);

      // An inner call signed for the same nonce is stale by the time it runs.
      const stale = await signedExecute(wallet, chain, { to: recipient.address, value: 5, nonce: 0 });
      const wrapsStale = await signedExecute(wallet, chain, { to: wallet.address, data: encode(stale.args) });
      const failure = await revertOf(wallet, wallet.callStatic.execute(...wrapsStale.args));
      expect(failure.name).to.equal("CallFailed");
      expect(failure.args.reason).to.equal(wallet.interface.getSighash("InvalidChainLink"));

      // Signed for the next nonce by the next key down, it runs inside the outer call.
      const inner = await signedExecute(wallet, chain, { to: recipient.address, value: 5, nonce: 1 });
      const outer = await signedExecute(wallet, chain, { to: wallet.address, data: encode(inner.args) });
      expect([outer.sig.keyIndex, inner.sig.keyIndex]).to.deep.equal([5, 4]);
      const before = await recipient.getBalance();
      await wallet.execute(...outer.args);
      expect(await recipient.getBalance()).to.equal(before.add(5));
      expect(await wallet.currentTip()).to.equal(inner.sig.signerAddress);
      expect(await wallet.nonce()).to.equal(2);
    });
  });

  describe("executeBatch", function () {
    // What a Call[] signature covers, written out here rather than taken from the SDK.
    const BATCH_TYPES = {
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

    async function deployToken() {
      const Token = await ethers.getContractFactory("MockERC20");
      const token = await Token.deploy("Mock USD", "mUSD", 18);
      await token.deployed();
      return token;
    }

    it("runs every call in order for one signature, spending one key", async () => {
      const { wallet, chain } = await deployWallet(6);
      const token = await deployToken();

      // The wallet holds no tokens: the transfer only works if the mint before it has run.
      const calls = [
        { to: token.address, data: token.interface.encodeFunctionData("mint", [wallet.address, 400]) },
        { to: token.address, data: token.interface.encodeFunctionData("transfer", [recipient.address, 400]) },
        { to: recipient.address, value: ONE },
      ];
      const { sig, args } = await signedBatch(wallet, chain, calls);
      expect(sig.keyIndex).to.equal(5);
      expect(await wallet.callStatic.executeBatch(...args)).to.deep.equal([
        "0x",
        ethers.utils.hexZeroPad("0x01", 32),
        "0x",
      ]);

      const before = await recipient.getBalance();
      await expect(wallet.connect(attacker).executeBatch(...args))
        .to.emit(wallet, "BatchExecuted")
        .withArgs(0, 3, sig.signerAddress);
      expect(await token.balanceOf(recipient.address)).to.equal(400);
      expect(await recipient.getBalance()).to.equal(before.add(ONE));

      // Three calls, one step down the chain.
      expect(await wallet.currentTip()).to.equal(sig.signerAddress);
      expect(await wallet.nonce()).to.equal(1);
      const next = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });
      expect(next.sig.keyIndex).to.equal(4);
      await wallet.execute(...next.args);
    });

    it("accepts a batch signature made outside the SDK with the same key", async () => {
      const { wallet, chain } = await deployWallet(4);
      const calls = [
        { to: recipient.address, value: 7, data: "0x" },
        { to: attacker.address, value: 9, data: "0x" },
      ];
      const message = { calls, nonce: 0, deadline: await soon() };
      const sig = await signWith(sdk.getKeyAtIndex(chain, 3), wallet, BATCH_TYPES, message);

      const before = await recipient.getBalance();
      await wallet.executeBatch(tuples(calls), message.deadline, sig.v, sig.r, sig.s);
      expect(await recipient.getBalance()).to.equal(before.add(7));
      expect(await wallet.nonce()).to.equal(1);
    });

    it("is all or nothing: a failing call undoes the calls before it and names its index", async () => {
      const { wallet, chain } = await deployWallet();
      const token = await deployToken();
      const calls = [
        { to: recipient.address, value: ONE },
        { to: token.address, data: token.interface.encodeFunctionData("transfer", [recipient.address, 400]) },
      ];
      const { args } = await signedBatch(wallet, chain, calls);

      const failure = await revertOf(wallet, wallet.callStatic.executeBatch(...args));
      expect(failure.name).to.equal("BatchCallFailed");
      expect(failure.args.index).to.equal(1);
      const [text] = ethers.utils.defaultAbiCoder.decode(
        ["string"],
        ethers.utils.hexDataSlice(failure.args.reason, 4)
      );
      expect(text).to.equal("MockERC20: balance");

      const before = await recipient.getBalance();
      await expect(wallet.executeBatch(...args)).to.be.revertedWith("BatchCallFailed");
      expect(await recipient.getBalance()).to.equal(before);
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);
      expect(await wallet.nonce()).to.equal(0);

      // No key was spent: once the second call can succeed, the same signature runs both.
      await token.mint(wallet.address, 400);
      await wallet.executeBatch(...args);
      expect(await recipient.getBalance()).to.equal(before.add(ONE));
      expect(await token.balanceOf(recipient.address)).to.equal(400);
      expect(await wallet.nonce()).to.equal(1);
    });

    it("binds the signature to the calls, their order and their number", async () => {
      const { wallet, chain } = await deployWallet();
      const first = { to: recipient.address, value: 5, data: "0x" };
      const second = { to: relayer.address, value: 6, data: "0x1234" };
      const { args } = await signedBatch(wallet, chain, [first, second]);
      const [, deadline, v, r, s] = args;

      const tampered = [
        [second, first],
        [first],
        [first, second, first],
        [first, { ...second, to: attacker.address }],
        [first, { ...second, value: 7 }],
        [first, { ...second, data: "0x12" }],
      ];
      for (const calls of tampered) {
        await expect(wallet.executeBatch(tuples(calls), deadline, v, r, s)).to.be.revertedWith(
          "InvalidChainLink"
        );
      }
      await expect(wallet.executeBatch(tuples([first, second]), deadline + 1, v, r, s)).to.be.revertedWith(
        "InvalidChainLink"
      );

      // A one-call batch and a plain execute of that call are different messages.
      const single = await signedBatch(wallet, chain, [first], { deadline });
      const plain = await signedExecute(wallet, chain, { ...first, deadline });
      await expect(
        wallet.execute(first.to, first.value, first.data, deadline, single.sig.v, single.sig.r, single.sig.s)
      ).to.be.revertedWith("InvalidChainLink");
      await expect(
        wallet.executeBatch(tuples([first]), deadline, plain.sig.v, plain.sig.r, plain.sig.s)
      ).to.be.revertedWith("InvalidChainLink");

      expect(await wallet.nonce()).to.equal(0);
      await wallet.executeBatch(...args);
      // Spent with the batch: the signature does not run a second time.
      await expect(wallet.executeBatch(...args)).to.be.revertedWith("InvalidChainLink");
    });

    it("rejects an empty batch, an expired one and a malleated signature", async () => {
      const { wallet, chain } = await deployWallet();
      const calls = [{ to: recipient.address, value: 1 }];
      const { sig, args, deadline } = await signedBatch(wallet, chain, calls);
      await expect(wallet.executeBatch([], deadline, sig.v, sig.r, sig.s)).to.be.revertedWith("EmptyBatch");

      const now = (await ethers.provider.getBlock("latest")).timestamp;
      const late = await signedBatch(wallet, chain, calls, { deadline: now });
      await expect(wallet.executeBatch(...late.args)).to.be.revertedWith("ExpiredDeadline");

      const flippedV = sig.v === 27 ? 28 : 27;
      await expect(
        wallet.executeBatch(args[0], deadline, flippedV, sig.r, key(N - big(sig.s)))
      ).to.be.revertedWith("InvalidSignature");

      expect(await wallet.nonce()).to.equal(0);
      await wallet.executeBatch(...args);
    });
  });

  describe("rotateTip", function () {
    async function signedRotate(wallet, chain, newTip, options = {}) {
      const deadline = await soon();
      const sig = await sdk.signRotate({
        chain,
        chainId,
        walletAddress: wallet.address,
        newTip,
        nonce: big(await wallet.nonce()),
        deadline: BigInt(deadline),
        ...options,
      });
      return { sig, args: [newTip, deadline, sig.v, sig.r, sig.s] };
    }

    it("moves the wallet onto a fresh chain with the last key of the old one", async () => {
      const { wallet, chain } = await deployWallet(3, 2);
      let last;
      for (let i = 0; i < 2; i++) {
        last = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });
        await wallet.execute(...last.args);
      }

      // One key left. The SDK keeps it for the rotation.
      let refusal;
      await signedExecute(wallet, chain, { to: recipient.address, value: 1 }).catch((error) => {
        refusal = error;
      });
      expect(refusal && refusal.message).to.contain("last key");

      const next = sdk.generateChain(4, 2);
      const rotation = await signedRotate(wallet, chain, next.tipAddress);
      expect(rotation.sig.keyIndex).to.equal(0);
      expect(rotation.sig.nextChainOffset).to.equal(3n);
      await expect(wallet.connect(attacker).rotateTip(...rotation.args))
        .to.emit(wallet, "TipRotated")
        .withArgs(last.sig.signerAddress, next.tipAddress, 2);
      expect(await wallet.currentTip()).to.equal(next.tipAddress);
      expect(await wallet.nonce()).to.equal(3);
      await expect(wallet.rotateTip(...rotation.args)).to.be.revertedWith("InvalidChainLink");

      // The new chain signs from its top key, counting nonces from the offset.
      const chainOffset = rotation.sig.nextChainOffset;
      const spend = await signedExecute(wallet, next, { to: recipient.address, value: 1, chainOffset });
      expect(spend.sig.keyIndex).to.equal(3);
      await wallet.execute(...spend.args);
      expect(await wallet.currentTip()).to.equal(spend.sig.signerAddress);

      // The old chain is finished: its seed key no longer signs for this wallet.
      const message = { newTip: chain.tipAddress, nonce: 4, deadline: await soon() };
      const old = await signWith(sdk.getKeyAtIndex(chain, 0), wallet, sdk.ROTATE_TYPES, message);
      await expect(
        wallet.rotateTip(message.newTip, message.deadline, old.v, old.r, old.s)
      ).to.be.revertedWith("InvalidChainLink");
    });

    it("rejects a zero tip, a wrong signer, and an execute signature", async () => {
      const { wallet, chain } = await deployWallet();
      const next = sdk.generateChain(3, 2);
      const rotation = await signedRotate(wallet, chain, next.tipAddress);
      const [, deadline, v, r, s] = rotation.args;
      await expect(wallet.rotateTip(ethers.constants.AddressZero, deadline, v, r, s)).to.be.revertedWith(
        "ZeroAddress"
      );
      await expect(wallet.rotateTip(attacker.address, deadline, v, r, s)).to.be.revertedWith(
        "InvalidChainLink"
      );

      const spend = await signedExecute(wallet, chain, { to: next.tipAddress, deadline });
      await expect(
        wallet.rotateTip(next.tipAddress, deadline, spend.sig.v, spend.sig.r, spend.sig.s)
      ).to.be.revertedWith("InvalidChainLink");
      await expect(
        wallet.execute(next.tipAddress, 0, "0x", deadline, v, r, s)
      ).to.be.revertedWith("InvalidChainLink");

      await wallet.rotateTip(...rotation.args);
      expect(await wallet.currentTip()).to.equal(next.tipAddress);
    });
  });

  describe("finalitySigner", function () {
    // The local node calls every block final the moment it is mined. This provider answers for
    // the "finalized" block with one of the test's choosing, the way a network with real finality
    // trails its head, and passes everything else to the node untouched.
    //   "head": as the node does.  a number: that block.  null: no block is final yet.
    function lagging() {
      const node = {
        finalized: "head",
        async request({ method, params }) {
          if (method === "eth_getBlockByNumber" && params[0] === "finalized" && node.finalized !== "head") {
            if (node.finalized === null) return null;
            params = [ethers.utils.hexValue(node.finalized), params[1]];
          }
          return network.provider.request({ method, params });
        },
      };
      return node;
    }

    // Signs a 1 wei payment with the guarded signer and relays it.
    async function spend(wallet, signer) {
      const deadline = await soon();
      const sig = await signer.signExecute({ to: recipient.address, value: 1n, deadline: BigInt(deadline) });
      await wallet.execute(recipient.address, 1, "0x", deadline, sig.v, sig.r, sig.s);
      return sig;
    }

    // Everything the signer can be asked for, to check that all of it is refused.
    async function refusals(signer) {
      const deadline = BigInt(await soon());
      const attempts = [
        signer.ready(),
        signer.signExecute({ to: recipient.address, deadline }),
        signer.signExecuteBatch({ calls: [{ to: recipient.address }], deadline }),
        signer.signRotate({ newTip: recipient.address, deadline }),
      ];
      return Promise.all(attempts.map(rejection));
    }

    it("reads the nonce from the chain and signs executes, batches and rotations for it", async () => {
      const { wallet, chain } = await deployWallet(6);
      const signer = sdk.finalitySigner({ chain, provider: network.provider, walletAddress: wallet.address });
      expect(await signer.ready()).to.deep.equal({ chainId: BigInt(chainId), nonce: 0n, keyIndex: 5 });

      const first = await spend(wallet, signer);
      expect([first.nonce, first.keyIndex]).to.deep.equal([0n, 5]);
      expect(await wallet.currentTip()).to.equal(first.signerAddress);

      const deadline = await soon();
      const batch = await signer.signExecuteBatch({
        calls: [{ to: recipient.address, value: 2n }, { to: attacker.address, value: 3n }],
        deadline: BigInt(deadline),
      });
      expect([batch.nonce, batch.keyIndex]).to.deep.equal([1n, 4]);
      await wallet.executeBatch(tuples(batch.calls), deadline, batch.v, batch.r, batch.s);

      const next = sdk.generateChain(3, 2, chainId);
      const rotation = await signer.signRotate({ newTip: next.tipAddress, deadline: BigInt(deadline) });
      expect([rotation.nonce, rotation.keyIndex, rotation.nextChainOffset]).to.deep.equal([2n, 3, 3n]);
      await wallet.rotateTip(next.tipAddress, deadline, rotation.v, rotation.r, rotation.s);

      // The old chain no longer matches the wallet. The new one does, from the offset on.
      expect(await rejection(signer.ready())).to.be.instanceOf(Error);
      const onward = sdk.finalitySigner({
        chain: next,
        chainOffset: rotation.nextChainOffset,
        provider: network.provider,
        walletAddress: wallet.address,
      });
      const fourth = await spend(wallet, onward);
      expect([fourth.nonce, fourth.keyIndex]).to.deep.equal([3n, 2]);
      expect(await wallet.nonce()).to.equal(4);
    });

    it("refuses to sign the next call until the last one is final", async () => {
      const { wallet, chain } = await deployWallet(6);
      const node = lagging();
      const signer = sdk.finalitySigner({ chain, provider: node, walletAddress: wallet.address });

      node.finalized = await ethers.provider.getBlockNumber();
      const first = await spend(wallet, signer);
      const mined = await ethers.provider.getBlockNumber();
      expect(mined).to.equal(node.finalized + 1);

      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      // Blocks on top do not make the call final. Only the finalized block reaching it does.
      await mine(5);
      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      node.finalized = mined;
      const second = await spend(wallet, signer);
      expect([first.nonce, first.keyIndex]).to.deep.equal([0n, 5]);
      expect([second.nonce, second.keyIndex]).to.deep.equal([1n, 4]);
      expect(await wallet.nonce()).to.equal(2);
    });

    it("refuses while the wallet's own deployment is not final, or no block is", async () => {
      const node = lagging();
      node.finalized = await ethers.provider.getBlockNumber();
      const { wallet, chain } = await deployWallet(4);
      const signer = sdk.finalitySigner({ chain, provider: node, walletAddress: wallet.address });
      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      node.finalized = null;
      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      node.finalized = await ethers.provider.getBlockNumber();
      expect((await spend(wallet, signer)).nonce).to.equal(0n);
    });

    it("counts confirmations where the network has no finalized block", async () => {
      const { wallet, chain } = await deployWallet(6);
      const signer = sdk.finalitySigner({
        chain,
        provider: network.provider,
        walletAddress: wallet.address,
        finality: { confirmations: 3 },
      });

      // Deployed two blocks ago (the funding transfer came after): three blocks back there is no wallet.
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await mine(1);
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await mine(1);
      const first = await spend(wallet, signer);
      expect(first.nonce).to.equal(0n);

      // The call needs three blocks on top of its own.
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await mine(2);
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await mine(1);
      expect((await spend(wallet, signer)).nonce).to.equal(1n);
    });

    it("takes only a chain bound to this network and standing at the wallet's tip", async () => {
      const { wallet, chain } = await deployWallet(6);
      const base = { provider: network.provider, walletAddress: wallet.address };
      const ready = (options) => rejection(sdk.finalitySigner({ ...base, ...options }).ready());

      const { chainId: bound, ...unbound } = chain;
      expect(bound).to.equal(String(chainId));
      expect(await ready({ chain: unbound })).to.be.instanceOf(sdk.WrongNetworkError);
      expect(await ready({ chain: { ...chain, chainId: String(chainId + 1) } })).to.be.instanceOf(
        sdk.WrongNetworkError
      );

      // Right network, but not the chain this wallet was deployed with, or counted from the wrong nonce.
      const stranger = await ready({ chain: sdk.generateChain(6, 4, chainId) });
      expect(stranger).to.be.instanceOf(Error);
      expect(stranger).not.to.be.instanceOf(sdk.NotFinalError);
      const shifted = await ready({ chain: { ...chain, length: 5 } });
      expect(shifted).to.be.instanceOf(Error);
      expect(shifted).not.to.be.instanceOf(sdk.NotFinalError);

      // An address with no wallet behind it.
      const empty = await rejection(
        sdk.finalitySigner({ chain, provider: network.provider, walletAddress: recipient.address }).ready()
      );
      expect(empty).to.be.instanceOf(Error);
      expect(empty).not.to.be.instanceOf(sdk.NotFinalError);

      // Anything short of hard finality is not a rule this signer will work to.
      for (const finality of ["safe", "latest", { confirmations: 0 }, { confirmations: 1.5 }, {}]) {
        expect(() => sdk.finalitySigner({ ...base, chain, finality })).to.throw(TypeError);
      }
      expect(await sdk.finalitySigner({ ...base, chain }).ready()).to.deep.equal({
        chainId: BigInt(chainId),
        nonce: 0n,
        keyIndex: 5,
      });
    });

    it("runs the whole flow on ethers v6: derived chain, batch, wait, next call", async () => {
      // Resolved from this directory, so this is the SDK's ethers v6 and not Hardhat's v5.
      const v6 = await import("ethers");
      const provider = new v6.BrowserProvider(network.provider);
      const finality = { confirmations: 2 };

      const chain = sdk.deriveChain({
        masterSeed: sdk.generateMasterSeed(),
        chainId,
        salt: v6.id("wallet/0"),
        length: 5,
        checkpointInterval: 2,
      });
      const deployed = await Wallet.deploy(chain.tipAddress);
      await deployed.deployed();
      await relayer.sendTransaction({ to: deployed.address, value: ONE });
      await mine(1);

      const wallet = new v6.Contract(deployed.address, sdk.HASH_CHAIN_WALLET_ABI, await provider.getSigner(0));
      const signer = sdk.finalitySigner({ chain, provider, walletAddress: deployed.address, finality });
      const deadline = BigInt(await soon());

      const batch = await signer.signExecuteBatch({
        calls: [{ to: recipient.address, value: 5n }, { to: attacker.address, value: 6n }],
        deadline,
      });
      expect([batch.nonce, batch.keyIndex]).to.deep.equal([0n, 4]);
      const before = await recipient.getBalance();
      await wallet.executeBatch(batch.calls, deadline, batch.v, batch.r, batch.s);
      expect(await recipient.getBalance()).to.equal(before.add(5));

      const wait = { provider, walletAddress: deployed.address, nonce: batch.nonce, finality, pollMs: 20 };
      expect(await rejection(sdk.waitForFinality({ ...wait, timeoutMs: 400 }))).to.be.instanceOf(
        sdk.NotFinalError
      );
      await mine(2);
      expect((await sdk.waitForFinality({ ...wait, timeoutMs: 5000 })).nonce).to.equal(1n);

      const next = await signer.signExecute({ to: recipient.address, value: 1n, deadline });
      expect([next.nonce, next.keyIndex]).to.deep.equal([1n, 3]);
      await wallet.execute(recipient.address, 1n, "0x", deadline, next.v, next.r, next.s);
      expect(await deployed.nonce()).to.equal(2);
    });

    it("waitForFinality resolves once the call is final, and gives up after its timeout", async () => {
      const { wallet, chain } = await deployWallet(6);
      const node = lagging();
      const signer = sdk.finalitySigner({ chain, provider: node, walletAddress: wallet.address });

      node.finalized = await ethers.provider.getBlockNumber();
      const first = await spend(wallet, signer);
      const mined = await ethers.provider.getBlockNumber();
      const wait = { provider: node, walletAddress: wallet.address, nonce: first.nonce, pollMs: 5 };

      expect(await rejection(sdk.waitForFinality({ ...wait, timeoutMs: 40 }))).to.be.instanceOf(
        sdk.NotFinalError
      );

      setTimeout(() => {
        node.finalized = mined;
      }, 40);
      expect(await sdk.waitForFinality({ ...wait, timeoutMs: 5000 })).to.deep.equal({
        nonce: 1n,
        blockNumber: mined,
      });
      // Already final: no waiting.
      expect((await sdk.waitForFinality({ ...wait, timeoutMs: 0 })).nonce).to.equal(1n);
      expect((await spend(wallet, signer)).nonce).to.equal(1n);

      // The call for nonce 1 is mined but not final, and the call for nonce 2 does not exist.
      expect(
        await rejection(sdk.waitForFinality({ ...wait, nonce: 1n, timeoutMs: 20 }))
      ).to.be.instanceOf(sdk.NotFinalError);
      expect(
        await rejection(sdk.waitForFinality({ ...wait, nonce: 2n, timeoutMs: 20 }))
      ).to.be.instanceOf(sdk.NotFinalError);
    });
  });

  describe("what the wallet cannot protect against", function () {
    it("is stuck for good once the last key signs an execute", async () => {
      const { wallet, chain } = await deployWallet(1, 1);
      const final = await signedExecute(wallet, chain, { to: recipient.address, value: 1, allowFinalKey: true });
      expect(final.sig.keyIndex).to.equal(0);
      await wallet.execute(...final.args);

      // The tip is now addr[0]. Nothing hashes to the seed, so no key is left to sign with.
      const message = { newTip: sdk.generateChain(2, 1).tipAddress, nonce: 1, deadline: await soon() };
      const seed = await signWith(sdk.getKeyAtIndex(chain, 0), wallet, sdk.ROTATE_TYPES, message);
      await expect(
        wallet.rotateTip(message.newTip, message.deadline, seed.v, seed.r, seed.s)
      ).to.be.revertedWith("InvalidChainLink");
    });

    it("is open to anyone when the next call is signed before the last one is final", async () => {
      const { wallet, chain } = await deployWallet(6);
      const fork = await network.provider.request({ method: "evm_snapshot", params: [] });

      const first = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });
      await wallet.execute(...first.args);
      // Mined, not final, and the owner already signs the next call. Publishing it is enough.
      const second = await signedExecute(wallet, chain, { to: recipient.address, value: 1 });

      // A reorg drops the block that held the first call.
      await network.provider.request({ method: "evm_revert", params: [fork] });
      expect(await wallet.nonce()).to.equal(0);
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);

      // The second signer's address hashes to the first call's key, and nonce 0 is open again.
      const opener = keyAbove(second.sig.signerAddress);
      expect(ethers.utils.computeAddress(opener)).to.equal(first.sig.signerAddress);
      const balance = await ethers.provider.getBalance(wallet.address);
      const message = { to: attacker.address, value: balance, data: "0x", nonce: 0, deadline: await soon() };
      const sig = await signWith(opener, wallet, sdk.EXECUTE_TYPES, message);
      await wallet
        .connect(attacker)
        .execute(message.to, message.value, message.data, message.deadline, sig.v, sig.r, sig.s);
      expect(await ethers.provider.getBalance(wallet.address)).to.equal(0);
    });

    it("is open to anyone when a second wallet on the same chain moves ahead of it", async () => {
      const { wallet: ahead, chain } = await deployWallet(6);
      const behind = await Wallet.deploy(chain.tipAddress);
      await behind.deployed();
      await relayer.sendTransaction({ to: behind.address, value: ONE });

      // Two ordinary spends from the first wallet publish two signer addresses in its events.
      for (let i = 0; i < 2; i++) {
        const { args } = await signedExecute(ahead, chain, { to: recipient.address, value: 1 });
        await ahead.execute(...args);
      }
      const events = await ahead.queryFilter(ahead.filters.Executed());
      const published = events.map((event) => event.args.newTip);

      // The second address hashes to the key of the first, and that key opens the wallet that
      // has not moved. No secret is involved.
      const opener = keyAbove(published[1]);
      expect(ethers.utils.computeAddress(opener)).to.equal(published[0]);
      const message = { to: attacker.address, value: ONE, data: "0x", nonce: 0, deadline: await soon() };
      const sig = await signWith(opener, behind, sdk.EXECUTE_TYPES, message);
      await behind
        .connect(attacker)
        .execute(message.to, message.value, message.data, message.deadline, sig.v, sig.r, sig.s);
      expect(await ethers.provider.getBalance(behind.address)).to.equal(0);
    });
  });
});
