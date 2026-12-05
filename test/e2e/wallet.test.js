// End-to-end tests: HashChainWallet as deployed, driven by the SDK in src/hashChain.mjs.
//
//   npx hardhat test mocha
//
// The Solidity tests in test/solidity cover the contract on its own, against a second
// implementation of the key chain. These cover what only the pair can show: that the SDK signs
// what the wallet accepts, and that the finality guard holds against a moving chain.

import { expect } from "chai";
import { artifacts, globalOptions, network } from "hardhat";
import * as sdk from "../../src/hashChain.mjs";

const { ethers, networkHelpers, provider } = await network.create();

const N = sdk.SECP256K1_N;
const ONE = ethers.parseEther("1");

// Ceilings a few percent above what the wallet used when they were set: deployment 1,032,581,
// execute 48,817 (a plain transfer from an account costs 21,000), a batch of three transfers
// 72,460, rotateTip 37,787. Run with REPORT_GAS=1 to print the current figures.
const GAS_BUDGET = { deployment: 1_070_000n, execute: 51_000n, batch: 76_000n, rotate: 40_000n };

const key = (value) => ethers.toBeHex(value, 32);

// Calls as the (to, value, data) rows of the wallet's Call[] argument.
const tuples = (calls) => calls.map((call) => [call.to, call.value ?? 0n, call.data ?? "0x"]);

// What anyone can compute from a published signer address: the key of the address above it.
const keyAbove = (address) => key(BigInt(ethers.keccak256(address)) % N);

describe("HashChainWallet with its SDK", function () {
  let relayer, attacker, recipient, chainId;

  before(async () => {
    [relayer, attacker, recipient] = await ethers.getSigners();
    ({ chainId } = await ethers.provider.getNetwork());
  });

  async function soon() {
    return BigInt(await networkHelpers.time.latest()) + 3600n;
  }

  async function deployWallet(length = 6, checkpointInterval = 4) {
    const chain = sdk.generateChain(length, checkpointInterval, chainId);
    const wallet = await ethers.deployContract("HashChainWallet", [chain.tipAddress]);
    const address = await wallet.getAddress();
    await relayer.sendTransaction({ to: address, value: ONE * 10n });
    return { wallet, chain, address };
  }

  // An execute signed by the SDK for the wallet's current nonce, as arguments ready to submit.
  async function signedExecute(
    wallet,
    chain,
    { to, value = 0n, data = "0x", minGas = 0n, deadline, nonce, ...options }
  ) {
    deadline ??= await soon();
    nonce ??= await wallet.nonce();
    const walletAddress = await wallet.getAddress();
    const request = { chain, chainId, walletAddress, to, value, data, minGas, nonce, deadline, ...options };
    const sig = await sdk.signExecute(request);
    return { sig, deadline, args: [to, value, data, minGas, deadline, sig.v, sig.r, sig.s] };
  }

  // An executeBatch signed by the SDK for the wallet's current nonce. `calls` are { to, value, data }.
  async function signedBatch(wallet, chain, calls, { minGas = 0n, deadline, nonce, ...options } = {}) {
    deadline ??= await soon();
    nonce ??= await wallet.nonce();
    const walletAddress = await wallet.getAddress();
    const request = { chain, chainId, walletAddress, calls, minGas, nonce, deadline, ...options };
    const sig = await sdk.signExecuteBatch(request);
    return { sig, deadline, args: [tuples(sig.calls), minGas, deadline, sig.v, sig.r, sig.s] };
  }

  // A signature from an arbitrary private key, made with plain ethers rather than the SDK.
  async function signWith(pk, wallet, types, message) {
    const domain = {
      name: "HashChainWallet",
      version: "1",
      chainId,
      verifyingContract: await wallet.getAddress(),
    };
    return ethers.Signature.from(await new ethers.Wallet(pk).signTypedData(domain, types, message));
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

  describe("deployment", function () {
    it("starts at the chain's tip, and has exactly the interface the SDK exports", async () => {
      const { wallet, chain } = await deployWallet();
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);
      expect(await wallet.nonce()).to.equal(0n);

      const { abi } = await artifacts.readArtifact("HashChainWallet");
      const fragments = (source) => new ethers.Interface(source).format(true).sort();
      expect(fragments(sdk.HASH_CHAIN_WALLET_ABI)).to.deep.equal(fragments(abi));
      expect(fragments(abi).length).to.equal(sdk.HASH_CHAIN_WALLET_ABI.length);
    });

    it("uses the EIP-712 domain and types the SDK signs", async () => {
      const { wallet, address } = await deployWallet();
      const domain = { name: sdk.DOMAIN_NAME, version: sdk.DOMAIN_VERSION, chainId, verifyingContract: address };
      expect(await wallet.domainSeparator()).to.equal(ethers.TypedDataEncoder.hashDomain(domain));

      const reported = await wallet.eip712Domain();
      expect(reported.fields).to.equal("0x0f");
      expect([reported.name, reported.version]).to.deep.equal([sdk.DOMAIN_NAME, sdk.DOMAIN_VERSION]);
      expect([reported.chainId, reported.verifyingContract]).to.deep.equal([chainId, address]);

      const typeHash = (types, name) => ethers.id(ethers.TypedDataEncoder.from(types).encodeType(name));
      expect(await wallet.EXECUTE_TYPEHASH()).to.equal(typeHash(sdk.EXECUTE_TYPES, "Execute"));
      expect(await wallet.EXECUTE_BATCH_TYPEHASH()).to.equal(typeHash(sdk.EXECUTE_BATCH_TYPES, "ExecuteBatch"));
      expect(await wallet.CALL_TYPEHASH()).to.equal(typeHash(sdk.EXECUTE_BATCH_TYPES, "Call"));
      expect(await wallet.ROTATE_TYPEHASH()).to.equal(typeHash(sdk.ROTATE_TYPES, "RotateTip"));
    });

    it("derives addresses on-chain as the SDK does off-chain", async () => {
      const { wallet, chain } = await deployWallet(5, 2);
      for (let index = 0; index < chain.length; index++) {
        const pk = sdk.getKeyAtIndex(chain, index);
        expect(await wallet.deriveAddress(pk)).to.equal(sdk.deriveAddress(pk));
      }
      // The tip is the address of the key above the chain's top key.
      const { nextPkHex } = sdk.stepForward(sdk.getKeyAtIndex(chain, chain.length - 1));
      expect(await wallet.deriveAddress(nextPkHex)).to.equal(chain.tipAddress);
    });

    it("goes from a master seed through an encrypted keystore to a first payment", async () => {
      const chain = sdk.deriveChain({
        masterSeed: sdk.generateMasterSeed(),
        chainId,
        salt: ethers.id("treasury/0"),
        length: 5,
        checkpointInterval: 2,
      });
      const stored = JSON.stringify(await sdk.encryptChain(chain, "a long passphrase", { scryptN: 2 ** 14 }));

      // Later, from the stored file alone.
      const restored = sdk.verifyChain(await sdk.decryptChain(stored, "a long passphrase"));
      const wallet = await ethers.deployContract("HashChainWallet", [JSON.parse(stored).tipAddress]);
      const address = await wallet.getAddress();
      await relayer.sendTransaction({ to: address, value: ONE });

      const signer = sdk.finalitySigner({ chain: restored, provider: ethers.provider, walletAddress: address });
      const deadline = await soon();
      const sig = await signer.signExecute({ to: recipient.address, value: 5n, deadline });
      await expect(
        wallet.execute(recipient.address, 5n, "0x", 0n, deadline, sig.v, sig.r, sig.s)
      ).to.changeEtherBalance(ethers, recipient, 5n);
    });
  });

  describe("execute", function () {
    it("sends ETH for a signature from the key below the tip, relayed by anyone", async () => {
      const { wallet, chain } = await deployWallet(6);
      const { sig, args } = await signedExecute(wallet, chain, { to: recipient.address, value: ONE });
      expect(sig.keyIndex).to.equal(5);

      const sent = wallet.connect(attacker).execute(...args);
      await expect(sent).to.emit(wallet, "Executed").withArgs(recipient.address, ONE, 0n, sig.signerAddress);
      await expect(sent).to.changeEtherBalances(ethers, [wallet, recipient], [-ONE, ONE]);
      expect(await wallet.currentTip()).to.equal(sig.signerAddress);
      expect(await wallet.nonce()).to.equal(1n);
    });

    it("walks down the chain one key per call, across checkpoints", async () => {
      const { wallet, chain } = await deployWallet(5, 2);
      for (const keyIndex of [4, 3, 2, 1]) {
        const { sig, args } = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });
        expect(sig.keyIndex).to.equal(keyIndex);
        await wallet.execute(...args);
        expect(await wallet.currentTip()).to.equal(sig.signerAddress);
      }
      expect(await wallet.nonce()).to.equal(4n);
    });

    it("calls contracts as the wallet and returns their result", async () => {
      const { wallet, chain, address } = await deployWallet();
      const token = await ethers.deployContract("MockERC20");
      await token.mint(address, 1000n);

      const data = token.interface.encodeFunctionData("transfer", [recipient.address, 400n]);
      const { args } = await signedExecute(wallet, chain, { to: await token.getAddress(), data });
      expect(await wallet.execute.staticCall(...args)).to.equal(ethers.toBeHex(1n, 32));
      await wallet.execute(...args);
      expect(await token.balanceOf(recipient.address)).to.equal(400n);
      expect(await token.balanceOf(address)).to.equal(600n);
    });

    it("accepts a signature made outside the SDK with the same key", async () => {
      const { wallet, chain } = await deployWallet(4);
      const message = { to: recipient.address, value: 7n, data: "0x", minGas: 0n, nonce: 0n, deadline: await soon() };
      const sig = await signWith(sdk.getKeyAtIndex(chain, 3), wallet, sdk.EXECUTE_TYPES, message);
      await wallet.execute(message.to, message.value, message.data, 0n, message.deadline, sig.v, sig.r, sig.s);
      expect(await wallet.nonce()).to.equal(1n);
    });

    it("refuses a spent signature, a stranger's, and one made for another wallet", async () => {
      const { wallet, chain } = await deployWallet();
      const { args } = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });
      await wallet.execute(...args);
      await expect(wallet.execute(...args)).to.be.revertedWithCustomError(wallet, "InvalidChainLink");

      const message = { to: attacker.address, value: 1n, data: "0x", minGas: 0n, nonce: 1n, deadline: await soon() };
      const stranger = await signWith(key(12345n), wallet, sdk.EXECUTE_TYPES, message);
      await expect(
        wallet.execute(message.to, 1n, "0x", 0n, message.deadline, stranger.v, stranger.r, stranger.s)
      ).to.be.revertedWithCustomError(wallet, "InvalidChainLink");

      // Same chain, different contract: the domain keeps one wallet's signature off the other.
      const twin = await ethers.deployContract("HashChainWallet", [chain.tipAddress]);
      const forTwin = await signedExecute(twin, chain, { to: recipient.address });
      const forWallet = await signedExecute(wallet, chain, { to: recipient.address, nonce: 0n });
      await expect(twin.execute(...forWallet.args)).to.be.revertedWithCustomError(twin, "InvalidChainLink");
      await twin.execute(...forTwin.args);
    });

    it("gives no authority to the keys a signature reveals", async () => {
      const { wallet, chain, address } = await deployWallet(5);
      const pending = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });

      // Watching the mempool: the signer's address hashes to the private key of the current tip.
      const signer = ethers.verifyTypedData(
        { name: sdk.DOMAIN_NAME, version: sdk.DOMAIN_VERSION, chainId, verifyingContract: address },
        sdk.EXECUTE_TYPES,
        { to: recipient.address, value: 1n, data: "0x", minGas: 0n, nonce: 0n, deadline: pending.deadline },
        pending.sig
      );
      expect(signer).to.equal(pending.sig.signerAddress);
      const tipKey = keyAbove(signer);
      expect(ethers.computeAddress(tipKey)).to.equal(await wallet.currentTip());

      async function drainWith(pk) {
        const message = {
          to: attacker.address,
          value: ONE,
          data: "0x",
          minGas: 0n,
          nonce: await wallet.nonce(),
          deadline: await soon(),
        };
        const sig = await signWith(pk, wallet, sdk.EXECUTE_TYPES, message);
        return wallet
          .connect(attacker)
          .execute(message.to, message.value, message.data, 0n, message.deadline, sig.v, sig.r, sig.s);
      }

      // Front-running the pending call with the tip's own key fails, and so does using it after.
      await expect(drainWith(tipKey)).to.be.revertedWithCustomError(wallet, "InvalidChainLink");
      await wallet.execute(...pending.args);
      await expect(drainWith(tipKey)).to.be.revertedWithCustomError(wallet, "InvalidChainLink");
      await expect(drainWith(keyAbove(ethers.computeAddress(tipKey)))).to.be.revertedWithCustomError(
        wallet,
        "InvalidChainLink"
      );
      expect(await ethers.provider.getBalance(address)).to.equal(ONE * 10n - 1n);
    });

    it("reverts whole when the call fails, leaving the signature live", async () => {
      const { wallet, chain, address } = await deployWallet();
      const token = await ethers.deployContract("MockERC20");
      const data = token.interface.encodeFunctionData("transfer", [recipient.address, 400n]);
      const { args } = await signedExecute(wallet, chain, { to: await token.getAddress(), data });

      // The token's own revert, Error(string), is carried inside the wallet's error.
      const reason = new ethers.Interface(["error Error(string)"]).encodeErrorResult("Error", [
        "ERC20: transfer amount exceeds balance",
      ]);
      await expect(wallet.execute(...args))
        .to.be.revertedWithCustomError(wallet, "CallFailed")
        .withArgs(reason);
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);
      expect(await wallet.nonce()).to.equal(0n);

      // Nothing was consumed: once the call can succeed, the same signature goes through.
      await token.mint(address, 400n);
      await wallet.connect(attacker).execute(...args);
      expect(await token.balanceOf(recipient.address)).to.equal(400n);
      expect(await wallet.nonce()).to.equal(1n);
    });

    it("holds whoever relays to the gas floor the owner signed", async () => {
      const { wallet, chain } = await deployWallet();
      const minGas = 200_000n;
      const { args } = await signedExecute(wallet, chain, { to: recipient.address, value: 1n, minGas });

      // Far more than a transfer needs, and less than the owner asked for: nothing is spent.
      await expect(wallet.connect(attacker).execute(...args, { gasLimit: 150_000n })).to.be.revertedWithCustomError(
        wallet,
        "InsufficientGas"
      );
      expect(await wallet.nonce()).to.equal(0n);

      // The floor is signed. Submitting a lower one breaks the signature.
      const lowered = args.with(3, 0n);
      await expect(wallet.connect(attacker).execute(...lowered)).to.be.revertedWithCustomError(
        wallet,
        "InvalidChainLink"
      );

      // An honest relayer needs to know nothing: gas estimation lands above the floor by itself.
      expect(await wallet.execute.estimateGas(...args)).to.be.greaterThan(minGas);
      await expect(wallet.connect(attacker).execute(...args)).to.changeEtherBalance(ethers, recipient, 1n);
      expect(await wallet.nonce()).to.equal(1n);

      // The same for a batch, whose floor covers all its calls together.
      const calls = [
        { to: recipient.address, value: 1n },
        { to: attacker.address, value: 2n },
      ];
      const batch = await signedBatch(wallet, chain, calls, { minGas });
      await expect(wallet.executeBatch(...batch.args, { gasLimit: 150_000n })).to.be.revertedWithCustomError(
        wallet,
        "InsufficientGas"
      );
      expect(await wallet.executeBatch.estimateGas(...batch.args)).to.be.greaterThan(minGas);
      await wallet.executeBatch(...batch.args);
      expect(await wallet.nonce()).to.equal(2n);
    });

    it("never calls itself: the SDK will not sign it and the wallet will not run it", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      expect(await rejection(signedExecute(wallet, chain, { to: address }))).to.be.instanceOf(sdk.SelfCallError);
      expect(
        await rejection(signedBatch(wallet, chain, [{ to: recipient.address }, { to: address }]))
      ).to.be.instanceOf(sdk.SelfCallError);

      // Signed by hand with the right keys: a call that carries the next call's signature inside
      // it. Broadcasting it would publish the outer key before the outer call has run.
      const deadline = await soon();
      const inner = { to: recipient.address, value: 5n, data: "0x", minGas: 0n, nonce: 1n, deadline };
      const innerSig = await signWith(sdk.getKeyAtIndex(chain, 4), wallet, sdk.EXECUTE_TYPES, inner);
      const data = wallet.interface.encodeFunctionData("execute", [
        inner.to,
        inner.value,
        inner.data,
        0n,
        deadline,
        innerSig.v,
        innerSig.r,
        innerSig.s,
      ]);
      const outer = { to: address, value: 0n, data, minGas: 0n, nonce: 0n, deadline };
      const outerSig = await signWith(sdk.getKeyAtIndex(chain, 5), wallet, sdk.EXECUTE_TYPES, outer);
      await expect(
        wallet.execute(address, 0n, data, 0n, deadline, outerSig.v, outerSig.r, outerSig.s)
      ).to.be.revertedWithCustomError(wallet, "SelfCall");

      const batch = { calls: [{ to: address, value: 0n, data }], minGas: 0n, nonce: 0n, deadline };
      const batchSig = await signWith(sdk.getKeyAtIndex(chain, 5), wallet, sdk.EXECUTE_BATCH_TYPES, batch);
      await expect(
        wallet.executeBatch(tuples(batch.calls), 0n, deadline, batchSig.v, batchSig.r, batchSig.s)
      ).to.be.revertedWithCustomError(wallet, "SelfCall");
      expect(await wallet.nonce()).to.equal(0n);
    });
  });

  describe("executeBatch", function () {
    it("runs every call in order for one signature, spending one key", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const token = await ethers.deployContract("MockERC20");
      const tokenAddress = await token.getAddress();

      // The wallet holds no tokens: the transfer only works if the mint before it has run.
      const calls = [
        { to: tokenAddress, data: token.interface.encodeFunctionData("mint", [address, 400n]) },
        { to: tokenAddress, data: token.interface.encodeFunctionData("transfer", [recipient.address, 400n]) },
        { to: recipient.address, value: ONE },
      ];
      const { sig, args } = await signedBatch(wallet, chain, calls);
      expect(sig.keyIndex).to.equal(5);
      expect(await wallet.executeBatch.staticCall(...args)).to.deep.equal(["0x", ethers.toBeHex(1n, 32), "0x"]);

      const sent = wallet.connect(attacker).executeBatch(...args);
      await expect(sent).to.emit(wallet, "BatchExecuted").withArgs(0n, 3n, sig.signerAddress);
      await expect(sent).to.changeEtherBalance(ethers, recipient, ONE);
      expect(await token.balanceOf(recipient.address)).to.equal(400n);

      // Three calls, one step down the chain.
      expect(await wallet.currentTip()).to.equal(sig.signerAddress);
      expect(await wallet.nonce()).to.equal(1n);
      const next = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });
      expect(next.sig.keyIndex).to.equal(4);
      await wallet.execute(...next.args);
    });

    it("accepts a batch signature made outside the SDK with the same key", async () => {
      const { wallet, chain } = await deployWallet(4);
      const calls = [
        { to: recipient.address, value: 7n, data: "0x" },
        { to: attacker.address, value: 9n, data: "0x1234" },
      ];
      const message = { calls, minGas: 0n, nonce: 0n, deadline: await soon() };
      const sig = await signWith(sdk.getKeyAtIndex(chain, 3), wallet, sdk.EXECUTE_BATCH_TYPES, message);

      await expect(
        wallet.executeBatch(tuples(calls), 0n, message.deadline, sig.v, sig.r, sig.s)
      ).to.changeEtherBalances(ethers, [recipient, attacker], [7n, 9n]);
      expect(await wallet.nonce()).to.equal(1n);
    });

    it("is all or nothing: a failing call undoes the calls before it and names its index", async () => {
      const { wallet, chain, address } = await deployWallet();
      const token = await ethers.deployContract("MockERC20");
      const calls = [
        { to: recipient.address, value: ONE },
        {
          to: await token.getAddress(),
          data: token.interface.encodeFunctionData("transfer", [recipient.address, 400n]),
        },
      ];
      const { args } = await signedBatch(wallet, chain, calls);

      const reason = new ethers.Interface(["error Error(string)"]).encodeErrorResult("Error", [
        "ERC20: transfer amount exceeds balance",
      ]);
      const before = await ethers.provider.getBalance(recipient.address);
      await expect(wallet.executeBatch(...args))
        .to.be.revertedWithCustomError(wallet, "BatchCallFailed")
        .withArgs(1n, reason);
      expect(await ethers.provider.getBalance(recipient.address)).to.equal(before);
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);
      expect(await wallet.nonce()).to.equal(0n);

      // No key was spent: once the second call can succeed, the same signature runs both.
      await token.mint(address, 400n);
      await wallet.executeBatch(...args);
      expect(await ethers.provider.getBalance(recipient.address)).to.equal(before + ONE);
      expect(await token.balanceOf(recipient.address)).to.equal(400n);
      expect(await wallet.nonce()).to.equal(1n);
    });
  });

  describe("rotateTip", function () {
    it("moves the wallet onto a fresh chain with the last key of the old one", async () => {
      const { wallet, chain, address } = await deployWallet(3, 2);
      let last;
      for (let i = 0; i < 2; i++) {
        last = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });
        await wallet.execute(...last.args);
      }

      // One key left. The SDK keeps it for the rotation.
      const refusal = await rejection(signedExecute(wallet, chain, { to: recipient.address, value: 1n }));
      expect(refusal.message).to.contain("last key");

      const newChain = sdk.generateChain(4, 2, chainId);
      const deadline = await soon();
      const rotation = await sdk.signRotate({
        chain,
        chainId,
        walletAddress: address,
        newChain,
        nonce: await wallet.nonce(),
        deadline,
      });
      expect(rotation.keyIndex).to.equal(0);
      expect(rotation.newTip).to.equal(newChain.tipAddress);
      expect(rotation.nextChainOffset).to.equal(3n);

      const rotate = [rotation.newTip, deadline, rotation.v, rotation.r, rotation.s];
      await expect(wallet.connect(attacker).rotateTip(...rotate))
        .to.emit(wallet, "TipRotated")
        .withArgs(last.sig.signerAddress, newChain.tipAddress, 2n);
      expect(await wallet.currentTip()).to.equal(newChain.tipAddress);
      expect(await wallet.nonce()).to.equal(3n);
      await expect(wallet.rotateTip(...rotate)).to.be.revertedWithCustomError(wallet, "InvalidChainLink");

      // The record the rotation handed back signs from its top key, counting from the offset.
      const next = JSON.parse(JSON.stringify(rotation.nextChain));
      const spend = await signedExecute(wallet, next, { to: recipient.address, value: 1n });
      expect(spend.sig.keyIndex).to.equal(3);
      await wallet.execute(...spend.args);
      expect(await wallet.currentTip()).to.equal(spend.sig.signerAddress);

      // The old chain is finished: its seed key no longer signs for this wallet.
      const message = { newTip: chain.tipAddress, nonce: 4n, deadline: await soon() };
      const old = await signWith(sdk.getKeyAtIndex(chain, 0), wallet, sdk.ROTATE_TYPES, message);
      await expect(
        wallet.rotateTip(message.newTip, message.deadline, old.v, old.r, old.s)
      ).to.be.revertedWithCustomError(wallet, "InvalidChainLink");
    });

    it("can rotate early, from any key of the chain", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const newChain = sdk.generateChain(3, 2, chainId);
      const deadline = await soon();
      const rotation = await sdk.signRotate({ chain, chainId, walletAddress: address, newChain, nonce: 0n, deadline });
      expect(rotation.keyIndex).to.equal(5);
      await wallet.rotateTip(rotation.newTip, deadline, rotation.v, rotation.r, rotation.s);

      const spend = await signedExecute(wallet, rotation.nextChain, { to: recipient.address, value: 1n });
      expect(spend.sig.keyIndex).to.equal(2);
      await wallet.execute(...spend.args);
      expect(await wallet.nonce()).to.equal(2n);
    });
  });

  describe("receiving", function () {
    it("holds ERC-20, ERC-721 and ERC-1155 tokens and sends them on in one batch", async () => {
      const { wallet, chain, address } = await deployWallet();
      const token = await ethers.deployContract("MockERC20");
      const nft = await ethers.deployContract("MockERC721");
      const items = await ethers.deployContract("MockERC1155");

      await token.mint(address, 100n);
      await nft.safeMint(address, 7n);
      await items.mint(address, 1n, 10n);
      await items.mintBatch(address, [2n, 3n], [20n, 30n]);
      expect(await nft.ownerOf(7n)).to.equal(address);
      expect(await items.balanceOf(address, 3n)).to.equal(30n);
      expect(await wallet.supportsInterface("0x150b7a02")).to.equal(true);
      expect(await wallet.supportsInterface("0x4e2312e0")).to.equal(true);

      const to = recipient.address;
      const calls = [
        { to: await token.getAddress(), data: token.interface.encodeFunctionData("transfer", [to, 100n]) },
        {
          to: await nft.getAddress(),
          data: nft.interface.encodeFunctionData("safeTransferFrom(address,address,uint256)", [address, to, 7n]),
        },
        {
          to: await items.getAddress(),
          data: items.interface.encodeFunctionData("safeBatchTransferFrom", [address, to, [1n, 3n], [10n, 30n], "0x"]),
        },
      ];
      const { args } = await signedBatch(wallet, chain, calls);
      await wallet.executeBatch(...args);
      expect(await token.balanceOf(to)).to.equal(100n);
      expect(await nft.ownerOf(7n)).to.equal(to);
      expect(await items.balanceOf(to, 3n)).to.equal(30n);
      expect(await items.balanceOf(address, 2n)).to.equal(20n);
    });
  });

  describe("gas", function () {
    it("stays within its budget", async function () {
      // Coverage runs instrumented bytecode, whose gas says nothing about the wallet's.
      if (globalOptions.coverage) this.skip();
      const { wallet, chain } = await deployWallet(6);
      const gasOf = async (sent) => (await (await sent).wait()).gasUsed;

      const deployment = await wallet.deploymentTransaction().wait();
      const first = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });
      const execute = await gasOf(wallet.execute(...first.args));
      const calls = [1n, 2n, 3n].map((value) => ({ to: recipient.address, value }));
      const batch = await gasOf(wallet.executeBatch(...(await signedBatch(wallet, chain, calls)).args));
      const newChain = sdk.generateChain(2, 1, chainId);
      const deadline = await soon();
      const rotation = await sdk.signRotate({
        chain,
        chainId,
        walletAddress: await wallet.getAddress(),
        newChain,
        nonce: await wallet.nonce(),
        deadline,
      });
      const rotate = await gasOf(wallet.rotateTip(rotation.newTip, deadline, rotation.v, rotation.r, rotation.s));

      if (process.env.REPORT_GAS) {
        console.log(
          `      deployment ${deployment.gasUsed}, execute ${execute}, batch of 3 ${batch}, rotate ${rotate}`
        );
      }
      expect(deployment.gasUsed).to.be.lessThan(GAS_BUDGET.deployment);
      expect(execute).to.be.lessThan(GAS_BUDGET.execute);
      expect(batch).to.be.lessThan(GAS_BUDGET.batch);
      expect(rotate).to.be.lessThan(GAS_BUDGET.rotate);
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
            params = [ethers.toQuantity(node.finalized), params[1]];
          }
          return provider.request({ method, params });
        },
      };
      return node;
    }

    // Signs a 1 wei payment with the guarded signer and relays it.
    async function spend(wallet, signer) {
      const deadline = await soon();
      const sig = await signer.signExecute({ to: recipient.address, value: 1n, deadline });
      await wallet.execute(recipient.address, 1n, "0x", 0n, deadline, sig.v, sig.r, sig.s);
      return sig;
    }

    // Everything the signer can be asked for, to check that all of it is refused.
    async function refusals(signer) {
      const deadline = await soon();
      const attempts = [
        signer.ready(),
        signer.signExecute({ to: recipient.address, deadline }),
        signer.signExecuteBatch({ calls: [{ to: recipient.address }], deadline }),
        signer.signRotate({ newTip: recipient.address, deadline }),
      ];
      return Promise.all(attempts.map(rejection));
    }

    it("reads the nonce from the chain and signs executes, batches and rotations for it", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const signer = sdk.finalitySigner({ chain, provider, walletAddress: address });
      expect(await signer.ready()).to.deep.equal({ chainId, nonce: 0n, keyIndex: 5 });

      const first = await spend(wallet, signer);
      expect([first.nonce, first.keyIndex]).to.deep.equal([0n, 5]);
      expect(await wallet.currentTip()).to.equal(first.signerAddress);

      const deadline = await soon();
      const batch = await signer.signExecuteBatch({
        calls: [
          { to: recipient.address, value: 2n },
          { to: attacker.address, value: 3n },
        ],
        minGas: 120_000n,
        deadline,
      });
      expect([batch.nonce, batch.keyIndex]).to.deep.equal([1n, 4]);
      // The floor the guarded signer was given is the floor it signed.
      await expect(
        wallet.executeBatch(tuples(batch.calls), 0n, deadline, batch.v, batch.r, batch.s)
      ).to.be.revertedWithCustomError(wallet, "InvalidChainLink");
      await wallet.executeBatch(tuples(batch.calls), 120_000n, deadline, batch.v, batch.r, batch.s);

      const newChain = sdk.generateChain(3, 2, chainId);
      const rotation = await signer.signRotate({ newChain, deadline });
      expect([rotation.nonce, rotation.keyIndex, rotation.nextChainOffset]).to.deep.equal([2n, 3, 3n]);
      await wallet.rotateTip(rotation.newTip, deadline, rotation.v, rotation.r, rotation.s);

      // The old chain no longer matches the wallet. The new one does, from the offset on.
      const mismatch = await rejection(signer.ready());
      expect(mismatch.message).to.contain("does not lead to the wallet's tip");
      const onward = sdk.finalitySigner({ chain: rotation.nextChain, provider, walletAddress: address });
      const fourth = await spend(wallet, onward);
      expect([fourth.nonce, fourth.keyIndex]).to.deep.equal([3n, 2]);
      expect(await wallet.nonce()).to.equal(4n);
    });

    it("refuses to sign the next call until the last one is final", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const node = lagging();
      const signer = sdk.finalitySigner({ chain, provider: node, walletAddress: address });

      node.finalized = await ethers.provider.getBlockNumber();
      const first = await spend(wallet, signer);
      const mined = await ethers.provider.getBlockNumber();
      expect(mined).to.equal(node.finalized + 1);

      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      // Blocks on top do not make the call final. Only the finalized block reaching it does.
      await networkHelpers.mine(5);
      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      node.finalized = mined;
      const second = await spend(wallet, signer);
      expect([first.nonce, first.keyIndex]).to.deep.equal([0n, 5]);
      expect([second.nonce, second.keyIndex]).to.deep.equal([1n, 4]);
      expect(await wallet.nonce()).to.equal(2n);
    });

    it("signs again for the same nonce while its call is still pending", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const signer = sdk.finalitySigner({ chain, provider, walletAddress: address });
      const deadline = await soon();

      // Two messages for nonce 0 from one key: a replacement, not a second step. Neither
      // publishes anything the other needs kept secret.
      const original = await signer.signExecute({ to: recipient.address, value: 1n, deadline });
      const replacement = await signer.signExecute({ to: recipient.address, value: 2n, deadline });
      expect([original.nonce, replacement.nonce]).to.deep.equal([0n, 0n]);
      expect(replacement.signerAddress).to.equal(original.signerAddress);

      await wallet.execute(recipient.address, 2n, "0x", 0n, deadline, replacement.v, replacement.r, replacement.s);
      await expect(
        wallet.execute(recipient.address, 1n, "0x", 0n, deadline, original.v, original.r, original.s)
      ).to.be.revertedWithCustomError(wallet, "InvalidChainLink");
    });

    it("refuses while the wallet's own deployment is not final, or no block is", async () => {
      const node = lagging();
      node.finalized = await ethers.provider.getBlockNumber();
      const { wallet, chain, address } = await deployWallet(4);
      const signer = sdk.finalitySigner({ chain, provider: node, walletAddress: address });
      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      node.finalized = null;
      for (const refusal of await refusals(signer)) expect(refusal).to.be.instanceOf(sdk.NotFinalError);

      node.finalized = await ethers.provider.getBlockNumber();
      expect((await spend(wallet, signer)).nonce).to.equal(0n);
    });

    it("counts confirmations where the network has no finalized block", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const signer = sdk.finalitySigner({
        chain,
        provider,
        walletAddress: address,
        finality: { confirmations: 3 },
      });

      // Deployed two blocks ago (the funding transfer came after): three blocks back there is no wallet.
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await networkHelpers.mine(1);
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await networkHelpers.mine(1);
      const first = await spend(wallet, signer);
      expect(first.nonce).to.equal(0n);

      // The call needs three blocks on top of its own.
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await networkHelpers.mine(2);
      expect(await rejection(signer.ready())).to.be.instanceOf(sdk.NotFinalError);
      await networkHelpers.mine(1);
      expect((await spend(wallet, signer)).nonce).to.equal(1n);
    });

    it("takes only a chain bound to this network and standing at the wallet's tip", async () => {
      const { chain, address } = await deployWallet(6);
      const base = { provider, walletAddress: address };
      const ready = (options) => rejection(sdk.finalitySigner({ ...base, ...options }).ready());

      const { chainId: bound, ...unbound } = chain;
      expect(bound).to.equal(String(chainId));
      expect(await ready({ chain: unbound })).to.be.instanceOf(sdk.WrongNetworkError);
      expect(await ready({ chain: { ...chain, chainId: String(chainId + 1n) } })).to.be.instanceOf(
        sdk.WrongNetworkError
      );

      // Right network, but not the chain this wallet was deployed with, or counted from the wrong nonce.
      const stranger = await ready({ chain: sdk.generateChain(6, 4, chainId) });
      expect(stranger.message).to.contain("does not lead to the wallet's tip");
      const shifted = await ready({ chain: { ...chain, length: 5 } });
      expect(shifted.message).to.contain("does not lead to the wallet's tip");

      // An address with no wallet behind it.
      const empty = await rejection(sdk.finalitySigner({ chain, provider, walletAddress: recipient.address }).ready());
      expect(empty.message).to.contain("No wallet at");
      expect(empty).not.to.be.instanceOf(sdk.NotFinalError);

      // Anything short of hard finality is not a rule this signer will work to.
      for (const finality of ["safe", "latest", { confirmations: 0 }, { confirmations: 1.5 }, {}]) {
        expect(() => sdk.finalitySigner({ ...base, chain, finality })).to.throw(TypeError);
      }
      expect(() => sdk.finalitySigner({ chain, walletAddress: address, provider: {} })).to.throw(TypeError);
      expect(await sdk.finalitySigner({ ...base, chain }).ready()).to.deep.equal({
        chainId,
        nonce: 0n,
        keyIndex: 5,
      });
    });

    it("rotates only onto a chain bound to this network, and never calls the wallet itself", async () => {
      const { chain, address } = await deployWallet(6);
      const signer = sdk.finalitySigner({ chain, provider, walletAddress: address });
      const deadline = await soon();

      const elsewhere = sdk.generateChain(3, 2, chainId + 1n);
      const nowhere = sdk.generateChain(3, 2);
      expect(await rejection(signer.signRotate({ newChain: elsewhere, deadline }))).to.be.instanceOf(
        sdk.WrongNetworkError
      );
      expect(await rejection(signer.signRotate({ newChain: nowhere, deadline }))).to.be.instanceOf(
        sdk.WrongNetworkError
      );
      expect(await rejection(signer.signRotate({ newChain: chain, deadline }))).to.be.instanceOf(sdk.InvalidChainError);
      expect(await rejection(signer.signExecute({ to: address, deadline }))).to.be.instanceOf(sdk.SelfCallError);
    });

    it("works the same over an EIP-1193 provider, a BrowserProvider and Hardhat's provider", async () => {
      const finality = { confirmations: 2 };
      for (const rpc of [provider, new ethers.BrowserProvider(provider), ethers.provider]) {
        const { wallet, chain, address } = await deployWallet(5, 2);
        // The funding transfer is one block on top of the deployment. This is the second.
        await networkHelpers.mine(1);
        const signer = sdk.finalitySigner({ chain, provider: rpc, walletAddress: address, finality });
        const deadline = await soon();

        const batch = await signer.signExecuteBatch({
          calls: [
            { to: recipient.address, value: 5n },
            { to: attacker.address, value: 6n },
          ],
          deadline,
        });
        expect([batch.nonce, batch.keyIndex]).to.deep.equal([0n, 4]);
        await expect(
          wallet.executeBatch(tuples(batch.calls), 0n, deadline, batch.v, batch.r, batch.s)
        ).to.changeEtherBalance(ethers, recipient, 5n);

        const wait = { provider: rpc, walletAddress: address, nonce: batch.nonce, finality, pollMs: 20 };
        expect(await rejection(sdk.waitForFinality({ ...wait, timeoutMs: 200 }))).to.be.instanceOf(sdk.NotFinalError);
        await networkHelpers.mine(2);
        expect((await sdk.waitForFinality({ ...wait, timeoutMs: 5000 })).nonce).to.equal(1n);

        const next = await signer.signExecute({ to: recipient.address, value: 1n, deadline });
        expect([next.nonce, next.keyIndex]).to.deep.equal([1n, 3]);
        await wallet.execute(recipient.address, 1n, "0x", 0n, deadline, next.v, next.r, next.s);
        expect(await wallet.nonce()).to.equal(2n);
      }
    });

    it("waitForFinality resolves once the call is final, and gives up after its timeout", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const node = lagging();
      const signer = sdk.finalitySigner({ chain, provider: node, walletAddress: address });

      node.finalized = await ethers.provider.getBlockNumber();
      const first = await spend(wallet, signer);
      const mined = await ethers.provider.getBlockNumber();
      const wait = { provider: node, walletAddress: address, nonce: first.nonce, pollMs: 5 };

      expect(await rejection(sdk.waitForFinality({ ...wait, timeoutMs: 40 }))).to.be.instanceOf(sdk.NotFinalError);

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
      expect(await rejection(sdk.waitForFinality({ ...wait, nonce: 1n, timeoutMs: 20 }))).to.be.instanceOf(
        sdk.NotFinalError
      );
      expect(await rejection(sdk.waitForFinality({ ...wait, nonce: 2n, timeoutMs: 20 }))).to.be.instanceOf(
        sdk.NotFinalError
      );
    });
  });

  describe("what the wallet cannot protect against", function () {
    it("is stuck for good once the last key signs an execute", async () => {
      const { wallet, chain } = await deployWallet(1, 1);
      const final = await signedExecute(wallet, chain, { to: recipient.address, value: 1n, allowFinalKey: true });
      expect(final.sig.keyIndex).to.equal(0);
      await wallet.execute(...final.args);

      // The tip is now addr[0]. Nothing hashes to the seed, so no key is left to sign with.
      const message = { newTip: sdk.generateChain(2, 1).tipAddress, nonce: 1n, deadline: await soon() };
      const seed = await signWith(sdk.getKeyAtIndex(chain, 0), wallet, sdk.ROTATE_TYPES, message);
      await expect(
        wallet.rotateTip(message.newTip, message.deadline, seed.v, seed.r, seed.s)
      ).to.be.revertedWithCustomError(wallet, "InvalidChainLink");
    });

    it("is open to anyone when the next call is signed before the last one is final", async () => {
      const { wallet, chain, address } = await deployWallet(6);
      const fork = await networkHelpers.takeSnapshot();

      const first = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });
      await wallet.execute(...first.args);
      // Mined, not final, and the owner already signs the next call. Publishing it is enough.
      const second = await signedExecute(wallet, chain, { to: recipient.address, value: 1n });

      // A reorg drops the block that held the first call.
      await fork.restore();
      expect(await wallet.nonce()).to.equal(0n);
      expect(await wallet.currentTip()).to.equal(chain.tipAddress);

      // The second signer's address hashes to the first call's key, and nonce 0 is open again.
      const opener = keyAbove(second.sig.signerAddress);
      expect(ethers.computeAddress(opener)).to.equal(first.sig.signerAddress);
      const balance = await ethers.provider.getBalance(address);
      const message = {
        to: attacker.address,
        value: balance,
        data: "0x",
        minGas: 0n,
        nonce: 0n,
        deadline: await soon(),
      };
      const sig = await signWith(opener, wallet, sdk.EXECUTE_TYPES, message);
      await wallet
        .connect(attacker)
        .execute(message.to, message.value, message.data, 0n, message.deadline, sig.v, sig.r, sig.s);
      expect(await ethers.provider.getBalance(address)).to.equal(0n);
    });

    it("is open to anyone when a second wallet on the same chain moves ahead of it", async () => {
      const { wallet: ahead, chain } = await deployWallet(6);
      const behind = await ethers.deployContract("HashChainWallet", [chain.tipAddress]);
      const behindAddress = await behind.getAddress();
      await relayer.sendTransaction({ to: behindAddress, value: ONE });

      // Two ordinary spends from the first wallet publish two signer addresses in its events.
      for (let i = 0; i < 2; i++) {
        const { args } = await signedExecute(ahead, chain, { to: recipient.address, value: 1n });
        await ahead.execute(...args);
      }
      const events = await ahead.queryFilter(ahead.filters.Executed());
      const published = events.map((event) => event.args.newTip);

      // The second address hashes to the key of the first, and that key opens the wallet that
      // has not moved. No secret is involved.
      const opener = keyAbove(published[1]);
      expect(ethers.computeAddress(opener)).to.equal(published[0]);
      const message = { to: attacker.address, value: ONE, data: "0x", minGas: 0n, nonce: 0n, deadline: await soon() };
      const sig = await signWith(opener, behind, sdk.EXECUTE_TYPES, message);
      await behind
        .connect(attacker)
        .execute(message.to, message.value, message.data, 0n, message.deadline, sig.v, sig.r, sig.s);
      expect(await ethers.provider.getBalance(behindAddress)).to.equal(0n);
    });
  });
});
