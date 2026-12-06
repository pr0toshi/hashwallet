# HashChainWallet

A smart contract wallet that is opened by a chain of one-time ECDSA keys instead of one long-lived key, with the SDK that builds the chain and signs for it.

Every call the wallet makes is authorised by a key that is good for that one call and is never accepted again. The wallet stores a single address, and no public key of an unspent key is ever on-chain.

> **Not audited.** The contract has had no third-party audit. Read [SECURITY.md](SECURITY.md) before it holds anything you would mind losing.

## How it works

The owner builds a chain off-chain from a secret seed `pk[0]`:

```
addr[i]   = address(pk[i])
pk[i + 1] = keccak256(bytes20(addr[i])) mod N        N = order of secp256k1
```

The wallet is deployed holding `addr[L]`, the tip of a chain of length `L`. Keys are spent backward: the call for nonce 0 is signed by `pk[L - 1]`, the next by `pk[L - 2]`, down to `pk[0]`.

The wallet accepts an [EIP-712](https://eips.ethereum.org/EIPS/eip-712) signature when the recovered signer's address hashes to the private key of its current tip. It then makes the signer the new tip. Going up the chain is one hash, so the check is cheap. Going down means inverting `keccak256` and a public key derivation, so a signature tells nobody how to make the next one.

The wallet has no elliptic curve multiplication to call, so it turns a private key into an address with one `ecrecover` call: with message hash 0, `r = Gx` and `s = k * Gx mod N`, the precompile returns the address of `k * G`.

Anyone may relay a signature. The wallet never looks at `msg.sender`.

## The four rules

A signature publishes its signer's address, and with it every key above that one in the chain. The wallet cannot enforce what follows from that, so the owner must. Breaking any of these loses the wallet.

| Rule                                                                                      | Why                                                                                                                                           | What the SDK does about it                                                                         |
| ----------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| **One chain, one wallet, one network.**                                                   | A second wallet on the same hashchain is open to anyone once the first has moved two steps past it. A wallet on another network counts.           | Chains are bound to a chain id and refuse to sign for any other.                                   |
| **One call at a time.** Sign for nonce `k + 1` only once the call for nonce `k` is final. | The second signature publishes the key that signed the first. If a reorg drops the first call, whoever holds that key spends from the wallet. | `finalitySigner` reads the nonce from the network and signs only when every earlier call is final. |
| **Keep nothing at the chain's own addresses.**                                            | Their private keys become public.                                                                                                             | Nothing. Send funds to the wallet contract only.                                                   |
| **Spend the last key, `pk[0]`, on `rotateTip`.**                                          | Nothing hashes to the seed. After any other use of `pk[0]` no signer is left and the wallet is locked for good.                               | `signExecute` and `signExecuteBatch` refuse the last key unless told `allowFinalKey: true`.        |

Two more things cannot be checked on-chain: the tip a wallet is deployed with, and the tip it is rotated to. A wallet holding an address that no chain of yours leads to can never be spent from. `verifyChain` walks a chain end to end, and `signRotate` runs it on the new chain before signing.

## Quick start

Node.js 22.10 or later.

```bash
git clone https://github.com/pr0toshi/hashwallet.git
cd hashwallet
npm ci
npm run check        # formatting, types and every test
```

### 1. Create a chain

```bash
npm run chain:new -- --chain-id 1 --out treasury.keystore.json
```

This generates a chain of 10,000 keys bound to chain id 1, encrypts it under a password you type (scrypt, then AES-256-GCM), and prints the tip address. The keystore is the only copy of the keys. Back it up, and keep the password somewhere else, before the wallet holds anything.

### 2. Deploy the wallet

```bash
npx hardhat keystore set HASHWALLET_RPC_URL        # or export it
npx hardhat keystore set HASHWALLET_DEPLOYER_KEY   # any funded account: it gets no rights over the wallet

HASHWALLET_KEYSTORE=treasury.keystore.json npm run deploy -- --network target
```

The script reads the tip and the chain id from the public part of the keystore, with no password, and refuses a keystore made for another network. Without `--network` it deploys to a throwaway in-process chain, which is a dry run. It prints the command that verifies the source on a block explorer.

Deployment costs about 1.03M gas.

### 3. Sign and send

```bash
npm install github:pr0toshi/hashwallet ethers
```

```js
import { readFile } from "node:fs/promises";
import { ethers } from "ethers";
import { HASH_CHAIN_WALLET_ABI, decryptChain, verifyChain, finalitySigner, waitForFinality } from "hashwallet";

const provider = new ethers.JsonRpcProvider(process.env.RPC_URL);
const relayer = new ethers.Wallet(process.env.RELAYER_KEY, provider); // pays gas, has no rights
const walletAddress = "0x...";

const chain = verifyChain(await decryptChain(await readFile("treasury.keystore.json", "utf8"), password));
const wallet = new ethers.Contract(walletAddress, HASH_CHAIN_WALLET_ABI, relayer);
const signer = finalitySigner({ chain, provider, walletAddress });

// One payment. The signer reads the nonce itself and refuses if an earlier call is not final.
const deadline = BigInt(Math.floor(Date.now() / 1000) + 600);
const sig = await signer.signExecute({ to: recipient, value: ethers.parseEther("0.1"), deadline });
await wallet.execute(recipient, ethers.parseEther("0.1"), "0x", 0n, deadline, sig.v, sig.r, sig.s);

// Wait for it to be final before signing anything else: about 13 minutes on Ethereum.
await waitForFinality({ provider, walletAddress, nonce: sig.nonce });

// Several steps in one signature, all or nothing. `minGas` is the least gas the wallet must
// have left when it starts on them, whoever relays the signature.
const minGas = 400_000n;
const batch = await signer.signExecuteBatch({
  calls: [
    { to: token, data: erc20.encodeFunctionData("approve", [router, amount]) },
    { to: router, data: swapCalldata },
  ],
  minGas,
  deadline,
});
await wallet.executeBatch(batch.calls, minGas, deadline, batch.v, batch.r, batch.s);
```

The fourth argument of `execute`, and the second of `executeBatch`, is that gas floor. `0n` sets none, which is right for a plain transfer. See [the gas floor](#the-gas-floor) for when to set one.

### 4. Rotate before the chain runs out

```js
import { writeFile } from "node:fs/promises";
import { generateChain, encryptChain } from "hashwallet";

const newChain = generateChain(10_000, 1_000, 1n);
const rotation = await signer.signRotate({ newChain, deadline });

// Store the new chain before the rotation is sent. After it, this is the only chain that signs.
await writeFile("treasury-2.keystore.json", JSON.stringify(await encryptChain(rotation.nextChain, password)));
await wallet.rotateTip(rotation.newTip, deadline, rotation.v, rotation.r, rotation.s);
```

`signRotate` walks both chains first, to prove that the new one leads to its tip and shares no key with the old one. That takes several seconds for chains of 10,000 keys. `rotation.nextChain` is the new chain carrying the nonce at which it takes over. Make the next `finalitySigner` from it.

## The contract

[`contracts/HashChainWallet.sol`](contracts/HashChainWallet.sol): Solidity 0.8.38, no dependencies, one storage slot (`currentTip` and `nonce` packed together). It is not upgradeable and has no owner, no admin and no `delegatecall`.

| Function                                                | What it does                                                                                            |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `execute(to, value, data, minGas, deadline, v, r, s)`   | Runs one call for a chain signature. Returns what the call returned.                                    |
| `executeBatch(calls, minGas, deadline, v, r, s)`        | Runs several calls in order for one signature and one key. All or nothing.                              |
| `rotateTip(newTip, deadline, v, r, s)`                  | Moves the wallet onto a fresh chain.                                                                    |
| `currentTip()`, `nonce()`                               | The wallet's state.                                                                                     |
| `deriveAddress(pk)`                                     | Address of a private key, by the `ecrecover` construction above.                                        |
| `domainSeparator()`, `eip712Domain()`                   | The EIP-712 domain ([ERC-5267](https://eips.ethereum.org/EIPS/eip-5267)). Follows `block.chainid`.      |
| `supportsInterface`, `onERC721Received`, `onERC1155...` | Lets the wallet receive ERC-721 and ERC-1155 tokens sent safely. Plain ETH arrives through `receive()`. |

What to know about its behavior:

- **A failed call spends nothing.** If the call reverts, or any call of a batch does, the whole transaction reverts. No key is spent and the signature stays valid until its `deadline`, so keep deadlines short.
- **The owner sets a gas floor.** `minGas` is signed with the call. With less gas than that left when the wallet makes the call, it reverts with `InsufficientGas()`. See [the gas floor](#the-gas-floor).
- **The wallet never calls itself.** `execute` and `executeBatch` revert with `SelfCall()` when a target is the wallet.
- **Signatures are bound** to the wallet's address, the chain id, the nonce and a deadline. High-`s` signatures and `v` other than 27 or 28 are rejected.
- **The constructor checks the network.** It reverts with `UnsupportedEcrecover()` on a network whose `ecrecover` precompile does not behave as Ethereum's does.

Signed messages:

```
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)    name "HashChainWallet", version "1"

Execute(address to,uint256 value,bytes data,uint256 minGas,uint96 nonce,uint256 deadline)
ExecuteBatch(Call[] calls,uint256 minGas,uint96 nonce,uint256 deadline)Call(address to,uint256 value,bytes data)
RotateTip(address newTip,uint96 nonce,uint256 deadline)
```

Gas, measured by the test suite on the production build:

| Operation                       | Gas       |
| ------------------------------- | --------- |
| Deployment                      | 1,032,581 |
| `execute`, an ETH transfer      | 48,817    |
| `executeBatch`, three transfers | 72,460    |
| `rotateTip`                     | 37,787    |

### The gas floor

Whoever relays a signature chooses how much gas the transaction gets, and a signature waiting in the mempool can be relayed by anyone. A call that runs out of gas reverts the whole transaction and spends nothing. But some contracts survive running out of gas inside themselves: they make an inner call, catch its failure and carry on down a fallback path. Given too little gas, such a contract returns normally having done something the owner did not ask for, and the signature is spent on it.

`minGas` is the owner's answer. It is part of the signed message, and the wallet reverts unless at least that much gas is left when it makes the call, or the first call of a batch. A relayer can give more and never less.

- Leave it at 0 for transfers and for targets that either do the job or revert.
- Otherwise set it to the gas the calls need plus a margin: a call passes on at most 63/64 of the gas it has, at every level of nesting. Measure the need with plenty of gas. `eth_estimateGas` looks for the least gas that does not revert, which for such a target can be the cost of the fallback path.
- A relayer needs to know nothing about it. Gas estimation for the wallet's transaction lands above the floor by itself.

The build is pinned in [`hardhat.config.js`](hardhat.config.js): solc 0.8.38, IR pipeline, 200 optimizer runs, EVM version `paris`, so the bytecode holds no `PUSH0`, `MCOPY` or transient storage and deploys on networks behind Ethereum's latest fork.

## The SDK

[`src/hashChain.mjs`](src/hashChain.mjs): one ES module on ethers v6, for Node.js and browsers, with types in [`src/hashChain.d.mts`](src/hashChain.d.mts). Each function is documented where it is defined.

| Export                                                                          | Use                                                                                                    |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `generateChain(length, checkpointInterval, chainId)`                            | A chain from a fresh random seed.                                                                      |
| `generateMasterSeed()`, `deriveChain({ masterSeed, chainId, salt })`            | Chains for many wallets and networks from one master seed. A new `salt` for every wallet and rotation. |
| `verifyChain(chain)`                                                            | Proves a chain record leads from its seed to its tip. Run it on anything restored from a backup.       |
| `encryptChain(chain, password)`, `decryptChain(keystore, password)`             | The keystore: scrypt and AES-256-GCM, with the public fields authenticated.                            |
| `finalitySigner({ chain, provider, walletAddress, finality })`                  | The signer to use. Reads the nonce, enforces finality, checks the chain against the wallet's tip.      |
| `waitForFinality({ provider, walletAddress, nonce })`                           | Resolves once the call for `nonce` is final.                                                           |
| `signExecute`, `signExecuteBatch`, `signRotate`                                 | The bare signers. They check no chain state: for callers that establish finality some other way.       |
| `getKeyAtIndex`, `signingIndex`, `stepForward`, `deriveAddress`                 | Chain arithmetic.                                                                                      |
| `HASH_CHAIN_WALLET_ABI`, `EXECUTE_TYPES`, `EXECUTE_BATCH_TYPES`, `ROTATE_TYPES` | The wallet's ABI and EIP-712 types.                                                                    |

A chain record holds private keys at every `checkpointInterval`-th index, the seed among them, and signs for any index in at most `checkpointInterval - 1` hashes. It is plain JSON. Never store one unencrypted.

`finality` is `"finalized"` by default, which waits for the node's finalized block. On a network without one, pass `{ confirmations: n }`. The signer is only as honest as the node it asks: point it at one you trust.

## Development

```bash
npm test                 # everything below except the deep run
npm run test:sdk         # src/hashChain.mjs alone, with node:test
npm run test:solidity    # the contract: unit, fuzz (2,000 runs) and invariant tests
npm run test:e2e         # the contract driven by the SDK on a local chain
npm run test:scripts     # scripts/new-chain.js and scripts/deploy.js, run as an operator runs them
npm run test:deep        # fuzz at 200,000 runs and a longer invariant campaign
npm run coverage
npm run typecheck        # src/hashChain.d.mts against test/types/usage.mts
npm run format           # prettier, for JavaScript and Solidity
npm run build            # the production build
```

The key chain and the EIP-712 hashing are implemented three times, in the contract, in the SDK and in [`test/solidity/ChainSigner.sol`](test/solidity/ChainSigner.sol), and the tests hold each against the others. The tests under "what the wallet cannot protect against" and `test_Limit_*` show each of the four rules being broken and the wallet being emptied or locked: they are the threat model in executable form.

CI runs `npm run check` on Node.js 22 and 24 for every push and pull request, and the deep run weekly.

## License

[MIT](LICENSE)
