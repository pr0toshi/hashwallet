# HashChainWallet

`HashChainWallet` is a zero-dependency, single-slot smart contract wallet authenticated by a **reverse-consumed ECDSA key chain**. Instead of signing repeatedly with a single static private key, each transaction is signed by the cryptographic predecessor of the wallet's current tip address and advances the tip one step backward down the chain.

Because every signing key is used at most once on-chain and the active tip's own private key is never authorized to sign, the scheme resists mempool front-running and limits key exposure per transaction while requiring only two `ecrecover` calls (~6,000 gas) on EVM chains.

---

## Cryptographic Specification

### 1. Forward Chain Generation (Off-Chain)

Choose a cryptographically secure 256-bit seed $\text{pk}_0 \in [1, N - 1]$, where $N$ is the `secp256k1` curve order:

$$N = \texttt{0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141}$$

For each step $i = 0, 1, \dots, L - 1$, compute the Ethereum address and derive the next private key by hashing the raw 20-byte address:

$$\text{addr}_i = \text{Address}(\text{pk}_i \cdot G)$$

$$\text{pk}_{i+1} = \text{uint256}\big(\text{keccak256}(\text{bytes20}(\text{addr}_i))\big) \bmod N$$

If any $\text{pk}_{i+1} = 0$, abort and pick a new seed. Deploy the contract with the final tip $\text{currentTip} = \text{addr}_L$.

### 2. Reverse Verification (On-Chain)

Transactions consume keys in descending order: transaction $0$ is signed by $\text{pk}_{L-1}$, transaction $1$ by $\text{pk}_{L-2}$, down to $\text{pk}_0$.

1. The caller submits an EIP-712 signature $(v, r, s)$ created by $\text{pk}_{i-1}$.
2. The contract recovers $\text{signer} = \text{ecrecover}(\text{digest}, v, r, s)$, which equals $\text{addr}_{i-1}$.
3. The contract hashes the raw 20-byte `signer` address to reconstruct $\text{pk}_i = \text{keccak256}(\text{abi.encodePacked}(\text{signer})) \bmod N$.
4. The contract derives $\text{addr}_i$ from $\text{pk}_i$ on-chain and asserts $\text{addr}_i == \text{currentTip}$.
5. State updates atomically before the external call: `currentTip = signer` ($\text{addr}_{i-1}$) and `nonce += 1`.

### 3. On-Chain Address Derivation via `ecrecover`

EVM lacks a native `secp256k1` scalar-multiplication precompile. `deriveAddress(uint256 pk)` computes $\text{Address}(k \cdot G)$ in a single `ecrecover` call by exploiting the ECDSA public-key recovery equation:

$$Q = r^{-1}(sR - hG)$$

Setting $h = 0$, $v = 27$, $r = G_x$ (so $R = G$), and $s = (k \cdot G_x) \bmod N$ reduces the formula to:

$$Q = G_x^{-1} \cdot (k \cdot G_x \cdot G - 0) = k \cdot G$$

The precompile returns the exact 20-byte Ethereum address corresponding to $k \cdot G$.

---

## Smart Contract Reference (`HashChainWallet.sol`)

* **Compiler:** Solidity `^0.8.24`
* **Dependencies:** None

### Storage Layout

| Slot | Variable | Type | Size | Description |
|---|---|---|---|---|
| `0` | `currentTip` | `address` | 20 bytes | Active chain tip; next valid signer must hash-derive this address. |
| `0` | `nonce` | `uint96` | 12 bytes | Strictly incrementing replay counter, packed with `currentTip`. |

Packing both mutable fields into slot `0` limits state mutation to a single warm `SSTORE` per transaction.

### Functions

#### `constructor(address initialTip)`
Initializes `currentTip` to `initialTip` ($\text{addr}_L$) and caches the EIP-712 domain separator for the deployment `block.chainid`. Reverts with `ZeroAddress()` if `initialTip == address(0)`.

#### `receive() external payable`
Accepts plain ETH transfers into the smart contract wallet.

#### `execute(address to, uint256 value, bytes calldata data, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external returns (bytes memory result)`
Verifies a predecessor signature over an `Execute` EIP-712 message, advances `currentTip` to the recovered signer, increments `nonce`, and performs a low-level `to.call{value: value}(data)`.

| Parameter | Type | Description |
|---|---|---|
| `to` | `address` | Target contract or recipient address. |
| `value` | `uint256` | Wei amount to forward from the wallet balance. |
| `data` | `bytes` | Calldata payload for `to`. |
| `deadline` | `uint256` | Unix timestamp after which the signature expires. |
| `v`, `r`, `s` | `uint8`, `bytes32`, `bytes32` | EIP-712 signature from $\text{pk}_{i-1}$ with low-$s$ canonical form. |

#### `rotateTip(address newTip, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external`
Replaces `currentTip` with the tip of a newly generated key chain and increments `nonce`. Must be signed by the predecessor of the current tip before the chain reaches index `0`. Reverts with `ZeroAddress()` if `newTip == address(0)`.

#### `deriveAddress(uint256 pk) public pure returns (address)`
Computes the Ethereum address for raw private key `pk` modulo `SECP256K1_N` via the `ecrecover` trick. Reverts with `ZeroPrivateKey()` if `pk % SECP256K1_N == 0`.

#### `domainSeparator() public view returns (bytes32)`
Returns the cached EIP-712 domain separator, or recomputes it dynamically if `block.chainid` changes after a hard fork.

### EIP-712 Typed Data Schema

* **Domain:** `{ name: "HashChainWallet", version: "1", chainId: block.chainid, verifyingContract: address(this) }`
* **`Execute`:** `Execute(address to,uint256 value,bytes data,uint96 nonce,uint256 deadline)`
* **`RotateTip`:** `RotateTip(address newTip,uint96 nonce,uint256 deadline)`

### Events & Errors

| Kind | Signature | Trigger |
|---|---|---|
| Event | `Executed(address indexed to, uint256 value, uint96 indexed nonce, address newTip)` | Emitted after a successful `execute` call. |
| Event | `TipRotated(address indexed oldTip, address indexed newTip, uint96 indexed nonce)` | Emitted after a successful `rotateTip` call. |
| Error | `ZeroAddress()` | `initialTip` or `newTip` is `address(0)`. |
| Error | `ZeroPrivateKey()` | Derived key reduced modulo $N$ equals `0`. |
| Error | `ExpiredDeadline()` | `block.timestamp` is greater than `deadline`. |
| Error | `InvalidSignature()` | `v` is not `27`/`28`, `s` exceeds `SECP256K1_HALF_N`, or `ecrecover` returns `address(0)`. |
| Error | `InvalidChainLink()` | `deriveAddress(keccak256(abi.encodePacked(signer)))` does not match `currentTip`. |
| Error | `CallFailed(bytes reason)` | Downstream `to.call` returned `false`, forwarding revert bytes. |

---

## Off-Chain SDK Reference (`hashChain.mjs`)

* **Runtime:** Node.js 18+
* **Dependency:** `ethers` v6 (`npm install ethers`)

### `generateChain(length = 10_000, checkpointInterval = 1_000)`
Generates a random seed $\text{pk}_0$, iterates `length` forward derivations, and records a checkpoint every `checkpointInterval` steps.

* **Returns:** `{ length, checkpointInterval, tipAddress, checkpoints }`
* **Storage:** `checkpoints` contains raw private keys and must be stored encrypted at rest (equivalent to a hardware/seed backup). Only `tipAddress` is public.

### `getKeyAtIndex(chain, index)`
Recomputes $\text{pk}_{\text{index}}$ in at most `checkpointInterval - 1` steps from the nearest preceding checkpoint. Throws `RangeError` if `index` is outside `[0, chain.length - 1]`.

### `signExecute({ chain, chainId, walletAddress, to, value, data, nonce, deadline })`
Computes `keyIndex = chain.length - 1 - Number(nonce)`, retrieves $\text{pk}_{\text{keyIndex}}$, and signs the EIP-712 `Execute` payload.

* **Returns:** `{ keyIndex, signerAddress, v, r, s }`

### End-to-End Usage

```javascript
import { ethers } from "ethers";
import { generateChain, signExecute } from "./hashChain.mjs";

// 1. Generate a 10,000-tx chain and encrypt/store `chain.checkpoints`
const chain = generateChain(10_000, 1_000);

// 2. Deploy HashChainWallet(chain.tipAddress) and fund the wallet contract
const wallet = new ethers.Contract(walletAddress, ABI, relayerSigner);

// 3. Sign transaction off-chain using the predecessor key for current on-chain nonce
const nonce = await wallet.nonce();
const deadline = BigInt(Math.floor(Date.now() / 1000) + 600);

const { v, r, s } = await signExecute({
  chain,
  chainId: 1n,
  walletAddress,
  to: recipient,
  value: ethers.parseEther("0.1"),
  data: "0x",
  nonce,
  deadline,
});

// 4. Any relayer can submit the signed transaction on-chain
await wallet.execute(recipient, ethers.parseEther("0.1"), "0x", deadline, v, r, s);
```

---

## Security Model & Operational Guidelines

* **Mempool front-running safety:** Observing a pending transaction lets an attacker recover `signer` ($\text{addr}_{i-1}$) and immediately compute $\text{pk}_i$. Because the contract only accepts signatures from $\text{pk}_{i-1}$ to advance past $\text{addr}_i$, knowing $\text{pk}_i$ grants zero authority over the wallet. Forging a competing transaction requires $\text{pk}_{i-1}$, which remains hidden until $\text{addr}_{i-2}$ is revealed in the next transaction.
* **Never fund chain EOA addresses:** Every time transaction $k$ executes, $\text{addr}_{i-1}$ is published on-chain, publicly revealing $\text{pk}_i$. Any ETH or tokens held directly at $\text{addr}_i$ on any EVM network can be swept immediately. Keep all funds inside the `HashChainWallet` contract.
* **256-bit key strengthening:** Hashing the 20-byte address via `keccak256` maps the 160-bit address space uniformly into 256 bits before reducing modulo $N$. Using raw `uint160(signer)` directly as a private key would weaken discrete-log security from $\sim 2^{128}$ to $\sim 2^{80}$ via Pollard's Kangaroo algorithm.
* **Exact byte-packing requirement:** Both Solidity (`abi.encodePacked(signer)`) and JavaScript (`solidityPackedKeccak256(["address"], [addr])`) must hash the unpadded 20-byte address. Switching either side to ABI-padded 32-byte encoding breaks chain verification.
* **Signature malleability & replay protection:** `_verifyChainSignature` enforces EIP-2 low-$s$ ($s \le \text{SECP256K1\_HALF\_N}$), strict $v$ values (`27` or `28`), `deadline`, `nonce`, `block.chainid`, and `address(this)`. `deriveAddress` deliberately skips the low-$s$ check because $(k \cdot G_x) \bmod N$ falls in the upper half of $N$ roughly 50% of the time.
* **Chain rotation & offset tracking:** Reserve index `0` ($\text{pk}_0$) to call `rotateTip(newChain.tipAddress, ...)` before exhausting a chain. After rotating at wallet nonce `chainOffset`, compute subsequent signing indices as:

$$\text{keyIndex} = \text{newChain.length} - 1 - (\text{nonce} - \text{chainOffset})$$

* **Gas overhead:** Verification adds roughly 6,000 gas (two `ecrecover` precompile calls at 3,000 gas each) plus hashing and one warm slot update (`currentTip` + `nonce`), keeping total auth overhead under ~12,000 gas above the inner call.