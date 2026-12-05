# Security

## Status

**HashChainWallet has not been audited by a third party.** It has been reviewed and is tested as described under [Testing](#testing), which is not the same thing. The design is unusual, and an unusual design is where an audit earns its fee. Until there has been one, treat the wallet as experimental and size what it holds accordingly.

## Reporting a vulnerability

Do not open a public issue for anything that could put a wallet at risk.

Report it privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Include the affected file and version, what an attacker needs, and what they gain. A failing test is the best report.

## What the wallet guarantees

Given an owner who follows the rules below, and assuming `keccak256` and secp256k1 hold:

- Only a signature from the one key below the current tip moves the wallet. Keys the chain has already published, the tip's own key included, give no authority.
- A signature runs exactly the call, or batch of calls, it was made for, on the wallet and network it was made for, at the nonce it was made for, no later than its deadline, and at most once.
- A call that fails changes nothing: no key is spent, no funds move.
- Nobody else has any power over the wallet. There is no owner, admin, guardian, upgrade path or `delegatecall`. The account that deploys it and the accounts that relay for it have no rights.

## What the owner must do

A signature publishes its signer's address, and from that address anyone computes the private key of the address above it. So every key above the latest signer is public. The wallet cannot enforce any of the following. Each is demonstrated by a test that breaks it and empties or locks the wallet (`test_Limit_*` in `test/solidity`, and "what the wallet cannot protect against" in `test/e2e`).

1. **One chain, one wallet, one network.** If two wallets hold the same chain, the one that falls behind is open to anyone: the other's transactions publish the keys it is still waiting for. The same wallet address on a second network is a second wallet. `deriveChain` and `generateChain` bind a chain to a chain id, and a bound chain refuses to sign for another.

2. **One call at a time, and wait for finality.** Signing for nonce `k + 1` publishes the key that signed nonce `k`. If the block holding call `k` is then reorganised away, nonce `k` is open again to whoever saw the second signature. Do not sign the next call until the last one is final: about 13 minutes on Ethereum, and whatever the network's finality is elsewhere. `finalitySigner` enforces this against the node it is given. A node that lies about finality defeats it, so use one you trust. Steps that belong together go in one `executeBatch`.

3. **Keep nothing at the chain's own addresses.** `addr[i]` are ordinary accounts whose keys become public as the chain is spent. Funds sent to them, on any network, are taken.

4. **Spend the last key on a rotation.** `pk[0]` is the seed. Nothing hashes to it, so once `addr[0]` is the tip no signature is valid and the wallet is locked for good. Use `pk[0]` to sign `rotateTip` onto a new chain, or earlier. The SDK refuses to spend it on anything else unless told to.

5. **Deploy and rotate only to a tip you can sign for.** The wallet cannot tell a real tip from any other address. Run `verifyChain` on a chain before a wallet depends on it, and confirm the encrypted backup reads back before the wallet is funded.

6. **Guard the chain record like a seed phrase.** A chain record holds the seed and every key after it. It is as sensitive as any wallet's private key, and there is no recovery: a lost keystore or a forgotten password is a lost wallet. The keystore's password is tried offline by whoever holds the file.

## Known limitations

- **The relayer chooses the gas, above a floor that is 0 unless you set it.** Whoever relays a signature decides how much gas the transaction gets, and a signature seen in the mempool can be relayed by anyone first. If the call runs out of gas the whole transaction reverts and nothing is spent. But a target that survives an out-of-gas failure inside itself, for example one that wraps an inner call in `try`/`catch`, can be made to take that path, and the signature is then spent on an outcome the owner did not want. `minGas`, signed with every `execute` and `executeBatch`, is the least gas the wallet must have left when it makes the call: set it when calling such a target, with a margin for the 63/64 of gas each nested call passes on. The wallet checks the floor once, before the first call. It cannot know how much each inner call needs, so a floor set too low protects nothing. `test_Limit_WithoutAFloorARelayerCanStarveTheCallIntoItsFallbackPath` shows the attack, and `testFuzz_Execute_NoGasStarvesAFlooredCall` shows a floor stopping it.

- **A pending signature cannot be withdrawn.** It stays valid until its deadline or until the nonce is used. A call that fails today can be relayed by anyone, later, when it would succeed. Keep deadlines short. To cancel a signature, land a different call for the same nonce. The SDK refuses a deadline that is not a Unix time in seconds, such as one taken from `Date.now()`, which would never expire. The wallet itself accepts any deadline.

- **No off-chain signatures.** The wallet does not implement ERC-1271, so it cannot sign permits, orders or login messages. Its keys are one-time: a signature checked off-chain would stop verifying the moment the wallet made its next call.

- **Not a post-quantum scheme.** A signature in flight exposes the public key that made it. The chain limits what a broken key is worth, to the one nonce it signs for, and does not stop it being broken.

- **Networks.** The constructor refuses to deploy where `ecrecover` does not behave as on Ethereum. It cannot detect a network that changes that behavior later. If a network forks, the wallet exists on both sides with the same chain: use it on one side only, and treat the chain as bound to that side's chain id.

- **Tokens that call back.** Receiving ERC-777 tokens, or any token whose transfer calls the recipient through a hook the wallet does not implement, may fail. ERC-20, ERC-721 and ERC-1155 are covered.

## Testing

- `test/solidity`: unit, fuzz and invariant tests of the contract against a second implementation of the key chain and the EIP-712 hashing. The invariant suite drives a wallet as its owner and as an attacker holding every published key, replaying and altering every broadcast signature, and requires that nothing but the owner's signatures ever moves the tip, the nonce or the funds.
- `test/e2e`: the deployed contract driven by the SDK, including the finality guard against a chain whose finalized block lags its head.
- `test/sdk`: the SDK alone, including the keystore under tampering.

CI runs all of it on every push, and a deep fuzz campaign weekly (`npm run test:deep`).
