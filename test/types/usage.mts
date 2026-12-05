// Compiled, never run: `npm run typecheck` checks src/hashChain.d.mts against the way the SDK is
// meant to be called. A line under @ts-expect-error must fail to compile.

import { ethers } from "ethers";
import {
  HASH_CHAIN_WALLET_ABI,
  EXECUTE_TYPES,
  NotFinalError,
  decryptChain,
  deriveChain,
  encryptChain,
  finalitySigner,
  generateChain,
  generateMasterSeed,
  getKeyAtIndex,
  signExecute,
  signExecuteBatch,
  signRotate,
  signingIndex,
  verifyChain,
  waitForFinality,
  type Chain,
  type ChainKeystore,
  type ChainSignature,
} from "../../src/hashChain.mjs";

declare const provider: ethers.Provider;
declare const injected: ethers.Eip1193Provider;
declare const walletAddress: string;
declare const recipient: string;

const chain: Chain = deriveChain({ masterSeed: generateMasterSeed(), chainId: 1n, salt: ethers.id("treasury/0") });
const keystore: ChainKeystore = await encryptChain(verifyChain(chain), "a long passphrase", { scryptN: 2 ** 17 });
const restored: Chain = await decryptChain(JSON.stringify(keystore), "a long passphrase");
const tip: string = keystore.tipAddress;
const key: string = getKeyAtIndex(restored, signingIndex(restored, 0n));

const wallet = new ethers.Contract(walletAddress, HASH_CHAIN_WALLET_ABI, provider);
const fields: ethers.TypedDataField[] = EXECUTE_TYPES.Execute;

// The guarded signer: nonce and chain id come from the network.
const signer = finalitySigner({ chain: restored, provider, walletAddress });
finalitySigner({ chain: restored, provider: injected, walletAddress, finality: { confirmations: 12 } });
const { nonce, keyIndex } = await signer.ready();
const paid = await signer.signExecute({ to: recipient, value: 1n, minGas: 100_000n, deadline: 1_900_000_000n });
await wallet.execute(recipient, 1n, "0x", 100_000n, 1_900_000_000n, paid.v, paid.r, paid.s);
const final: { nonce: bigint; blockNumber: number } = await waitForFinality({
  provider,
  walletAddress,
  nonce: paid.nonce,
});

const batch = await signer.signExecuteBatch({ calls: [{ to: recipient }, { to: recipient, value: 2 }], deadline: 9 });
await wallet.executeBatch(batch.calls, 0, 9, batch.v, batch.r, batch.s);
await signer.signExecuteBatch({ calls: [{ to: recipient }], minGas: "250000", deadline: 9 });

const rotation = await signer.signRotate({ newChain: generateChain(100, 10, 1n), deadline: "1900000000" });
const next: Chain | undefined = rotation.nextChain;
const offset: bigint = rotation.nextChainOffset;

// The bare sign functions: the caller supplies the nonce and vouches for finality.
const bare: ChainSignature = await signExecute({
  chain,
  chainId: 1,
  walletAddress,
  to: recipient,
  nonce: 0n,
  deadline: 9n,
  allowFinalKey: true,
});
const v: 27 | 28 = bare.v;
await signExecuteBatch({ chain, chainId: "1", walletAddress, calls: [{ to: recipient }], nonce: 0, deadline: 9n });
await signRotate({ chain, chainId: 1n, walletAddress, newTip: recipient, nonce: 0n, deadline: 9n });

const refused: Error = new NotFinalError("not yet");

// @ts-expect-error a call needs a target
await signer.signExecute({ value: 1n, deadline: 9n });
// @ts-expect-error the guarded signer reads the nonce itself
await signer.signExecute({ to: recipient, deadline: 9n, nonce: 0n });
// @ts-expect-error the bare signer cannot
await signExecute({ chain, chainId: 1n, walletAddress, to: recipient, deadline: 9n });
// @ts-expect-error the gas floor is a number of gas
await signer.signExecute({ to: recipient, deadline: 9n, minGas: true });
// @ts-expect-error "safe" is not finality
finalitySigner({ chain, provider, walletAddress, finality: "safe" });
// @ts-expect-error a keystore is not a chain
getKeyAtIndex(keystore, 0);
// @ts-expect-error the password is a string
await encryptChain(chain, 12345678);

export { tip, key, fields, nonce, keyIndex, final, next, offset, v, refused };
