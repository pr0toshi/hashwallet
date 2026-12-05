// Type declarations for hashChain.mjs. The documentation is on the functions themselves, in
// hashChain.mjs: this file only describes their shapes.

import type { Eip1193Provider, Provider, TypedDataField } from "ethers";

/** An integer given as a bigint, a safe-integer number, or a decimal or 0x-prefixed hex string. */
export type Integerish = bigint | number | string;

/** 0x-prefixed hex. */
export type Hex = string;

export declare const SECP256K1_N: bigint;
export declare const DOMAIN_NAME: "HashChainWallet";
export declare const DOMAIN_VERSION: "1";

export declare const EXECUTE_TYPES: { Execute: TypedDataField[] };
export declare const EXECUTE_BATCH_TYPES: { ExecuteBatch: TypedDataField[]; Call: TypedDataField[] };
export declare const ROTATE_TYPES: { RotateTip: TypedDataField[] };

/** Human-readable ABI of HashChainWallet, for `new ethers.Contract(address, HASH_CHAIN_WALLET_ABI, runner)`. */
export declare const HASH_CHAIN_WALLET_ABI: string[];

export declare class WrongNetworkError extends Error {}
export declare class NotFinalError extends Error {}
export declare class InvalidChainError extends Error {}
export declare class SelfCallError extends Error {}

/**
 * A key chain. `checkpoints` holds private keys: `checkpoints[0]` is the seed of the whole chain.
 * The record is plain JSON and survives `JSON.stringify` and `JSON.parse`.
 */
export interface Chain {
  /** The network the chain is bound to, as a decimal string. Absent on an unbound chain. */
  chainId?: string;
  /** Number of signatures the chain is good for. */
  length: number;
  checkpointInterval: number;
  /** `addr[length]`: the address the wallet is deployed with, or rotated to. Public. */
  tipAddress: string;
  /** Private key `pk[i]` for every `i` that is a multiple of `checkpointInterval`. */
  checkpoints: Record<number, Hex>;
  /** Wallet nonce at which this chain took over. Absent, meaning 0, on a wallet's first chain. */
  chainOffset?: number | string;
}

export declare function deriveAddress(pkHex: Hex): string;
export declare function stepForward(pkHex: Hex): { addr: string; nextPkHex: Hex };

export declare function generateMasterSeed(): Hex;
export declare function deriveChainSeed(options: { masterSeed: Hex; chainId: Integerish; salt: Hex }): Hex;
export declare function deriveChain(options: {
  masterSeed: Hex;
  chainId: Integerish;
  salt: Hex;
  length?: number;
  checkpointInterval?: number;
}): Chain;
export declare function chainFromSeed(
  seed: Hex | bigint,
  length?: number,
  checkpointInterval?: number,
  chainId?: Integerish
): Chain;
export declare function generateChain(length?: number, checkpointInterval?: number, chainId?: Integerish): Chain;

export declare function getKeyAtIndex(chain: Chain, index: number): Hex;
export declare function verifyChain<T extends Chain>(chain: T): T;
export declare function signingIndex(chain: Chain, nonce: Integerish, chainOffset?: Integerish): number;

/** One call of a batch. `value` defaults to 0 and `data` to "0x". */
export interface Call {
  to: string;
  value?: Integerish;
  data?: Hex;
}

/** A call of a batch as it was signed, with the defaults filled in. */
export interface SignedCall {
  to: string;
  value: Integerish;
  data: Hex;
}

/** A chain signature, as the wallet's functions take it. */
export interface ChainSignature {
  /** Index of the chain key that signed. */
  keyIndex: number;
  /** Address of that key: the wallet's tip once the call has run. */
  signerAddress: string;
  v: 27 | 28;
  r: Hex;
  s: Hex;
}

export interface SignedBatch extends ChainSignature {
  /** The calls as signed, ready to pass to `executeBatch`. */
  calls: SignedCall[];
}

export interface SignedRotation extends ChainSignature {
  /** The tip the signature covers, checksummed. */
  newTip: string;
  /** The offset to sign with on the new chain from then on. */
  nextChainOffset: bigint;
  /** The new chain carrying that offset, to store in place of the old one. Present when `newChain` was given. */
  nextChain?: Chain;
}

/** What every bare sign function needs to know about the wallet. */
interface WalletContext {
  chain: Chain;
  chainId: Integerish;
  walletAddress: string;
  /** The wallet's current nonce. */
  nonce: Integerish;
  /** Last `block.timestamp` at which the signature is accepted: a Unix time in seconds. */
  deadline: Integerish;
  /** Defaults to `chain.chainOffset`, and to 0 without one. Must agree with it when both are given. */
  chainOffset?: Integerish;
}

export interface ExecuteRequest {
  to: string;
  value?: Integerish;
  data?: Hex;
  /** Least gas the wallet must have left when it makes the call. 0, no floor, by default. */
  minGas?: Integerish;
  deadline: Integerish;
  /** Lets the chain's last key sign this call, which makes it the wallet's last. */
  allowFinalKey?: boolean;
}

export interface ExecuteBatchRequest {
  calls: Call[];
  /** Least gas the wallet must have left when it makes the first call. 0, no floor, by default. */
  minGas?: Integerish;
  deadline: Integerish;
  allowFinalKey?: boolean;
}

export interface RotateRequest {
  /** The chain to move onto. It is verified before anything is signed. */
  newChain?: Chain;
  /** The tip of a chain that is held, and has been verified, somewhere else. */
  newTip?: string;
  deadline: Integerish;
}

export declare function signExecute(request: WalletContext & ExecuteRequest): Promise<ChainSignature>;
export declare function signExecuteBatch(request: WalletContext & ExecuteBatchRequest): Promise<SignedBatch>;
export declare function signRotate(request: WalletContext & RotateRequest): Promise<SignedRotation>;

/** When a block counts as final: the node's "finalized" block, or `confirmations` blocks on top of it. */
export type Finality = "finalized" | { confirmations: number };

/** An ethers v6 Provider or an EIP-1193 provider. */
export type ProviderLike = Provider | Eip1193Provider;

export interface FinalitySigner {
  /** Resolves when signing is allowed. Rejects with `NotFinalError` when it is not. */
  ready(): Promise<{ chainId: bigint; nonce: bigint; keyIndex: number }>;
  signExecute(request: ExecuteRequest): Promise<ChainSignature & { nonce: bigint }>;
  signExecuteBatch(request: ExecuteBatchRequest): Promise<SignedBatch & { nonce: bigint }>;
  signRotate(request: RotateRequest): Promise<SignedRotation & { nonce: bigint }>;
}

export declare function finalitySigner(options: {
  chain: Chain;
  provider: ProviderLike;
  walletAddress: string;
  chainOffset?: Integerish;
  finality?: Finality;
}): FinalitySigner;

export declare function waitForFinality(options: {
  provider: ProviderLike;
  walletAddress: string;
  /** The nonce the call was signed for. */
  nonce: Integerish;
  finality?: Finality;
  pollMs?: number;
  timeoutMs?: number;
}): Promise<{ nonce: bigint; blockNumber: number }>;

/** A chain record encrypted under a password. Plain JSON. Only `cipher.ciphertext` is secret. */
export interface ChainKeystore {
  type: "hashwallet-chain";
  version: 1;
  tipAddress: string;
  /** Null for an unbound chain. */
  chainId: string | null;
  length: number;
  kdf: { name: "scrypt"; N: number; r: number; p: number; salt: Hex };
  cipher: { name: "aes-256-gcm"; iv: Hex; ciphertext: Hex };
}

export declare function encryptChain(
  chain: Chain,
  password: string,
  options?: { scryptN?: number }
): Promise<ChainKeystore>;
export declare function decryptChain(keystore: ChainKeystore | string, password: string): Promise<Chain>;
