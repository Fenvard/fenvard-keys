import { ed25519 } from '@noble/curves/ed25519.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { base58 } from '@scure/base';
import { HDKey } from '@scure/bip32';
import { utf8ToBytes, wipe } from '../bytes.ts';
import { assertAccountIndex } from './evm.ts';

const HARDENED_OFFSET = 0x80000000;
const ED25519_CURVE = utf8ToBytes('ed25519 seed');

export interface Slip10Node {
  /** 32-byte ed25519 secret seed. */
  key: Uint8Array;
  chainCode: Uint8Array;
}

/**
 * SLIP-0010 key derivation for ed25519. Every path element is hardened —
 * ed25519 has no non-hardened derivation — so `path` holds plain indexes
 * (44, 501, 0, 0 means m/44'/501'/0'/0').
 */
export function slip10DeriveEd25519(seed: Uint8Array, path: readonly number[]): Slip10Node {
  let I = hmac(sha512, ED25519_CURVE, seed);
  let key = I.slice(0, 32);
  let chainCode = I.slice(32);
  wipe(I);

  for (const index of path) {
    if (!Number.isInteger(index) || index < 0 || index >= HARDENED_OFFSET) {
      throw new Error('SLIP-0010 index out of range');
    }
    const data = new Uint8Array(1 + 32 + 4); // 0x00 || key || ser32(index')
    data.set(key, 1);
    new DataView(data.buffer).setUint32(33, index + HARDENED_OFFSET, false);
    I = hmac(sha512, chainCode, data);
    wipe(data, key, chainCode);
    key = I.slice(0, 32);
    chainCode = I.slice(32);
    wipe(I);
  }
  return { key, chainCode };
}

/**
 * Ways wallets turn a recovery phrase into Solana accounts.
 *
 * - `bip44-change`       m/44'/501'/i'/0'  BIP-44 with Solana's coin type (501,
 *                        SLIP-0044) and SLIP-0010; Solana's own account/change
 *                        scheme and the default of most wallets
 * - `bip44`              m/44'/501'/i'     BIP-44 without the change level, the
 *                        default of some wallets and hardware wallets
 * - `secp256k1-501`      m/501'/i'/0/0     the first Solana web wallets, which ran
 *                        secp256k1 BIP-32 and used the result as an ed25519 seed
 * - `cli`                no path           `solana-keygen`: the first 32 bytes of
 *                        the BIP-39 seed. Has no account number, so only index 0.
 * - `secp256k1-bip44`    m/44'/501'/i'/0/0 secp256k1 BIP-32, the result used as an
 *                        ed25519 seed (as `secp256k1-501` does, on another path).
 *
 * New accounts are always `bip44-change`. The others exist so an imported
 * phrase shows funds that another wallet put on a different path.
 */
export const SOLANA_SCHEMES = ['bip44-change', 'bip44', 'secp256k1-bip44', 'secp256k1-501', 'cli'] as const;
export type SolanaScheme = (typeof SOLANA_SCHEMES)[number];
export const STANDARD_SOLANA_SCHEME: SolanaScheme = 'bip44-change';

export interface SolanaKeyRef {
  scheme: SolanaScheme;
  index: number;
}

export function isSolanaScheme(value: unknown): value is SolanaScheme {
  return (SOLANA_SCHEMES as readonly unknown[]).includes(value);
}

/** Whether a scheme has an account at this index (`cli` only has one). */
export function solanaSchemeHasIndex(scheme: SolanaScheme, index: number): boolean {
  return scheme !== 'cli' || index === 0;
}

/** Human-readable derivation path, for display. */
export function solanaDerivationPath(index: number, scheme: SolanaScheme = STANDARD_SOLANA_SCHEME): string {
  assertAccountIndex(index);
  switch (scheme) {
    case 'bip44-change':
      return `m/44'/501'/${index}'/0'`;
    case 'bip44':
      return `m/44'/501'/${index}'`;
    case 'secp256k1-501':
      return `m/501'/${index}'/0/0`;
    case 'secp256k1-bip44':
      return `m/44'/501'/${index}'/0/0`;
    case 'cli':
      return 'seed';
  }
}

/** 32-byte ed25519 secret seed. The caller owns the buffer and should wipe it. */
export function deriveSolanaSecretKey(
  seed: Uint8Array,
  index: number,
  scheme: SolanaScheme = STANDARD_SOLANA_SCHEME,
): Uint8Array {
  assertAccountIndex(index);
  if (!solanaSchemeHasIndex(scheme, index)) throw new Error('This Solana scheme only has account 0');
  switch (scheme) {
    case 'bip44-change':
    case 'bip44': {
      const node = slip10DeriveEd25519(seed, scheme === 'bip44' ? [44, 501, index] : [44, 501, index, 0]);
      wipe(node.chainCode);
      return node.key;
    }
    case 'secp256k1-501':
    case 'secp256k1-bip44': {
      const root = HDKey.fromMasterSeed(seed);
      const node = root.derive(solanaDerivationPath(index, scheme));
      const key = node.privateKey;
      if (!key) throw new Error('Solana derivation produced no private key');
      const out = Uint8Array.from(key);
      node.wipePrivateData();
      root.wipePrivateData();
      return out;
    }
    case 'cli':
      return seed.slice(0, 32);
  }
}

/** A Solana address is the base58 encoding of the ed25519 public key. */
export function solanaAddressFromSecretKey(secretKey: Uint8Array): string {
  return base58.encode(ed25519.getPublicKey(secretKey));
}

export function deriveSolanaAddress(
  seed: Uint8Array,
  index: number,
  scheme: SolanaScheme = STANDARD_SOLANA_SCHEME,
): string {
  const key = deriveSolanaSecretKey(seed, index, scheme);
  try {
    return solanaAddressFromSecretKey(key);
  } finally {
    wipe(key);
  }
}
