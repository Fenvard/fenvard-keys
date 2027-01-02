import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { HDKey } from '@scure/bip32';
import { bytesToHex, wipe } from '../bytes.ts';

import { type EvmAddress, toChecksumAddress } from '../evm-address.ts';

export type { EvmAddress };
export { toChecksumAddress };

/**
 * Ways wallets turn a recovery phrase into EVM accounts. All of them use the
 * BIP-44 layout with Ethereum's registered coin type (60, SLIP-0044); they
 * differ in which level counts the accounts.
 *
 * - `bip44`          m/44'/60'/0'/0/i   the de facto standard of software wallets
 * - `bip44-account`  m/44'/60'/i'/0/0   the account number at the account level,
 *                                       as some hardware wallet apps count them
 * - `legacy`         m/44'/60'/0'/i     older wallets
 *
 * New accounts are always `bip44`. The others exist so an imported phrase
 * shows funds that another wallet put on a different path.
 */
export const EVM_SCHEMES = ['bip44', 'bip44-account', 'legacy'] as const;
export type EvmScheme = (typeof EVM_SCHEMES)[number];
export const STANDARD_EVM_SCHEME: EvmScheme = 'bip44';

export interface EvmKeyRef {
  scheme: EvmScheme;
  index: number;
}

export function isEvmScheme(value: unknown): value is EvmScheme {
  return (EVM_SCHEMES as readonly unknown[]).includes(value);
}

export function evmDerivationPath(index: number, scheme: EvmScheme = STANDARD_EVM_SCHEME): string {
  assertAccountIndex(index);
  switch (scheme) {
    case 'bip44':
      return `m/44'/60'/0'/0/${index}`;
    case 'bip44-account':
      return `m/44'/60'/${index}'/0/0`;
    case 'legacy':
      return `m/44'/60'/0'/${index}`;
  }
}

/** 32-byte secp256k1 private key. The caller owns the buffer and should wipe it. */
export function deriveEvmPrivateKey(
  seed: Uint8Array,
  index: number,
  scheme: EvmScheme = STANDARD_EVM_SCHEME,
): Uint8Array {
  const root = HDKey.fromMasterSeed(seed);
  const node = root.derive(evmDerivationPath(index, scheme));
  const key = node.privateKey;
  if (!key) throw new Error('EVM derivation produced no private key');
  const out = Uint8Array.from(key);
  node.wipePrivateData();
  root.wipePrivateData();
  return out;
}

export function evmAddressFromPrivateKey(privateKey: Uint8Array): EvmAddress {
  const uncompressed = secp256k1.getPublicKey(privateKey, false); // 0x04 || X || Y
  const hash = keccak_256(uncompressed.subarray(1));
  return toChecksumAddress(bytesToHex(hash.subarray(12)));
}

export function deriveEvmAddress(
  seed: Uint8Array,
  index: number,
  scheme: EvmScheme = STANDARD_EVM_SCHEME,
): EvmAddress {
  const key = deriveEvmPrivateKey(seed, index, scheme);
  try {
    return evmAddressFromPrivateKey(key);
  } finally {
    wipe(key);
  }
}

/** EIP-55 mixed-case checksum. Accepts 40 hex characters with or without 0x. */
export function assertAccountIndex(index: number): void {
  if (!Number.isInteger(index) || index < 0 || index >= 0x80000000) {
    throw new Error('Account index out of range');
  }
}
