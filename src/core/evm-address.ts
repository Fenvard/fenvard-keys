/**
 * EVM addresses: the EIP-55 checksum, the form a wallet shows them in.
 * No keys here, so the pages can use it as well.
 */
import { keccak_256 } from '@noble/hashes/sha3.js';
import { utf8ToBytes } from './bytes.ts';

export type EvmAddress = `0x${string}`;

/** The EIP-55 form: letters upper or lower case by the address's own hash. */
export function toChecksumAddress(address: string): EvmAddress {
  const hex = address.replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(hex)) throw new Error('Invalid EVM address');
  const hash = keccak_256(utf8ToBytes(hex));
  let out = '0x';
  for (let i = 0; i < hex.length; i++) {
    const byte = hash[i >> 1]!;
    const nibble = i % 2 === 0 ? byte >> 4 : byte & 0x0f;
    out += nibble >= 8 ? hex[i]!.toUpperCase() : hex[i]!;
  }
  return out as EvmAddress;
}
