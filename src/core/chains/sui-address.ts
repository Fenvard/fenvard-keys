/**
 * Sui addresses: BLAKE2b-256(0x00 ‖ ed25519 public key), written "0x" and 64
 * hex digits.
 *
 * Checked against published test vectors (tests/unit/sui-address.test.ts).
 */
import { blake2b } from '@noble/hashes/blake2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { hex } from '@scure/base';

export function suiAddressFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error('Not an ed25519 public key');
  return `0x${hex.encode(blake2b(concatBytes(Uint8Array.of(0), publicKey), { dkLen: 32 }))}`;
}
