/**
 * Aptos addresses: SHA3-256(ed25519 public key ‖ 0x00), written "0x" and 64
 * hex digits.
 *
 * Checked against published test vectors (tests/unit/aptos-address.test.ts).
 */
import { sha3_256 } from '@noble/hashes/sha3.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { hex } from '@scure/base';

export function aptosAddressFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error('Not an ed25519 public key');
  return `0x${hex.encode(sha3_256(concatBytes(publicKey, Uint8Array.of(0))))}`;
}
