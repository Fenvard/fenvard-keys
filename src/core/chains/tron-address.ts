/**
 * Tron addresses: Ethereum's (the last 20 bytes of the Keccak-256 hash of the
 * public key) behind a 0x41 byte, written in Base58Check: "T…".
 *
 * Checked against published test vectors (tests/unit/tron-address.test.ts).
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { createBase58check } from '@scure/base';

const base58check = createBase58check(sha256);

export const TRON_ADDRESS_PREFIX = 0x41;

export function tronAddressFromPublicKey(publicKey: Uint8Array): string {
  const uncompressed = publicKey.length === 65 ? publicKey : secp256k1.Point.fromBytes(publicKey).toBytes(false);
  const hash = keccak_256(uncompressed.subarray(1));
  const payload = new Uint8Array(21);
  payload[0] = TRON_ADDRESS_PREFIX;
  payload.set(hash.subarray(12), 1);
  return base58check.encode(payload);
}
