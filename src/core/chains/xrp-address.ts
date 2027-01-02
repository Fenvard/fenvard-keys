/**
 * XRP Ledger addresses: RIPEMD-160(SHA-256(compressed public key)) behind a
 * 0x00 byte, in Base58Check with the ledger's own alphabet: "r…".
 *
 * Checked against published test vectors (tests/unit/xrp-address.test.ts).
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { base58xrp } from '@scure/base';

/** Base58Check's four checksum bytes: the start of SHA-256(SHA-256(payload)). */
export const xrpChecksum = (payload: Uint8Array): Uint8Array => sha256(sha256(payload)).subarray(0, 4);

/** Base58Check in the ledger's alphabet. */
export function xrpEncodeCheck(payload: Uint8Array): string {
  return base58xrp.encode(concatBytes(payload, xrpChecksum(payload)));
}

export function xrpAddressFromPublicKey(publicKey: Uint8Array): string {
  const compressed = publicKey.length === 33 ? publicKey : secp256k1.Point.fromBytes(publicKey).toBytes(true);
  return xrpEncodeCheck(concatBytes(Uint8Array.of(0x00), ripemd160(sha256(compressed))));
}
