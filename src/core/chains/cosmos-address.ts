/**
 * Cosmos Hub addresses ("cosmos1…"): bech32 of RIPEMD-160(SHA-256(compressed
 * public key)).
 *
 * Checked against published test vectors (tests/unit/cosmos-address.test.ts).
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bech32 } from '@scure/base';

export const COSMOS_PREFIX = 'cosmos';

export function cosmosAddressFromPublicKey(publicKey: Uint8Array): string {
  const compressed = publicKey.length === 33 ? publicKey : secp256k1.Point.fromBytes(publicKey).toBytes(true);
  return bech32.encode(COSMOS_PREFIX, bech32.toWords(ripemd160(sha256(compressed))));
}
