/**
 * NEAR accounts: the wallet's account is "implicit", the hex of its ed25519
 * public key (64 characters). It comes to life with the first NEAR sent to it.
 *
 * Checked against published test vectors (tests/unit/near-address.test.ts).
 */
import { hex } from '@scure/base';

export function nearAccountFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error('Not an ed25519 public key');
  return hex.encode(publicKey);
}
