/**
 * NEAR accounts and the account path, against published test vectors.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { describe, expect, it } from 'vitest';
import { deriveChainAddress } from '../../src/core/chains/keys.ts';
import { nearAccountFromPublicKey } from '../../src/core/chains/near-address.ts';
import { mnemonicToSeed } from '../../src/core/mnemonic.ts';

describe('NEAR accounts', () => {
  it('an account is its public key in hex', () => {
    expect(nearAccountFromPublicKey(ed25519.getPublicKey(new Uint8Array(32).fill(0x46)))).toBe('ee93a4f66f8d16b819bb9beb9ffccdfcdc1412e87fee6a324c2a99a1e0e67148');
  });

  it('derives the account of a phrase (m/44’/397’/0’)', () => {
    const seed = mnemonicToSeed('owner erupt swamp room swift final allow unaware hint identify figure cotton');
    expect(deriveChainAddress(seed, 'near', 0)).toMatchObject({ address: 'b8d5df25047841365008f30fb6b30dd820e9a84d869f05623d114e96831f2fbf', path: "m/44'/397'/0'" });
  });
});
