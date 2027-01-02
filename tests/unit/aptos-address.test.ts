/**
 * Aptos addresses, against published test vectors.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { hex } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { aptosAddressFromPublicKey } from '../../src/core/chains/aptos-address.ts';

const KEY = hex.decode('5d996aa76b3212142792d9130796cd2e11e3c445a93118c08414df4f66bc60ec');
const ADDRESS = '0x07968dab936c1bad187c60ce4082f307d030d780e91e694ae03aef16aba73f30';

describe('Aptos addresses', () => {
  it('writes the address of a public key', () => {
    expect(aptosAddressFromPublicKey(ed25519.getPublicKey(new Uint8Array(32).fill(0x46)))).toBe('0xce2fd04ac9efa74f17595e5785e847a2399d7e637f5e8179244f76191f653276');
    expect(aptosAddressFromPublicKey(ed25519.getPublicKey(KEY))).toBe(ADDRESS);
  });
});
