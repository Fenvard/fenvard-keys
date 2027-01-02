/**
 * Cosmos Hub addresses, against published test vectors.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hex } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { cosmosAddressFromPublicKey } from '../../src/core/chains/cosmos-address.ts';

const KEY = hex.decode('80e81ea269e66a0a05b11236df7919fb7fbeedba87452d667489d7403a02f005');
const FROM = 'cosmos1hsk6jryyqjfhp5dhc55tc9jtckygx0eph6dd02';

describe('Cosmos Hub addresses', () => {
  it('writes the address of a public key', () => {
    expect(cosmosAddressFromPublicKey(secp256k1.getPublicKey(new Uint8Array(32).fill(0x46), true))).toBe('cosmos1hkfq3zahaqkkzx5mjnamwjsfpq2jk7z0emlrvp');
    expect(cosmosAddressFromPublicKey(secp256k1.getPublicKey(KEY, true))).toBe(FROM);
  });
});
