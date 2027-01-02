/**
 * XRP Ledger addresses, against published test vectors.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hex } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { xrpAddressFromPublicKey } from '../../src/core/chains/xrp-address.ts';

describe('XRP addresses', () => {
  it('writes the address of a public key', () => {
    expect(xrpAddressFromPublicKey(secp256k1.getPublicKey(new Uint8Array(32).fill(0x46), true))).toBe('rJHMeqKu8Ep7Fazx8MQG6JunaafBXz93YQ');
    expect(xrpAddressFromPublicKey(secp256k1.getPublicKey(hex.decode('a5576c0f63da10e584568c8d134569ff44017b0a249eb70657127ae04f38cc77'), true))).toBe('rfxdLwsZnoespnTDDb1Xhvbc8EFNdztaoq');
  });
});
