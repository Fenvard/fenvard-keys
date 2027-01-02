/**
 * Sui addresses, against published test vectors.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { hex } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { suiAddressFromPublicKey } from '../../src/core/chains/sui-address.ts';

const KEY = hex.decode('3823dce5288ab55dd1c00d97e91933c613417fdb282a0b8b01a7f5f5a533b266');

describe('Sui addresses', () => {
  it('writes the address of a public key', () => {
    expect(suiAddressFromPublicKey(ed25519.getPublicKey(new Uint8Array(32).fill(0x46)))).toBe('0x870deb25d5c0a4d7250d52d5cd58dacca2d51eb2a120a979b13384cd52e21e1b');
    expect(suiAddressFromPublicKey(ed25519.getPublicKey(KEY))).toBe('0xd575ad7f18e948462a5cf698f564ef394a752a71fec62493af8a055c012c0d50');
  });
});
