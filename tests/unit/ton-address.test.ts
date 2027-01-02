/**
 * TON addresses (the standard v4R2 wallet), against published test vectors.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { describe, expect, it } from 'vitest';
import { formatTonAddress, tonAddressFromPublicKey, tonStateInit } from '../../src/core/chains/ton-address.ts';

describe('TON addresses', () => {
  it('writes the v4R2 address of a public key', () => {
    expect(tonAddressFromPublicKey(ed25519.getPublicKey(new Uint8Array(32).fill(0x46)))).toBe('UQAoYT8nMLfeNh6h0uIoK_wLm9JkvxiGxJDr6GRXJGu2Zked');
  });

  it('writes an address bounceable and not, from the same state hash', () => {
    const publicKey = ed25519.getPublicKey(new Uint8Array(32).fill(0x46));
    const hash = tonStateInit(publicKey).hash();
    const bounceable = formatTonAddress({ workchain: 0, hash }, true);
    const plain = formatTonAddress({ workchain: 0, hash }, false);
    expect(plain).toBe(tonAddressFromPublicKey(publicKey));
    expect(bounceable.startsWith('EQ')).toBe(true);
    expect(plain.startsWith('UQ')).toBe(true);
    expect(bounceable.slice(2, 46)).not.toBe(plain.slice(2, 46));
  });
});
