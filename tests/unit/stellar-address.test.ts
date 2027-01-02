/**
 * Stellar addresses and the account path, against published test vectors.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { hex } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { deriveChainAddress } from '../../src/core/chains/keys.ts';
import { stellarAddressFromPublicKey } from '../../src/core/chains/stellar-address.ts';
import { mnemonicToSeed } from '../../src/core/mnemonic.ts';

const KEY = hex.decode('59a313f46ef1c23a9e4f71cea10fc0c56a2a6bb8a4b9ea3d5348823e5a478722');
const FROM = 'GAE2SZV4VLGBAPRYRFV2VY7YYLYGYIP5I7OU7BSP6DJT7GAZ35OKFDYI';

describe('Stellar addresses', () => {
  it('writes the address of a public key', () => {
    expect(stellarAddressFromPublicKey(ed25519.getPublicKey(new Uint8Array(32).fill(0x46)))).toBe('GDXJHJHWN6GRNOAZXON6XH74ZX6NYFAS5B7642RSJQVJTIPA4ZYUQLEB');
    expect(stellarAddressFromPublicKey(ed25519.getPublicKey(KEY))).toBe(FROM);
  });

  it('derives accounts on SEP-0005 paths (m/44’/148’/i’)', () => {
    // SEP-0005's first test vector: its 12 words, account 0 and 1.
    const seed = mnemonicToSeed('illness spike retreat truth genius clock brain pass fit cave bargain toe');
    expect(deriveChainAddress(seed, 'stellar', 0).address).toBe('GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6');
    expect(deriveChainAddress(seed, 'stellar', 1).address).toBe('GBAW5XGWORWVFE2XTJYDTLDHXTY2Q2MO73HYCGB3XMFMQ562Q2W2GJQX');
  });
});
