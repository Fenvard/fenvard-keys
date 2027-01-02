/**
 * Tron addresses and the account path, against published test vectors.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hex } from '@scure/base';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { deriveChainAddress } from '../../src/core/chains/keys.ts';
import { tronAddressFromPublicKey } from '../../src/core/chains/tron-address.ts';
import { mnemonicToSeed } from '../../src/core/mnemonic.ts';

const KEY = hex.decode('2d8f68944bdbfbc0769542fba8fc2d2a3de67393334471624364c7006da2aa54');
const FROM = 'TJRyWwFs9wTFGZg3JbrVriFbNfCug5tDeC';

describe('Tron addresses', () => {
  it('writes the address of a public key, uncompressed or compressed', () => {
    expect(tronAddressFromPublicKey(secp256k1.getPublicKey(KEY, false))).toBe(FROM);
    expect(tronAddressFromPublicKey(secp256k1.getPublicKey(hex.decode('be88df1d0bf30a923cb39c3bb953178baaf3726e8d3ce81e7c8462e046e0d835'), true))).toBe('THRF3GuPnvvPzKoaT8pJex5XHmo8NNbCb3');
  });

  it('derives an account on the usual Tron path', () => {
    expect(tronAddressFromPublicKey(secp256k1.getPublicKey(new Uint8Array(32).fill(0x46), false))).toBe('TQLCsShbQNXMTVCjprY64qZmEA4rBarpQp');
    const seed = mnemonicToSeed('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about');
    const node = HDKey.fromMasterSeed(seed).derive("m/44'/195'/0'/0/1");
    expect(deriveChainAddress(seed, 'tron', 1)).toMatchObject({ address: tronAddressFromPublicKey(node.publicKey!), path: "m/44'/195'/0'/0/1" });
  });
});
