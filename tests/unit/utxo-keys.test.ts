/**
 * Keys and addresses of Bitcoin and the coins built like it (Litecoin,
 * Dogecoin, Bitcoin Cash, Dash, transparent Zcash), from a recovery phrase,
 * against published vectors: BIP-44/49/84/86 for Bitcoin, and for the
 * others published vectors made with a public test phrase and the
 * passphrase the BIP-39 test vectors use. Sending and signing are tested
 * with the rest of the extension.
 */
import { hex } from '@scure/base';
import { createBase58check } from '@scure/base';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import { UtxoKeyDeriver, bitcoinAddresses, deriveBitcoinAccountKeys, deriveBitcoinPrivateKey } from '../../src/core/derive/bitcoin.ts';
import { mnemonicToSeed } from '../../src/core/mnemonic.ts';
import { utxoPayment } from '../../src/core/utxo/payment.ts';

// The public test phrase of BIP-84, BIP-86 and friends: holds nothing, known to everyone.
const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
// The public test phrase of those vectors: holds nothing, known to everyone.
const PHRASE = 'ripple scissors kick mammal hire column oak again sun offer wealth tomorrow wagon turn fatal';
const seed = mnemonicToSeedSync(PHRASE, 'TREZOR');
const deriver = new UtxoKeyDeriver(seed);

/** The chain code and key inside an extended key, whatever its version bytes ("zpub", "dgub", ...). */
function keyData(extended: string): string {
  const payload = createBase58check(sha256).decode(extended);
  return hex.encode(payload.subarray(13, 78));
}

const publicKeyOf = (privateKey: string) => secp256k1.getPublicKey(hex.decode(privateKey), true);

describe('Bitcoin addresses from a recovery phrase', () => {
  it('match the published test vectors of all four kinds', () => {
    const keys = deriveBitcoinAccountKeys(mnemonicToSeed(ABANDON), 0);
    const first = (scheme: string, chain: 0 | 1 = 0, index = 0) => bitcoinAddresses(keys.find((k) => k.scheme === scheme)!, chain, index, 1)[0]!.address;
    // BIP-84
    expect(keys.find((k) => k.scheme === 'p2wpkh')!.xpub).toBe('xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V');
    expect(first('p2wpkh')).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
    expect(first('p2wpkh', 0, 1)).toBe('bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g');
    expect(first('p2wpkh', 1, 0)).toBe('bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el');
    // BIP-86
    expect(first('p2tr')).toBe('bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');
    expect(first('p2tr', 1, 0)).toBe('bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7');
    // BIP-49
    expect(first('p2sh-p2wpkh')).toBe('37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf');
    // BIP-44
    expect(first('p2pkh')).toBe('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA');
  });

  it('gives each account number its own keys', () => {
    const seed = mnemonicToSeed(ABANDON);
    const [zero, one] = [deriveBitcoinAccountKeys(seed, 0), deriveBitcoinAccountKeys(seed, 1)];
    expect(one.map((k) => k.path)).toEqual(["m/84'/0'/1'", "m/86'/0'/1'", "m/49'/0'/1'", "m/44'/0'/1'"]);
    expect(one[0]!.xpub).not.toBe(zero[0]!.xpub);
  });
});

describe('account keys of each coin (published vectors, phrase + BIP-39 test passphrase)', () => {
  it('Litecoin: native SegWit at m/84\'/2\'/0\', its addresses as published', () => {
    const [segwit, nested, legacy] = deriver.accountKeys(0, 'litecoin');
    expect([segwit!.scheme, nested!.scheme, legacy!.scheme]).toEqual(['p2wpkh', 'p2sh-p2wpkh', 'p2pkh']);
    expect(segwit!.path).toBe("m/84'/2'/0'");
    expect(keyData(segwit!.xpub)).toBe(keyData('zpub6sCFp8chadVDXVt7GRmQFpq8B7W8wMLdFDto1hXu2jLZtvkFhRnwScXARNfrGSeyhR8DBLJnaUUkBbkmB2GwUYkecEAMUcbUpFQV4v7PXcs'));
    expect(keyData(nested!.xpub)).toBe(keyData('Mtub2sZjeBCxVccvybLHSD1i3Aw38QvCTDadaPyXbSkRRX1RQm3mxtfsbQU5M3PdCSP4xAFHCceEQ3FmQF69Du2wbcmebt3CaWAGALBSe8c4Gvw'));
    expect(keyData(legacy!.xpub)).toBe(keyData('Ltub2Ye6FtTv7U4zzHDL6iMfcE3cj5BHJjkBXQj1deZEAgSBrHB5oM191hYTF8BC34r7vRDGng59yfP6FH4m3nttc3TLDg944G8QK7d5NnygCRu'));
    expect(bitcoinAddresses(segwit!, 0, 4, 1)[0]!.address).toBe('ltc1qcgnevr9rp7aazy62m4gen0tfzlssa52axwytt6');
    expect(bitcoinAddresses(segwit!, 0, 11, 1)[0]!.address).toBe('ltc1qy072y8968nzp6mz3j292h8lp72d678fcmms6vl');
  });

  it('Dogecoin: m/44\'/3\'/0\' and its first key', () => {
    const [key] = deriver.accountKeys(0, 'dogecoin');
    expect(key!.path).toBe("m/44'/3'/0'");
    expect(keyData(key!.xpub)).toBe(keyData('dgub8rjvUmFc6cqR6NRBEj2FBZCHUDUrykPyv24Vea6bCsPex5PzNFrRtr4KN37XgwuVzzC2MikJRW2Ddcp99Ehsqp2iaU4eerNCJVruKxz6Gci'));
    const first = bitcoinAddresses(key!, 0, 0, 1)[0]!;
    expect(hex.encode(first.publicKey)).toBe('039fc134623a37c8ee44881f088a599cc44ba8a95f91f860b99d9d3b11f487e4c0');
    expect(first.address).toMatch(/^D/);
  });

  it('Bitcoin Cash: m/44\'/145\'/0\' and CashAddr addresses', () => {
    const [key] = deriver.accountKeys(0, 'bitcoin-cash');
    expect(key!.xpub).toBe('xpub6CEHLxCHR9sNtpcxtaTPLNxvnY9SQtbcFdov22riJ7jmhxmLFvXAoLbjHSzwXwNNuxC1jUP6tsHzFV9rhW9YKELfmR9pJaKFaM8C3zMPgjw');
    expect(bitcoinAddresses(key!, 0, 2, 1)[0]!.address).toBe('bitcoincash:qq4cm0hcc4trsj98v425f4ackdq7h92rsy6zzstrgy');
    expect(bitcoinAddresses(key!, 0, 9, 1)[0]!.address).toBe('bitcoincash:qqyqupaugd7mycyr87j899u02exc6t2tcg9frrqnve');
  });

  it('Zcash: m/44\'/133\'/0\' and transparent addresses', () => {
    const [key] = deriver.accountKeys(0, 'zcash');
    expect(key!.xpub).toBe('xpub6CksSgKBhD9KaLgxLE9LXpSj74b2EB9d1yKvhWxrstk4Md8gmiJb5GwkMeBhpLxVjACMdNbRsAm2GG5ehVuyq42QBYYPAjXjcBxMVmpaaNL');
    expect(bitcoinAddresses(key!, 0, 3, 1)[0]!.address).toBe('t1cWhcXydPYTG1pgHMsZ6JEPsWGxVMdJ5t6');
    expect(bitcoinAddresses(key!, 0, 5, 1)[0]!.address).toBe('t1TWk2mmvESDnE4dmCfT7MQ97ij6ZqLpNVU');
  });

  it('Dash: m/44\'/5\'/0\', addresses starting with X', () => {
    const [key] = deriver.accountKeys(0, 'dash');
    expect(key!.path).toBe("m/44'/5'/0'");
    const reference = HDKey.fromMasterSeed(seed).derive("m/44'/5'/0'/0/0");
    expect(hex.encode(bitcoinAddresses(key!, 0, 0, 1)[0]!.publicKey)).toBe(hex.encode(reference.publicKey!));
    expect(bitcoinAddresses(key!, 0, 0, 1)[0]!.address).toMatch(/^X/);
  });

  it('the private key behind an address is that address’s', () => {
    for (const network of ['litecoin', 'dogecoin', 'bitcoin-cash', 'dash', 'zcash'] as const) {
      const [key] = deriver.accountKeys(1, network);
      const info = bitcoinAddresses(key!, 1, 7, 1)[0]!;
      const secret = deriveBitcoinPrivateKey(seed, 1, key!.scheme, 1, 7, network);
      expect(hex.encode(secp256k1.getPublicKey(secret, true)), network).toBe(hex.encode(info.publicKey));
    }
  });
});

describe('addresses of each coin', () => {
  it('writes a key\'s address as published test vectors expect', () => {
    expect(utxoPayment('litecoin', 'p2pkh', publicKeyOf('a22ddec5c567b4488bb00f69b6146c50da2ee883e2c096db098726394d585730')).address).toBe('LV7LV7Z4bWDEjYkfx9dQo6k6RjGbXsg6hS');
    expect(utxoPayment('litecoin', 'p2wpkh', publicKeyOf('55f9cbb0376c422946fa28397c1219933ac60b312ede41bfacaf701ecd546625')).address).toBe('ltc1qytnqzjknvv03jwfgrsmzt0ycmwqgl0asjnaxwu');
    const bch = publicKeyOf('28071bf4e2b0340db41b807ed8a5514139e5d6427ff9d58dbd22b7ed187103a4');
    expect(utxoPayment('bitcoin-cash', 'p2pkh', bch).address).toBe('bitcoincash:qruxj7zq6yzpdx8dld0e9hfvt7u47zrw9gfr5hy0vh');
    expect(utxoPayment('zcash', 'p2pkh', publicKeyOf('987919d988ef94e678bce254c932e7a7a76744b2c008467448406d4246513132')).address).toBe('t1RygJmrLdNGgi98gUgEJDTVaELTAYWoMBy');
  });
});
