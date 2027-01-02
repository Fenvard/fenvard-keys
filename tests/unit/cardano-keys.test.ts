/**
 * Cardano keys (Icarus, from the phrase's entropy) and the base address,
 * against published test vectors.
 */
import { hex } from '@scure/base';
import { mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { describe, expect, it } from 'vitest';
import { cardanoAddressFromKeys, cardanoMasterKey, deriveCardanoKeys } from '../../src/core/chains/cardano-keys.ts';

const PHRASE = 'cost dash dress stove morning robust group affair stomach vacant route volume yellow salute laugh';
const PHRASE_ADDRESS = 'addr1qxxe304qg9py8hyyqu8evfj4wln7dnms943wsugpdzzsxnkvvjljtzuwxvx0pnwelkcruy95ujkq3aw6rl0vvg32x35qc92xkq';

describe('Cardano keys', () => {
  it('Icarus: the master key from the phrase’s entropy, and the account’s base address', () => {
    const entropy = mnemonicToEntropy(PHRASE, wordlist);
    expect(hex.encode(entropy)).toBe('30a6f50aeb58ff7699b822d63e0ef27aeff17d9f');
    const master = cardanoMasterKey(entropy);
    expect(hex.encode(master.key)).toBe('a018cd746e128a0be0782b228c275473205445c33b9000a33dd5668b430b574426877cfe435fddda02409b839b7386f3738f10a30b95a225f4b720ee71d2505b');
    const keys = deriveCardanoKeys(entropy, 0);
    expect(hex.encode(keys.subarray(0, 64))).toBe('e8c8c5b2df13f3abed4e6b1609c808e08ff959d7e6fc3d849e3f2880550b574437aa559095324d78459b9bb2da069da32337e1cc5da78f48e1bd084670107f31');
    expect(cardanoAddressFromKeys(keys)).toBe(PHRASE_ADDRESS);
  });
});
