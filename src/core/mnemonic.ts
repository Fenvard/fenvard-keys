import { generateMnemonic, mnemonicToEntropy, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

/** 128 bits of entropy = 12 words, 256 bits = 24 words. */
export type MnemonicStrength = 128 | 256;

const WORDS = new Set(wordlist);

/** New BIP-39 recovery phrase from the platform CSPRNG. */
export function createMnemonic(strength: MnemonicStrength = 128): string {
  return generateMnemonic(wordlist, strength);
}

/** Canonical form: NFKD, lower case, single spaces. Does not validate. */
export function normalizeMnemonic(input: string): string {
  return input.normalize('NFKD').toLowerCase().trim().split(/\s+/u).filter(Boolean).join(' ');
}

/** True only for a normalized English BIP-39 phrase of 12/15/18/21/24 words with a valid checksum. */
export function isValidMnemonic(mnemonic: string): boolean {
  return validateMnemonic(mnemonic, wordlist);
}

export function isMnemonicWord(word: string): boolean {
  return WORDS.has(word);
}

export function mnemonicWords(mnemonic: string): string[] {
  return mnemonic.split(' ');
}

/**
 * BIP-39 seed (64 bytes), without the optional passphrase ("25th word").
 * The caller owns the returned buffer and should wipe it after use.
 */
export function mnemonicToSeed(mnemonic: string): Uint8Array {
  return mnemonicToSeedSync(mnemonic);
}

/**
 * The phrase's own entropy (16 to 32 bytes): Cardano's keys (Icarus) start
 * from it rather than from the BIP-39 seed. The caller wipes it.
 */
export function mnemonicEntropy(mnemonic: string): Uint8Array {
  return mnemonicToEntropy(mnemonic, wordlist);
}
