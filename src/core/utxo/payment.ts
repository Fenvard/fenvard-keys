/**
 * Addresses of the Bitcoin-like coins: the address and output script of a
 * public key, by kind of address, and CashAddr, the way Bitcoin Cash writes
 * them.
 *
 * Key-free and pure. Checked against published test vectors
 * (tests/unit/utxo-keys.test.ts).
 */
import { NETWORK, p2pkh, p2sh, p2tr, p2wpkh } from '@scure/btc-signer';
import { bech32, createBase58check } from '@scure/base';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { BitcoinScheme } from '../derive/bitcoin.ts';
import { UTXO_KEYS, type UtxoKeys, type UtxoNetworkId } from './keys.ts';

type BTC_NETWORK = typeof NETWORK;

const base58check = createBase58check(sha256);

/** btc-signer's description of the networks it lays out SegWit addresses for. */
const SEGWIT_NETWORKS: Partial<Record<UtxoNetworkId, BTC_NETWORK>> = {
  bitcoin: NETWORK,
  litecoin: { bech32: 'ltc', pubKeyHash: 0x30, scriptHash: 0x32, wif: 0xb0 },
};

export function segwitNetwork(id: UtxoNetworkId): BTC_NETWORK {
  const network = SEGWIT_NETWORKS[id];
  if (!network) throw new Error(`${id} has no SegWit addresses`);
  return network;
}

export const hash160 = (bytes: Uint8Array): Uint8Array => ripemd160(sha256(bytes));

/** OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG */
export function keyHashScript(hash: Uint8Array): Uint8Array {
  if (hash.length !== 20) throw new Error('Key hash length');
  return Uint8Array.of(0x76, 0xa9, 0x14, ...hash, 0x88, 0xac);
}

// ------------------------------------------------------------------ CashAddr (Bitcoin Cash)

const CASHADDR_GENERATORS = [0x98f2bc8e61n, 0x79b76d99e2n, 0xf33e5fb3c4n, 0xae2eabe2a8n, 0x1e4f43e470n];
const CASHADDR_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function cashaddrPolymod(values: readonly number[]): bigint {
  let c = 1n;
  for (const value of values) {
    const top = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(value);
    CASHADDR_GENERATORS.forEach((generator, i) => {
      if ((top >> BigInt(i)) & 1n) c ^= generator;
    });
  }
  return c ^ 1n;
}

const cashaddrPrefixWords = (prefix: string) => [...prefix].map((ch) => ch.charCodeAt(0) & 0x1f);

/** type 0: key hash, 1: script hash (2 and 3: the same, from wallets that understand tokens). */
export function encodeCashAddr(prefix: string, type: number, hash: Uint8Array): string {
  const sizes: Record<number, number> = { 20: 0, 24: 1, 28: 2, 32: 3, 40: 4, 48: 5, 56: 6, 64: 7 };
  const size = sizes[hash.length];
  if (size === undefined) throw new Error('CashAddr hash length');
  const words = bech32.toWords(Uint8Array.of((type << 3) | size, ...hash));
  const checksum = cashaddrPolymod([...cashaddrPrefixWords(prefix), 0, ...words, 0, 0, 0, 0, 0, 0, 0, 0]);
  const check = Array.from({ length: 8 }, (_, i) => Number((checksum >> BigInt(5 * (7 - i))) & 31n));
  return `${prefix}:${[...words, ...check].map((w) => CASHADDR_CHARSET[w]).join('')}`;
}

/** The type and hash of a CashAddr, or null. Accepts it with or without its prefix, in one case. */
export function decodeCashAddr(text: string, prefix: string): { type: number; hash: Uint8Array } | null {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) return null;
  const lower = text.toLowerCase();
  const body = lower.startsWith(`${prefix}:`) ? lower.slice(prefix.length + 1) : lower;
  if (body.length < 8 || body.includes(':')) return null;
  const words: number[] = [];
  for (const ch of body) {
    const word = CASHADDR_CHARSET.indexOf(ch);
    if (word < 0) return null;
    words.push(word);
  }
  if (cashaddrPolymod([...cashaddrPrefixWords(prefix), 0, ...words]) !== 0n) return null;
  let payload: Uint8Array;
  try {
    payload = bech32.fromWords(words.slice(0, -8));
  } catch {
    return null;
  }
  const version = payload[0]!;
  const hash = payload.subarray(1);
  const sizes = [20, 24, 28, 32, 40, 48, 56, 64];
  if (version & 0x80 || sizes[version & 7] !== hash.length) return null;
  return { type: version >> 3, hash: Uint8Array.from(hash) };
}

// ------------------------------------------------------------------ writing addresses

/** The address and output script of a public key, by kind of address. */
export function utxoPayment(id: UtxoNetworkId, scheme: BitcoinScheme, publicKey: Uint8Array): { address: string; script: Uint8Array; redeemScript?: Uint8Array } {
  const keys = UTXO_KEYS[id];
  if (!keys.schemes.includes(scheme)) throw new Error(`${id} has no ${scheme} addresses`);
  // A coin with SegWit addresses: btc-signer writes every kind it has.
  if (keys.bech32) {
    const network = segwitNetwork(id);
    const payment =
      scheme === 'p2wpkh'
        ? p2wpkh(publicKey, network)
        : scheme === 'p2tr'
          ? // BIP-86: key-path only, the x-only key tweaked with no script tree.
            p2tr(publicKey.subarray(1), undefined, network)
          : scheme === 'p2sh-p2wpkh'
            ? p2sh(p2wpkh(publicKey, network), network)
            : p2pkh(publicKey, network);
    return { address: payment.address!, script: payment.script, ...('redeemScript' in payment && payment.redeemScript ? { redeemScript: payment.redeemScript } : {}) };
  }
  const hash = hash160(publicKey);
  return { address: keyHashAddress(keys, hash), script: keyHashScript(hash) };
}

function keyHashAddress(keys: UtxoKeys, hash: Uint8Array): string {
  if (keys.cashaddr) return encodeCashAddr(keys.cashaddr, 0, hash);
  return base58check.encode(Uint8Array.of(...keys.pubKeyHash, ...hash));
}
