/**
 * The coins built like Bitcoin: no balances, only unspent coins ("UTXOs")
 * locked to addresses that a recovery phrase derives. They share Bitcoin's
 * keys and scripts and differ, for the keys, in a handful of facts kept
 * here: the BIP-44 coin type, the kinds of address and how one is written.
 *
 * Key-free and pure.
 */
import type { BitcoinScheme } from '../derive/bitcoin.ts';

export const UTXO_NETWORK_IDS = ['bitcoin', 'litecoin', 'dogecoin', 'bitcoin-cash', 'dash', 'zcash'] as const;
export type UtxoNetworkId = (typeof UTXO_NETWORK_IDS)[number];

/** What the keys of one coin need. */
export interface UtxoKeys {
  /** BIP-44 coin type: the second number of every path. */
  coinType: number;
  /** The kinds of address an account reads, the one it receives on first. */
  schemes: readonly BitcoinScheme[];
  /** Base58 version bytes of a key-hash address. */
  pubKeyHash: readonly number[];
  /** SegWit address prefix ("bc", "ltc"). */
  bech32?: string;
  /** CashAddr prefix (Bitcoin Cash writes addresses as "bitcoincash:q..."). */
  cashaddr?: string;
}

export const UTXO_KEYS: Readonly<Record<UtxoNetworkId, UtxoKeys>> = {
  bitcoin: {
    coinType: 0,
    schemes: ['p2wpkh', 'p2tr', 'p2sh-p2wpkh', 'p2pkh'],
    pubKeyHash: [0x00],
    bech32: 'bc',
  },
  litecoin: {
    coinType: 2,
    schemes: ['p2wpkh', 'p2sh-p2wpkh', 'p2pkh'],
    pubKeyHash: [0x30],
    bech32: 'ltc',
  },
  dogecoin: {
    coinType: 3,
    schemes: ['p2pkh'],
    pubKeyHash: [0x1e],
  },
  'bitcoin-cash': {
    coinType: 145,
    schemes: ['p2pkh'],
    pubKeyHash: [0x00],
    cashaddr: 'bitcoincash',
  },
  dash: {
    coinType: 5,
    schemes: ['p2pkh'],
    pubKeyHash: [0x4c],
  },
  zcash: {
    coinType: 133,
    schemes: ['p2pkh'],
    pubKeyHash: [0x1c, 0xb8],
  },
};

export function isUtxoNetworkId(value: unknown): value is UtxoNetworkId {
  return (UTXO_NETWORK_IDS as readonly unknown[]).includes(value);
}

/** The kind of address an account receives on (and takes change on). */
export function standardScheme(id: UtxoNetworkId): BitcoinScheme {
  return UTXO_KEYS[id].schemes[0]!;
}
