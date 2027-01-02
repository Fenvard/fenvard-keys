import { HARDENED_OFFSET, HDKey } from '@scure/bip32';
import { UTXO_KEYS, UTXO_NETWORK_IDS, type UtxoNetworkId } from '../utxo/keys.ts';
import { utxoPayment } from '../utxo/payment.ts';
import { assertAccountIndex } from './evm.ts';

/**
 * The kinds of address a recovery phrase gives on Bitcoin and the coins built
 * like it, each on its own BIP path with the coin's type (Bitcoin 0, Litecoin
 * 2, Dogecoin 3, Dash 5, Zcash 133, Bitcoin Cash 145):
 *
 * - `p2wpkh`       m/84'/c'/i'  native SegWit, "bc1q..." (BIP-84): what the
 *                  wallet hands out to receive where it exists; cheapest to spend
 * - `p2tr`         m/86'/c'/i'  Taproot, "bc1p..." (BIP-86), Bitcoin only
 * - `p2sh-p2wpkh`  m/49'/c'/i'  SegWit inside a script address, "3..." (BIP-49)
 * - `p2pkh`        m/44'/c'/i'  legacy, "1..." (BIP-44): the only kind of
 *                  Dogecoin, Bitcoin Cash, Dash and transparent Zcash
 *
 * Every account reads all of a coin's kinds, so a phrase imported from another
 * wallet shows its coins whichever kind that wallet used. Under each account
 * path, chain 0 holds receiving addresses and chain 1 change ("m/84'/0'/0'/0/5").
 */
export const BITCOIN_SCHEMES = ['p2wpkh', 'p2tr', 'p2sh-p2wpkh', 'p2pkh'] as const;
export type BitcoinScheme = (typeof BITCOIN_SCHEMES)[number];
export const STANDARD_BITCOIN_SCHEME: BitcoinScheme = 'p2wpkh';

const PURPOSE: Record<BitcoinScheme, number> = { p2wpkh: 84, p2tr: 86, 'p2sh-p2wpkh': 49, p2pkh: 44 };

/** 0: addresses to receive on. 1: change, where a send returns what is left over. */
export type BitcoinChain = 0 | 1;

/** One kind of address of an account on one coin: public, it derives addresses but cannot spend. */
export interface BitcoinAccountKey {
  network: UtxoNetworkId;
  scheme: BitcoinScheme;
  /** "m/84'/0'/0'" */
  path: string;
  /** The account-level extended public key (always written with Bitcoin's version bytes). */
  xpub: string;
}

export function isBitcoinScheme(value: unknown): value is BitcoinScheme {
  return (BITCOIN_SCHEMES as readonly unknown[]).includes(value);
}

export function bitcoinAccountPath(index: number, scheme: BitcoinScheme, network: UtxoNetworkId = 'bitcoin'): string {
  assertAccountIndex(index);
  return `m/${PURPOSE[scheme]}'/${UTXO_KEYS[network].coinType}'/${index}'`;
}

/**
 * Derives account keys from one seed, keeping the "m/purpose'/coin'" nodes it
 * reaches on the way: every account of every coin starts from them, and each
 * hardened step costs a point multiplication. Call `wipe()` when done.
 */
export class UtxoKeyDeriver {
  readonly #root: HDKey;
  readonly #coins = new Map<string, HDKey>();

  constructor(seed: Uint8Array) {
    this.#root = HDKey.fromMasterSeed(seed);
  }

  /** Every kind of address of account `index` on one coin, the coin's standard kind first. */
  accountKeys(index: number, network: UtxoNetworkId): BitcoinAccountKey[] {
    assertAccountIndex(index);
    return UTXO_KEYS[network].schemes.map((scheme) => {
      const node = this.#coin(scheme, network).deriveChild(HARDENED_OFFSET + index);
      const xpub = node.publicExtendedKey;
      node.wipePrivateData();
      return { network, scheme, path: bitcoinAccountPath(index, scheme, network), xpub };
    });
  }

  /** Account `index` on every coin. */
  allAccountKeys(index: number): Record<UtxoNetworkId, BitcoinAccountKey[]> {
    return Object.fromEntries(UTXO_NETWORK_IDS.map((network) => [network, this.accountKeys(index, network)])) as Record<UtxoNetworkId, BitcoinAccountKey[]>;
  }

  #coin(scheme: BitcoinScheme, network: UtxoNetworkId): HDKey {
    const path = `m/${PURPOSE[scheme]}'/${UTXO_KEYS[network].coinType}'`;
    let node = this.#coins.get(path);
    if (!node) {
      node = this.#root.derive(path);
      this.#coins.set(path, node);
    }
    return node;
  }

  wipe(): void {
    for (const node of this.#coins.values()) node.wipePrivateData();
    this.#coins.clear();
    this.#root.wipePrivateData();
  }
}

/** The account keys of account `index` on one coin (Bitcoin unless said). */
export function deriveBitcoinAccountKeys(seed: Uint8Array, index: number, network: UtxoNetworkId = 'bitcoin'): BitcoinAccountKey[] {
  const deriver = new UtxoKeyDeriver(seed);
  try {
    return deriver.accountKeys(index, network);
  } finally {
    deriver.wipe();
  }
}

/** The payment (output script and address) for a public key, by coin and kind. */
export function bitcoinPayment(scheme: BitcoinScheme, publicKey: Uint8Array, network: UtxoNetworkId = 'bitcoin') {
  return utxoPayment(network, scheme, publicKey);
}

/** One address of an account, with where it sits. */
export interface BitcoinAddressInfo {
  address: string;
  scheme: BitcoinScheme;
  chain: BitcoinChain;
  index: number;
  publicKey: Uint8Array;
}

/** Addresses `from` .. `from + count - 1` of one chain of an account key. */
export function bitcoinAddresses(key: Pick<BitcoinAccountKey, 'network' | 'scheme' | 'xpub'>, chain: BitcoinChain, from: number, count: number): BitcoinAddressInfo[] {
  if (!Number.isInteger(from) || !Number.isInteger(count) || from < 0 || count < 0 || from + count > 0x80000000) throw new Error('Bitcoin address range out of bounds');
  const node = HDKey.fromExtendedKey(key.xpub).deriveChild(chain);
  const out: BitcoinAddressInfo[] = [];
  for (let index = from; index < from + count; index++) {
    const publicKey = node.deriveChild(index).publicKey!;
    out.push({ address: utxoPayment(key.network, key.scheme, publicKey).address, scheme: key.scheme, chain, index, publicKey });
  }
  return out;
}

/** The private key behind one address. The caller wipes it after signing. */
export function deriveBitcoinPrivateKey(seed: Uint8Array, account: number, scheme: BitcoinScheme, chain: BitcoinChain, index: number, network: UtxoNetworkId = 'bitcoin'): Uint8Array {
  const root = HDKey.fromMasterSeed(seed);
  const node = root.derive(`${bitcoinAccountPath(account, scheme, network)}/${chain}/${index}`);
  const key = Uint8Array.from(node.privateKey!);
  node.wipePrivateData();
  root.wipePrivateData();
  return key;
}
