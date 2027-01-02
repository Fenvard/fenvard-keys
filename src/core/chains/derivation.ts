/**
 * How the keys of the networks where an account is one address holding a
 * balance are derived: Tron, XRP, Stellar, NEAR, Cosmos, Aptos, Sui, TON and
 * Cardano. Each network's address comes from its public key in
 * core/chains/<id>-address.ts (cardano-keys.ts for Cardano).
 *
 * Key-free and pure.
 */

export const CHAIN_IDS = ['tron', 'ton', 'xrp', 'cardano', 'stellar', 'near', 'cosmos', 'aptos', 'sui'] as const;
export type ChainId = (typeof CHAIN_IDS)[number];

export function isChainId(value: unknown): value is ChainId {
  return (CHAIN_IDS as readonly unknown[]).includes(value);
}

/**
 * How an account's key on such a network is made.
 * - `standard`  the path in CHAIN_KEYS below, what most wallets use.
 * - `secp256k1-bip44`  what some wallets do on these ed25519 networks: a
 *               secp256k1 BIP-32 key on m/44'/coin'/i'/0/0, used as the
 *               ed25519 secret (on Cardano, through the Byron root-seed step
 *               first).
 * New accounts are always standard; the search adds the other where an
 * imported phrase was used that way.
 */
export const CHAIN_SCHEMES = ['standard', 'secp256k1-bip44'] as const;
export type ChainScheme = (typeof CHAIN_SCHEMES)[number];
const SECP256K1_SCHEME_CHAINS: readonly ChainId[] = ['stellar', 'ton', 'cardano'];

export function isChainScheme(value: unknown): value is ChainScheme {
  return (CHAIN_SCHEMES as readonly unknown[]).includes(value);
}

/** The schemes a network has, standard first. */
export function chainSchemes(chain: ChainId): readonly ChainScheme[] {
  return SECP256K1_SCHEME_CHAINS.includes(chain) ? CHAIN_SCHEMES : ['standard'];
}

/** The derivation path of an account, for display and to derive. */
export function chainPath(chain: ChainId, index: number, scheme: ChainScheme = 'standard'): string {
  return scheme === 'secp256k1-bip44' ? `m/44'/${CHAIN_KEYS[chain].coinType}'/${index}'/0/0` : CHAIN_KEYS[chain].path(index);
}

/** How an account's key is derived on one network. */
export interface ChainKeys {
  /** SLIP-0044 coin type. */
  coinType: number;
  /**
   * secp256k1 keys by BIP-32; ed25519 keys by SLIP-0010 (every step hardened);
   * or Cardano's extended ed25519 keys (Icarus, from the phrase's entropy).
   */
  curve: 'secp256k1' | 'ed25519' | 'cardano';
  /** The derivation path of an account. */
  path: (index: number) => string;
}

export const CHAIN_KEYS: Readonly<Record<ChainId, ChainKeys>> = {
  tron: {
    coinType: 195,
    curve: 'secp256k1',
    // Where Tron wallets start; most count accounts in the last number.
    path: (index) => `m/44'/195'/0'/0/${index}`,
  },
  xrp: {
    coinType: 144,
    curve: 'secp256k1',
    // The usual first XRP account; the account number goes last, as on Tron.
    path: (index) => `m/44'/144'/0'/0/${index}`,
  },
  stellar: {
    coinType: 148,
    curve: 'ed25519',
    // SEP-0005, the Stellar standard most wallets follow.
    path: (index) => `m/44'/148'/${index}'`,
  },
  near: {
    coinType: 397,
    curve: 'ed25519',
    // The usual NEAR path, the account number in the third place.
    path: (index) => `m/44'/397'/${index}'`,
  },
  cosmos: {
    coinType: 118,
    curve: 'secp256k1',
    // The usual Cosmos path: the account number goes last.
    path: (index) => `m/44'/118'/0'/0/${index}`,
  },
  aptos: {
    coinType: 637,
    curve: 'ed25519',
    // The usual Aptos path: the account number in the third place.
    path: (index) => `m/44'/637'/${index}'/0'/0'`,
  },
  sui: {
    coinType: 784,
    curve: 'ed25519',
    // The usual Sui path: the account number in the third place.
    path: (index) => `m/44'/784'/${index}'/0'/0'`,
  },
  ton: {
    coinType: 607,
    curve: 'ed25519',
    // The usual TON path, with the v4R2 wallet contract; the account number in the third place.
    path: (index) => `m/44'/607'/${index}'`,
  },
  cardano: {
    coinType: 1815,
    curve: 'cardano',
    // CIP-1852: the account's first payment key (its stake key is /2/0).
    path: (index) => `m/1852'/1815'/${index}'/0/0`,
  },
};
