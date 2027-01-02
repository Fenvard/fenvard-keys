/**
 * The key and address of an account on each network of core/chains/derivation.ts.
 * One address per account: on the path most wallets use for that network,
 * or on another wallet's scheme where an imported phrase was used that way.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { HDKey } from '@scure/bip32';
import { wipe } from '../bytes.ts';
import { assertAccountIndex } from '../derive/evm.ts';
import { CHAIN_IDS, CHAIN_KEYS, type ChainId, type ChainScheme, chainPath, chainSchemes } from './derivation.ts';
import { tronAddressFromPublicKey } from './tron-address.ts';
import { xrpAddressFromPublicKey } from './xrp-address.ts';
import { stellarAddressFromPublicKey } from './stellar-address.ts';
import { nearAccountFromPublicKey } from './near-address.ts';
import { cosmosAddressFromPublicKey } from './cosmos-address.ts';
import { aptosAddressFromPublicKey } from './aptos-address.ts';
import { suiAddressFromPublicKey } from './sui-address.ts';
import { tonAddressFromPublicKey } from './ton-address.ts';
import { cardanoAddressFromKeys, cardanoPaymentPublicKey, deriveCardanoKeys, secp256k1CardanoKey } from './cardano-keys.ts';
import { bytesToHex } from '../bytes.ts';
import { slip10DeriveEd25519 } from '../derive/solana.ts';

/** An account's address on one such network. Public: no key material. */
export interface ChainAccountAddress {
  address: string;
  /** Derivation path, for display. */
  path: string;
  /** The public key, hex (dry runs of some networks need it before the network has seen it). */
  publicKey: string;
  scheme: ChainScheme;
}

/** The public key behind a chain's private key, in the form its addresses use (Cardano: the payment key's). */
export function chainPublicKey(chain: ChainId, privateKey: Uint8Array): Uint8Array {
  const curve = CHAIN_KEYS[chain].curve;
  if (curve === 'cardano') return cardanoPaymentPublicKey(privateKey);
  return curve === 'ed25519' ? ed25519.getPublicKey(privateKey) : secp256k1.getPublicKey(privateKey, true);
}

/** "m/44'/148'/3'" -> [44, 148, 3]; every step must be hardened (ed25519). */
function hardenedPath(path: string): number[] {
  const steps = path.split('/').slice(1);
  if (!steps.every((step) => /^\d+'$/.test(step))) throw new Error('ed25519 paths are hardened only');
  return steps.map((step) => Number(step.slice(0, -1)));
}

/**
 * The private key of an account on a network: 32 bytes (an ed25519 seed on
 * ed25519 networks), or on Cardano the payment and stake keys (128 bytes),
 * which come from the phrase's entropy (the `secp256k1-bip44` scheme: one 32-byte key).
 * The caller owns the buffer and wipes it.
 */
export function deriveChainPrivateKey(seed: Uint8Array, chain: ChainId, index: number, entropy?: Uint8Array, scheme: ChainScheme = 'standard'): Uint8Array {
  assertAccountIndex(index);
  if (scheme !== 'standard') return deriveSecp256k1SchemeKey(seed, chain, index);
  if (CHAIN_KEYS[chain].curve === 'cardano') {
    if (!entropy) throw new Error('Cardano keys need the phrase’s entropy');
    return deriveCardanoKeys(entropy, index);
  }
  if (CHAIN_KEYS[chain].curve === 'ed25519') {
    const node = slip10DeriveEd25519(seed, hardenedPath(CHAIN_KEYS[chain].path(index)));
    wipe(node.chainCode);
    return node.key;
  }
  const root = HDKey.fromMasterSeed(seed);
  const node = root.derive(CHAIN_KEYS[chain].path(index));
  try {
    if (!node.privateKey) throw new Error('Derivation produced no private key');
    return Uint8Array.from(node.privateKey);
  } finally {
    node.wipePrivateData();
    root.wipePrivateData();
  }
}

function deriveSecp256k1SchemeKey(seed: Uint8Array, chain: ChainId, index: number): Uint8Array {
  if (!chainSchemes(chain).includes('secp256k1-bip44')) throw new Error(`No secp256k1-bip44 scheme on ${chain}`);
  const root = HDKey.fromMasterSeed(seed);
  const node = root.derive(chainPath(chain, index, 'secp256k1-bip44'));
  try {
    if (!node.privateKey) throw new Error('Derivation produced no private key');
    const secret = Uint8Array.from(node.privateKey);
    if (CHAIN_KEYS[chain].curve !== 'cardano') return secret;
    try {
      return secp256k1CardanoKey(secret);
    } finally {
      wipe(secret);
    }
  } finally {
    node.wipePrivateData();
    root.wipePrivateData();
  }
}

export function chainAddressFromPrivateKey(chain: ChainId, privateKey: Uint8Array): string {
  switch (chain) {
    case 'tron':
      return tronAddressFromPublicKey(secp256k1.getPublicKey(privateKey, false));
    case 'xrp':
      return xrpAddressFromPublicKey(secp256k1.getPublicKey(privateKey, true));
    case 'stellar':
      return stellarAddressFromPublicKey(ed25519.getPublicKey(privateKey));
    case 'near':
      return nearAccountFromPublicKey(ed25519.getPublicKey(privateKey));
    case 'cosmos':
      return cosmosAddressFromPublicKey(secp256k1.getPublicKey(privateKey, true));
    case 'aptos':
      return aptosAddressFromPublicKey(ed25519.getPublicKey(privateKey));
    case 'sui':
      return suiAddressFromPublicKey(ed25519.getPublicKey(privateKey));
    case 'ton':
      return tonAddressFromPublicKey(ed25519.getPublicKey(privateKey));
    case 'cardano':
      return cardanoAddressFromKeys(privateKey);
  }
}

export function deriveChainAddress(seed: Uint8Array, chain: ChainId, index: number, entropy?: Uint8Array, scheme: ChainScheme = 'standard'): ChainAccountAddress {
  const key = deriveChainPrivateKey(seed, chain, index, entropy, scheme);
  try {
    return { address: chainAddressFromPrivateKey(chain, key), path: chainPath(chain, index, scheme), publicKey: bytesToHex(chainPublicKey(chain, key)), scheme };
  } finally {
    wipe(key);
  }
}

/** An account's address on every network; `schemes` names the networks where it is not the standard one. */
export function deriveChainAddresses(
  seed: Uint8Array,
  index: number,
  entropy?: Uint8Array,
  schemes: Partial<Record<ChainId, ChainScheme>> = {},
): Record<ChainId, ChainAccountAddress> {
  return Object.fromEntries(CHAIN_IDS.map((chain) => [chain, deriveChainAddress(seed, chain, index, entropy, schemes[chain])])) as Record<ChainId, ChainAccountAddress>;
}
