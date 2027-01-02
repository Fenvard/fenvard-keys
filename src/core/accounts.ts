import { wipe } from './bytes.ts';
import {
  EVM_SCHEMES,
  type EvmAddress,
  type EvmKeyRef,
  type EvmScheme,
  deriveEvmAddress,
  evmDerivationPath,
} from './derive/evm.ts';
import {
  SOLANA_SCHEMES,
  type SolanaKeyRef,
  type SolanaScheme,
  deriveSolanaAddress,
  solanaDerivationPath,
  solanaSchemeHasIndex,
} from './derive/solana.ts';
import { type BitcoinAccountKey, type BitcoinScheme, UtxoKeyDeriver, bitcoinAddresses } from './derive/bitcoin.ts';
import { UTXO_NETWORK_IDS, type UtxoNetworkId } from './utxo/keys.ts';
import { CHAIN_IDS, type ChainId, type ChainScheme, chainSchemes } from './chains/derivation.ts';
import { type ChainAccountAddress, deriveChainAddress, deriveChainAddresses } from './chains/keys.ts';
import { mnemonicEntropy, mnemonicToSeed } from './mnemonic.ts';
import type { HdKeyringRecord } from './vault/payload.ts';

/** One address of an account. Public information: contains no key material. */
export interface AccountAddress<Address extends string = string, Scheme extends string = string> {
  address: Address;
  scheme: Scheme;
  /** Derivation path, for display. */
  path: string;
}

export type EvmAccountAddress = AccountAddress<EvmAddress, EvmScheme>;
export type SolanaAccountAddress = AccountAddress<string, SolanaScheme>;

/** Public view of an account: safe to hand to the UI. */
export interface Account {
  id: string;
  keyringId: string;
  index: number;
  name: string | null;
  /** Never empty. The first address is the primary one. */
  evm: EvmAccountAddress[];
  /** Never empty. The first address is the primary one. */
  solana: SolanaAccountAddress[];
  /**
   * The account's kinds of address on Bitcoin and each coin built like it, as
   * public account keys: such an account hands out a new address for every
   * payment, so it is a key that derives addresses, not one address. Every
   * coin, each with all its kinds, standard first.
   */
  utxo: Record<UtxoNetworkId, BitcoinAccountKey[]>;
  /** The account's one address on each network where an account is one address (Tron, …). */
  chains: Record<ChainId, ChainAccountAddress>;
}

const evmAddress = (seed: Uint8Array, ref: EvmKeyRef): EvmAccountAddress => ({
  address: deriveEvmAddress(seed, ref.index, ref.scheme),
  scheme: ref.scheme,
  path: evmDerivationPath(ref.index, ref.scheme),
});

const solanaAddress = (seed: Uint8Array, ref: SolanaKeyRef): SolanaAccountAddress => ({
  address: deriveSolanaAddress(seed, ref.index, ref.scheme),
  scheme: ref.scheme,
  path: solanaDerivationPath(ref.index, ref.scheme),
});

/** Derive the public addresses of every account in a keyring. */
export function deriveAccounts(keyring: HdKeyringRecord): Account[] {
  const seed = mnemonicToSeed(keyring.mnemonic);
  const entropy = mnemonicEntropy(keyring.mnemonic);
  const utxo = new UtxoKeyDeriver(seed);
  try {
    return keyring.accounts.map((account) => ({
      id: account.id,
      keyringId: keyring.id,
      index: account.index,
      name: account.name,
      evm: account.evm.map((ref) => evmAddress(seed, ref)),
      solana: account.solana.map((ref) => solanaAddress(seed, ref)),
      utxo: utxo.allAccountKeys(account.index),
      chains: deriveChainAddresses(seed, account.index, entropy, account.chainSchemes),
    }));
  } finally {
    utxo.wipe();
    wipe(seed, entropy);
  }
}

/**
 * Every address a recovery phrase could own for one account number, across all
 * known derivation schemes. Used to look for funds an imported phrase already has.
 */
export interface DiscoveryCandidate {
  index: number;
  /** In priority order (standard scheme first), without duplicate addresses. */
  evm: EvmAccountAddress[];
  solana: SolanaAccountAddress[];
  /** The first receiving address of each kind on each Bitcoin-like coin: the one any wallet hands out first. */
  utxo: { network: UtxoNetworkId; address: string; scheme: BitcoinScheme }[];
  /** The account's address on each network where an account is one address, on each scheme the network has (standard first). */
  chains: { chain: ChainId; address: string; scheme: ChainScheme }[];
}

export function deriveCandidates(mnemonic: string, from: number, count: number): DiscoveryCandidate[] {
  const seed = mnemonicToSeed(mnemonic);
  const entropy = mnemonicEntropy(mnemonic);
  const deriver = new UtxoKeyDeriver(seed);
  try {
    const out: DiscoveryCandidate[] = [];
    for (let index = from; index < from + count; index++) {
      const evm: EvmAccountAddress[] = [];
      for (const scheme of EVM_SCHEMES) {
        const candidate = evmAddress(seed, { scheme, index });
        // bip44 and bip44-account are the same path at index 0
        if (!evm.some((known) => known.address === candidate.address)) evm.push(candidate);
      }
      const solana: SolanaAccountAddress[] = [];
      for (const scheme of SOLANA_SCHEMES) {
        if (solanaSchemeHasIndex(scheme, index)) solana.push(solanaAddress(seed, { scheme, index }));
      }
      const utxo = UTXO_NETWORK_IDS.flatMap((network) =>
        deriver.accountKeys(index, network).map((key) => ({ network, address: bitcoinAddresses(key, 0, 0, 1)[0]!.address, scheme: key.scheme })),
      );
      const chains = CHAIN_IDS.flatMap((chain) =>
        chainSchemes(chain).map((scheme) => ({ chain, address: deriveChainAddress(seed, chain, index, entropy, scheme).address, scheme })),
      );
      out.push({ index, evm, solana, utxo, chains });
    }
    return out;
  } finally {
    deriver.wipe();
    wipe(seed, entropy);
  }
}
