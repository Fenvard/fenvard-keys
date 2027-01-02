/**
 * The secret payload: what lives inside the encrypted part of the vault.
 * Nothing in here is ever written to disk in the clear.
 */
import { bytesToUtf8, utf8ToBytes } from '../bytes.ts';
import { type EvmKeyRef, STANDARD_EVM_SCHEME, isEvmScheme } from '../derive/evm.ts';
import {
  type SolanaKeyRef,
  STANDARD_SOLANA_SCHEME,
  isSolanaScheme,
  solanaSchemeHasIndex,
} from '../derive/solana.ts';
import { type ChainId, type ChainScheme, chainSchemes, isChainId, isChainScheme } from '../chains/derivation.ts';
import { WalletError } from '../key-errors.ts';
import { isValidMnemonic } from '../mnemonic.ts';

export const PAYLOAD_VERSION = 2;

/**
 * One account as the user sees it: a name and the keys behind it. An account
 * normally has one EVM key and one Solana key, both on the standard path. An
 * imported phrase can add keys on other paths where another wallet left funds.
 * The first key of each list is the primary one — the address shown to receive.
 */
export interface AccountRecord {
  id: string;
  /** HD account number: every key of this account is derived for this index. */
  index: number;
  /** User-chosen name, or null for the default ("Main account", "Account 2", ...). */
  name: string | null;
  evm: EvmKeyRef[];
  solana: SolanaKeyRef[];
  /**
   * The networks of core/chains where this account's key is not the standard
   * one, because the search found the phrase used there on another wallet's
   * scheme. Absent: standard everywhere.
   */
  chainSchemes?: Partial<Record<ChainId, ChainScheme>>;
}

export interface HdKeyringRecord {
  id: string;
  type: 'hd';
  /** Normalized English BIP-39 phrase. */
  mnemonic: string;
  createdAt: number;
  /** False until the user has proven they wrote the phrase down. */
  backedUp: boolean;
  /**
   * When the networks were last searched, on every known path, for accounts
   * this phrase already owns. Null = still to do (an imported phrase).
   */
  discoveredAt: number | null;
  accounts: AccountRecord[];
}

export interface VaultPayload {
  v: typeof PAYLOAD_VERSION;
  keyrings: HdKeyringRecord[];
}

/** A fresh account on the standard paths. */
export function standardAccount(id: string, index: number, name: string | null = null): AccountRecord {
  return {
    id,
    index,
    name,
    evm: [{ scheme: STANDARD_EVM_SCHEME, index }],
    solana: [{ scheme: STANDARD_SOLANA_SCHEME, index }],
  };
}

export function encodePayload(payload: VaultPayload): Uint8Array {
  return utf8ToBytes(JSON.stringify(payload));
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function parseIndex(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value >= 0x80000000) {
    throw new Error('bad account index');
  }
  return value;
}

function parseName(value: unknown): string | null {
  if (value !== null && typeof value !== 'string') throw new Error('bad account name');
  return value;
}

function parseEvmRef(v: unknown, accountIndex: number): EvmKeyRef {
  if (!isRecord(v) || !isEvmScheme(v.scheme)) throw new Error('bad EVM key');
  if (parseIndex(v.index) !== accountIndex) throw new Error('EVM key index does not match its account');
  return { scheme: v.scheme, index: accountIndex };
}

function parseSolanaRef(v: unknown, accountIndex: number): SolanaKeyRef {
  if (!isRecord(v) || !isSolanaScheme(v.scheme)) throw new Error('bad Solana key');
  if (parseIndex(v.index) !== accountIndex) throw new Error('Solana key index does not match its account');
  if (!solanaSchemeHasIndex(v.scheme, accountIndex)) throw new Error('Solana scheme has no such account');
  return { scheme: v.scheme, index: accountIndex };
}

/** Only the non-standard entries are kept; none at all is `undefined`. */
export function parseChainSchemes(v: unknown): Partial<Record<ChainId, ChainScheme>> | undefined {
  if (v === undefined) return undefined;
  if (!isRecord(v)) throw new Error('bad chain schemes');
  const out: Partial<Record<ChainId, ChainScheme>> = {};
  for (const [chain, scheme] of Object.entries(v)) {
    if (!isChainId(chain) || !isChainScheme(scheme) || !chainSchemes(chain).includes(scheme)) throw new Error('bad chain scheme');
    if (scheme !== 'standard') out[chain] = scheme;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parseAccount(v: unknown): AccountRecord {
  if (!isRecord(v)) throw new Error('account is not an object');
  if (typeof v.id !== 'string' || v.id.length === 0) throw new Error('bad account id');
  const index = parseIndex(v.index);
  if (!Array.isArray(v.evm) || v.evm.length === 0) throw new Error('account has no EVM key');
  if (!Array.isArray(v.solana) || v.solana.length === 0) throw new Error('account has no Solana key');
  const evm = v.evm.map((ref) => parseEvmRef(ref, index));
  const solana = v.solana.map((ref) => parseSolanaRef(ref, index));
  if (new Set(evm.map((r) => r.scheme)).size !== evm.length) throw new Error('duplicate EVM key');
  if (new Set(solana.map((r) => r.scheme)).size !== solana.length) throw new Error('duplicate Solana key');
  const schemes = parseChainSchemes(v.chainSchemes);
  return { id: v.id, index, name: parseName(v.name), evm, solana, ...(schemes ? { chainSchemes: schemes } : {}) };
}

function parseKeyringCommon(v: Record<string, unknown>) {
  if (v.type !== 'hd') throw new Error('unknown keyring type');
  if (typeof v.id !== 'string' || v.id.length === 0) throw new Error('bad keyring id');
  if (typeof v.mnemonic !== 'string' || !isValidMnemonic(v.mnemonic)) throw new Error('bad mnemonic');
  if (typeof v.createdAt !== 'number') throw new Error('bad createdAt');
  if (typeof v.backedUp !== 'boolean') throw new Error('bad backedUp');
  if (!Array.isArray(v.accounts) || v.accounts.length === 0) throw new Error('keyring has no accounts');
  return { id: v.id, mnemonic: v.mnemonic, createdAt: v.createdAt, backedUp: v.backedUp, accounts: v.accounts };
}

function parseKeyring(v: unknown): HdKeyringRecord {
  if (!isRecord(v)) throw new Error('keyring is not an object');
  const common = parseKeyringCommon(v);
  if (v.discoveredAt !== null && typeof v.discoveredAt !== 'number') throw new Error('bad discoveredAt');
  const accounts = common.accounts.map(parseAccount);
  if (new Set(accounts.map((a) => a.id)).size !== accounts.length) throw new Error('duplicate account id');
  if (new Set(accounts.map((a) => a.index)).size !== accounts.length) throw new Error('duplicate account index');
  return { ...common, type: 'hd', discoveredAt: v.discoveredAt, accounts };
}

/**
 * Version 1 stored only an account number and always meant the standard paths.
 * Which accounts a v1 phrase already owned elsewhere was never checked, so the
 * search is marked as still to do.
 */
function migrateKeyringV1(v: unknown): HdKeyringRecord {
  if (!isRecord(v)) throw new Error('keyring is not an object');
  const common = parseKeyringCommon(v);
  const accounts = common.accounts.map((account) => {
    if (!isRecord(account)) throw new Error('account is not an object');
    const index = parseIndex(account.index);
    return standardAccount(`${common.id}:${index}`, index, parseName(account.name));
  });
  if (new Set(accounts.map((a) => a.index)).size !== accounts.length) throw new Error('duplicate account index');
  return { ...common, type: 'hd', discoveredAt: null, accounts };
}

export interface DecodedPayload {
  payload: VaultPayload;
  /** True when the bytes were in an older format and should be saved again. */
  migrated: boolean;
}

/** Parse decrypted payload bytes. The bytes were authenticated, but are still validated. */
export function decodePayload(bytes: Uint8Array): DecodedPayload {
  try {
    const value: unknown = JSON.parse(bytesToUtf8(bytes));
    if (!isRecord(value)) throw new Error('payload is not an object');
    if (value.v !== 1 && value.v !== PAYLOAD_VERSION) {
      throw new WalletError('VAULT_UNSUPPORTED', `Unsupported payload version: ${String(value.v)}`);
    }
    if (!Array.isArray(value.keyrings) || value.keyrings.length === 0) throw new Error('no keyrings');
    const migrated = value.v === 1;
    const keyrings = value.keyrings.map(migrated ? migrateKeyringV1 : parseKeyring);
    return { payload: { v: PAYLOAD_VERSION, keyrings }, migrated };
  } catch (err) {
    if (err instanceof WalletError) throw err;
    throw new WalletError('VAULT_CORRUPT', 'Malformed vault payload');
  }
}
