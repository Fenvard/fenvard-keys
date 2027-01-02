/**
 * The vault file: what is written to disk (extension storage).
 *
 * Envelope encryption:
 *   - the secret payload is encrypted once with a random 256-bit data key (DEK);
 *   - each unlock method ("slot") stores the DEK wrapped by its own
 *     key-encryption key (KEK): Argon2id(password) or HKDF(passkey PRF output).
 *
 * Adding, changing or removing an unlock method only rewrites a slot; the
 * payload and the DEK stay where they are. Everything is AES-256-GCM, and every
 * ciphertext is bound (AAD) to the vault id and to its role, so pieces cannot be
 * swapped between vaults or between slots.
 */
import { fromBase64, randomBytes, bytesToHex, toBase64, utf8ToBytes, wipe } from '../bytes.ts';
import { WalletError } from '../key-errors.ts';
import { DecryptError, IV_LENGTH, open, seal, type Sealed } from './aead.ts';
import {
  type Argon2idParams,
  DEFAULT_PASSWORD_KDF,
  KEY_LENGTH,
  PASSWORD_SALT_LENGTH,
  assertKdfParams,
  deriveKeyFromPassword,
  deriveKeyFromPrf,
} from './kdf.ts';

export const VAULT_VERSION = 1;

interface SealedJson {
  /** base64, 12 bytes */
  iv: string;
  /** base64, ciphertext || tag */
  ct: string;
}

export interface PasswordSlot extends SealedJson {
  type: 'password';
  kdf: Argon2idParams & { /** base64 */ salt: string };
}

export interface PasskeySlot extends SealedJson {
  type: 'passkey';
  /** base64 WebAuthn credential id */
  credentialId: string;
  /** base64, 32 bytes: the PRF input ("salt") to evaluate at sign-in */
  prfSalt: string;
  /** base64, 32 bytes: HKDF salt for PRF output -> KEK */
  hkdfSalt: string;
}

export type VaultSlot = PasswordSlot | PasskeySlot;
export type UnlockMethod = VaultSlot['type'];

export interface VaultFile {
  version: typeof VAULT_VERSION;
  /** random, public; used as encryption context */
  id: string;
  data: SealedJson;
  slots: VaultSlot[];
}

export interface OpenedVault {
  /** The data key. Caller owns it and must wipe it when locking. */
  dek: Uint8Array;
  /** Decrypted payload bytes. Caller owns them and should wipe after parsing. */
  payload: Uint8Array;
}

const dataAad = (vaultId: string) => utf8ToBytes(`fenvard/vault/v${VAULT_VERSION}/${vaultId}/data`);
const slotAad = (vaultId: string, type: UnlockMethod) =>
  utf8ToBytes(`fenvard/vault/v${VAULT_VERSION}/${vaultId}/slot/${type}`);

const toJson = (s: Sealed): SealedJson => ({ iv: toBase64(s.iv), ct: toBase64(s.ct) });
const fromJson = (s: SealedJson): Sealed => ({ iv: fromBase64(s.iv), ct: fromBase64(s.ct) });

async function wrapWithPassword(
  vaultId: string,
  dek: Uint8Array,
  password: string,
  kdf: Argon2idParams,
): Promise<PasswordSlot> {
  const salt = randomBytes(PASSWORD_SALT_LENGTH);
  const kek = await deriveKeyFromPassword(password, salt, kdf);
  try {
    const sealed = await seal(kek, dek, slotAad(vaultId, 'password'));
    return { type: 'password', kdf: { ...kdf, salt: toBase64(salt) }, ...toJson(sealed) };
  } finally {
    wipe(kek);
  }
}

/** Create a new vault protected by a password. */
export async function createVault(
  payload: Uint8Array,
  password: string,
  kdf: Argon2idParams = DEFAULT_PASSWORD_KDF,
): Promise<{ vault: VaultFile; dek: Uint8Array }> {
  const id = bytesToHex(randomBytes(16));
  const dek = randomBytes(KEY_LENGTH);
  const data = toJson(await seal(dek, payload, dataAad(id)));
  const slot = await wrapWithPassword(id, dek, password, kdf);
  return { vault: { version: VAULT_VERSION, id, data, slots: [slot] }, dek };
}

async function openData(vault: VaultFile, dek: Uint8Array): Promise<Uint8Array> {
  try {
    return await open(dek, fromJson(vault.data), dataAad(vault.id));
  } catch (err) {
    if (err instanceof DecryptError) throw new WalletError('VAULT_CORRUPT', 'Vault data failed authentication');
    throw err;
  }
}

/** Decrypt the payload with a data key we already hold (session restore). */
export async function openVaultWithDek(vault: VaultFile, dek: Uint8Array): Promise<Uint8Array> {
  return openData(vault, dek);
}

export async function openVaultWithPassword(vault: VaultFile, password: string): Promise<OpenedVault> {
  const slot = vault.slots.find((s): s is PasswordSlot => s.type === 'password');
  if (!slot) throw new WalletError('WRONG_PASSWORD', 'This vault has no password');
  const { salt, ...kdf } = slot.kdf;
  const kek = await deriveKeyFromPassword(password, fromBase64(salt), kdf);
  let dek: Uint8Array;
  try {
    dek = await open(kek, fromJson(slot), slotAad(vault.id, 'password'));
  } catch (err) {
    if (err instanceof DecryptError) throw new WalletError('WRONG_PASSWORD');
    throw err;
  } finally {
    wipe(kek);
  }
  return { dek, payload: await openData(vault, dek) };
}

export async function openVaultWithPasskey(
  vault: VaultFile,
  credentialId: string,
  prfOutput: Uint8Array,
): Promise<OpenedVault> {
  const slot = vault.slots.find((s): s is PasskeySlot => s.type === 'passkey' && s.credentialId === credentialId);
  if (!slot) throw new WalletError('WRONG_PASSKEY', 'This passkey does not belong to this vault');
  const kek = deriveKeyFromPrf(prfOutput, fromBase64(slot.hkdfSalt));
  let dek: Uint8Array;
  try {
    dek = await open(kek, fromJson(slot), slotAad(vault.id, 'passkey'));
  } catch (err) {
    if (err instanceof DecryptError) throw new WalletError('WRONG_PASSKEY');
    throw err;
  } finally {
    wipe(kek);
  }
  return { dek, payload: await openData(vault, dek) };
}

/** Re-encrypt a changed payload under the same data key. Slots are untouched. */
export async function updateVaultPayload(vault: VaultFile, dek: Uint8Array, payload: Uint8Array): Promise<VaultFile> {
  const data = toJson(await seal(dek, payload, dataAad(vault.id)));
  return { ...vault, data };
}

/** Add a passkey as an unlock method. `prfSalt` is the PRF input that produced `prfOutput`. */
export async function addPasskeySlot(
  vault: VaultFile,
  dek: Uint8Array,
  passkey: { credentialId: string; prfSalt: Uint8Array; prfOutput: Uint8Array },
): Promise<VaultFile> {
  if (passkey.prfSalt.length !== 32) throw new WalletError('BAD_REQUEST', 'PRF salt must be 32 bytes');
  const hkdfSalt = randomBytes(32);
  const kek = deriveKeyFromPrf(passkey.prfOutput, hkdfSalt);
  try {
    const sealed = await seal(kek, dek, slotAad(vault.id, 'passkey'));
    const slot: PasskeySlot = {
      type: 'passkey',
      credentialId: passkey.credentialId,
      prfSalt: toBase64(passkey.prfSalt),
      hkdfSalt: toBase64(hkdfSalt),
      ...toJson(sealed),
    };
    const others = vault.slots.filter((s) => !(s.type === 'passkey' && s.credentialId === passkey.credentialId));
    return { ...vault, slots: [...others, slot] };
  } finally {
    wipe(kek);
  }
}

/** Replace the password slot (password change). Requires the data key, i.e. an unlocked vault. */
export async function setVaultPassword(
  vault: VaultFile,
  dek: Uint8Array,
  password: string,
  kdf: Argon2idParams = DEFAULT_PASSWORD_KDF,
): Promise<VaultFile> {
  const slot = await wrapWithPassword(vault.id, dek, password, kdf);
  return { ...vault, slots: [...vault.slots.filter((s) => s.type !== 'password'), slot] };
}

export function unlockMethods(vault: VaultFile): UnlockMethod[] {
  return [...new Set(vault.slots.map((s) => s.type))];
}

// ---------------------------------------------------------------------------
// Side records: data that changes often (the address book) lives in its own
// storage entry, sealed with the same data key but bound to its own role, so
// saving it never rewrites the part that holds the recovery phrase.
// ---------------------------------------------------------------------------

/** book: contacts and past recipients. sites: the sites connected to the wallet. activity: what the user did with it. walletconnect: apps connected through WalletConnect, with their keys. */
export type SideRecordRole = 'book' | 'sites' | 'activity' | 'photos' | 'walletconnect';
export type SideRecord = SealedJson;

const sideAad = (vaultId: string, role: SideRecordRole) => utf8ToBytes(`fenvard/vault/v${VAULT_VERSION}/${vaultId}/${role}`);

export async function sealSideRecord(vault: VaultFile, dek: Uint8Array, role: SideRecordRole, plaintext: Uint8Array): Promise<SideRecord> {
  return toJson(await seal(dek, plaintext, sideAad(vault.id, role)));
}

/**
 * The record's bytes, or null when there is none or it does not open with this
 * vault's key for this role: left over from an earlier wallet, damaged, or
 * moved from another role. The caller treats that as empty.
 */
export async function openSideRecord(vault: VaultFile, dek: Uint8Array, role: SideRecordRole, value: unknown): Promise<Uint8Array | null> {
  if (!isRecord(value)) return null;
  let sealed: SealedJson;
  try {
    sealed = parseSealed(value, 16);
  } catch {
    return null;
  }
  try {
    return await open(dek, fromJson(sealed), sideAad(vault.id, role));
  } catch (err) {
    if (err instanceof DecryptError) return null;
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Parsing: the vault file comes from disk, so it is validated like any input.
// ---------------------------------------------------------------------------

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function b64(value: unknown, exactLength?: number, minLength = 1): string {
  if (typeof value !== 'string') throw new Error('expected base64 string');
  const bytes = fromBase64(value);
  if (exactLength !== undefined ? bytes.length !== exactLength : bytes.length < minLength) {
    throw new Error('unexpected length');
  }
  return value;
}

function parseSealed(v: Record<string, unknown>, minCt: number): SealedJson {
  return { iv: b64(v.iv, IV_LENGTH), ct: b64(v.ct, undefined, minCt) };
}

function parseSlot(v: unknown): VaultSlot {
  if (!isRecord(v)) throw new Error('slot is not an object');
  const sealed = parseSealed(v, KEY_LENGTH + 16);
  if (v.type === 'password') {
    if (!isRecord(v.kdf)) throw new Error('missing kdf');
    const kdf = { name: v.kdf.name, m: v.kdf.m, t: v.kdf.t, p: v.kdf.p } as Argon2idParams;
    assertKdfParams(kdf);
    return { type: 'password', kdf: { ...kdf, salt: b64(v.kdf.salt, undefined, 8) }, ...sealed };
  }
  if (v.type === 'passkey') {
    return {
      type: 'passkey',
      credentialId: b64(v.credentialId),
      prfSalt: b64(v.prfSalt, 32),
      hkdfSalt: b64(v.hkdfSalt, 32),
      ...sealed,
    };
  }
  throw new Error('unknown slot type');
}

/** Validate something read from storage. Throws WalletError on anything unexpected. */
export function parseVaultFile(value: unknown): VaultFile {
  if (!isRecord(value)) throw new WalletError('VAULT_CORRUPT', 'Vault is not an object');
  if (value.version !== VAULT_VERSION) {
    throw new WalletError('VAULT_UNSUPPORTED', `Unsupported vault version: ${String(value.version)}`);
  }
  try {
    if (typeof value.id !== 'string' || !/^[0-9a-f]{32}$/.test(value.id)) throw new Error('bad id');
    if (!isRecord(value.data)) throw new Error('missing data');
    if (!Array.isArray(value.slots) || value.slots.length === 0) throw new Error('no unlock slots');
    return {
      version: VAULT_VERSION,
      id: value.id,
      data: parseSealed(value.data, 16),
      slots: value.slots.map(parseSlot),
    };
  } catch (err) {
    if (err instanceof WalletError) throw err;
    throw new WalletError('VAULT_CORRUPT', err instanceof Error ? err.message : 'Malformed vault');
  }
}
