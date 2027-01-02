import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes, wipe } from '../bytes.ts';
import { WalletError } from '../key-errors.ts';

export const KEY_LENGTH = 32;
export const PASSWORD_SALT_LENGTH = 16;
export { MIN_PASSWORD_LENGTH } from '../../shared/password.ts';

/** Argon2id cost parameters. `m` is memory in KiB, `t` iterations, `p` lanes. */
export interface Argon2idParams {
  name: 'argon2id';
  m: number;
  t: number;
  p: number;
}

/**
 * RFC 9106 §4 "second recommended option" (64 MiB, 3 passes), with a single
 * lane because JavaScript runs the lanes one after another anyway. Memory
 * hardness is what makes a stolen vault file expensive to brute-force on GPUs.
 * The parameters are stored next to each password slot, so they can be raised
 * later without breaking existing vaults.
 */
export const DEFAULT_PASSWORD_KDF: Argon2idParams = { name: 'argon2id', m: 64 * 1024, t: 3, p: 1 };

// Upper bounds only protect us from a corrupted vault file freezing the browser.
const MAX_MEMORY_KIB = 1024 * 1024;
const MAX_ITERATIONS = 16;
const MAX_LANES = 8;

export function assertKdfParams(params: Argon2idParams): void {
  const ok =
    params.name === 'argon2id' &&
    Number.isInteger(params.m) &&
    Number.isInteger(params.t) &&
    Number.isInteger(params.p) &&
    params.p >= 1 &&
    params.p <= MAX_LANES &&
    params.t >= 1 &&
    params.t <= MAX_ITERATIONS &&
    params.m >= 8 * params.p &&
    params.m <= MAX_MEMORY_KIB;
  if (!ok) throw new WalletError('VAULT_UNSUPPORTED', 'Unsupported password KDF parameters');
}

/**
 * Password -> 32-byte key-encryption key. The password is NFKC-normalized so
 * the same characters typed on different keyboards produce the same key.
 */
export async function deriveKeyFromPassword(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams,
): Promise<Uint8Array> {
  assertKdfParams(params);
  const input = utf8ToBytes(password.normalize('NFKC'));
  try {
    return await argon2idAsync(input, salt, {
      m: params.m,
      t: params.t,
      p: params.p,
      dkLen: KEY_LENGTH,
      asyncTick: 10,
    });
  } finally {
    wipe(input);
  }
}

const PASSKEY_KEK_INFO = utf8ToBytes('fenvard/vault/v1/passkey-kek');

/**
 * WebAuthn PRF output -> 32-byte key-encryption key. The PRF output is already
 * a uniformly random secret bound to the passkey, so HKDF is enough here; no
 * slow hashing is needed.
 */
export function deriveKeyFromPrf(prfOutput: Uint8Array, hkdfSalt: Uint8Array): Uint8Array {
  if (prfOutput.length !== 32) throw new WalletError('BAD_REQUEST', 'PRF output must be 32 bytes');
  return hkdf(sha256, prfOutput, hkdfSalt, PASSKEY_KEK_INFO, KEY_LENGTH);
}
