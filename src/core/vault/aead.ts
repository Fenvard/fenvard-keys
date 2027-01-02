import { randomBytes } from '../bytes.ts';

export const IV_LENGTH = 12;

/** Thrown when authentication fails: wrong key, tampered ciphertext or wrong context. */
export class DecryptError extends Error {
  constructor() {
    super('Decryption failed');
    this.name = 'DecryptError';
  }
}

// TypeScript's lib types want ArrayBuffer-backed views; a copy also keeps
// WebCrypto away from any shared or resizable buffer.
function buf(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer as ArrayBuffer;
}

async function importKey(key: Uint8Array, usage: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  if (key.length !== 32) throw new Error('AES-256-GCM needs a 32-byte key');
  return crypto.subtle.importKey('raw', buf(key), { name: 'AES-GCM' }, false, [usage]);
}

export interface Sealed {
  iv: Uint8Array;
  /** Ciphertext with the 16-byte GCM tag appended. */
  ct: Uint8Array;
}

/**
 * AES-256-GCM with a fresh random 96-bit nonce. `aad` is authenticated but not
 * encrypted; it ties the ciphertext to the place it is allowed to be used.
 */
export async function seal(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Sealed> {
  const iv = randomBytes(IV_LENGTH);
  const cryptoKey = await importKey(key, 'encrypt');
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: buf(iv), additionalData: buf(aad), tagLength: 128 },
    cryptoKey,
    buf(plaintext),
  );
  return { iv, ct: new Uint8Array(ct) };
}

export async function open(key: Uint8Array, sealed: Sealed, aad: Uint8Array): Promise<Uint8Array> {
  if (sealed.iv.length !== IV_LENGTH || sealed.ct.length < 16) throw new DecryptError();
  const cryptoKey = await importKey(key, 'decrypt');
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: buf(sealed.iv), additionalData: buf(aad), tagLength: 128 },
      cryptoKey,
      buf(sealed.ct),
    );
    return new Uint8Array(pt);
  } catch {
    throw new DecryptError();
  }
}
