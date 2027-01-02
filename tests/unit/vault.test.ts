import { argon2id } from '@noble/hashes/argon2.js';
import { describe, expect, it } from 'vitest';
import { bytesToHex, fromBase64, randomBytes, toBase64, utf8ToBytes } from '../../src/core/bytes.ts';
import { WalletError } from '../../src/core/key-errors.ts';
import { DecryptError, open, seal } from '../../src/core/vault/aead.ts';
import {
  type Argon2idParams,
  DEFAULT_PASSWORD_KDF,
  deriveKeyFromPassword,
  deriveKeyFromPrf,
} from '../../src/core/vault/kdf.ts';
import { decodePayload, encodePayload, standardAccount, type VaultPayload } from '../../src/core/vault/payload.ts';
import {
  addPasskeySlot,
  createVault,
  openVaultWithDek,
  openVaultWithPasskey,
  openVaultWithPassword,
  parseVaultFile,
  setVaultPassword,
  unlockMethods,
  updateVaultPayload,
  type VaultFile,
} from '../../src/core/vault/vault.ts';

// Tiny cost so the suite is fast. Production parameters are tested separately below.
const FAST: Argon2idParams = { name: 'argon2id', m: 64, t: 1, p: 1 };
const SECRET = utf8ToBytes('the secret payload');

const expectCode = async (promise: Promise<unknown>, code: string) => {
  await expect(promise).rejects.toSatisfy((err) => err instanceof WalletError && err.code === code);
};

/** Flip one bit inside a base64-encoded field. */
const corrupt = (b64: string) => {
  const bytes = fromBase64(b64);
  bytes[bytes.length - 1]! ^= 0x01;
  return toBase64(bytes);
};

describe('AES-256-GCM', () => {
  it('round-trips and uses a fresh nonce each time', async () => {
    const key = randomBytes(32);
    const aad = utf8ToBytes('ctx');
    const a = await seal(key, SECRET, aad);
    const b = await seal(key, SECRET, aad);
    expect(bytesToHex(a.iv)).not.toBe(bytesToHex(b.iv));
    expect(bytesToHex(a.ct)).not.toBe(bytesToHex(b.ct));
    expect(a.ct).toHaveLength(SECRET.length + 16);
    expect(await open(key, a, aad)).toEqual(SECRET);
  });

  it('fails on a wrong key, wrong context or modified ciphertext', async () => {
    const key = randomBytes(32);
    const aad = utf8ToBytes('ctx');
    const sealed = await seal(key, SECRET, aad);
    await expect(open(randomBytes(32), sealed, aad)).rejects.toBeInstanceOf(DecryptError);
    await expect(open(key, sealed, utf8ToBytes('other'))).rejects.toBeInstanceOf(DecryptError);
    const tampered = { iv: sealed.iv, ct: sealed.ct.slice() };
    tampered.ct[0]! ^= 0x80;
    await expect(open(key, tampered, aad)).rejects.toBeInstanceOf(DecryptError);
  });
});

describe('key derivation', () => {
  it('Argon2id matches the RFC 9106 reference vector', () => {
    const tag = argon2id(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), {
      m: 32,
      t: 3,
      p: 4,
      dkLen: 32,
      key: new Uint8Array(8).fill(3),
      personalization: new Uint8Array(12).fill(4),
    });
    expect(bytesToHex(tag)).toBe('0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
  });

  it('is deterministic and sensitive to password and salt', async () => {
    const salt = randomBytes(16);
    const a = await deriveKeyFromPassword('correct horse', salt, FAST);
    expect(a).toHaveLength(32);
    expect(await deriveKeyFromPassword('correct horse', salt, FAST)).toEqual(a);
    expect(await deriveKeyFromPassword('correct horsf', salt, FAST)).not.toEqual(a);
    expect(await deriveKeyFromPassword('correct horse', randomBytes(16), FAST)).not.toEqual(a);
  });

  it('treats visually identical Unicode passwords as the same', async () => {
    const salt = randomBytes(16);
    const composed = await deriveKeyFromPassword('naïve-café', salt, FAST);
    const decomposed = await deriveKeyFromPassword('naïve-café', salt, FAST);
    expect(decomposed).toEqual(composed);
  });

  it('ships with RFC 9106 parameters and they work', async () => {
    expect(DEFAULT_PASSWORD_KDF).toEqual({ name: 'argon2id', m: 65536, t: 3, p: 1 });
    const key = await deriveKeyFromPassword('correct horse', new Uint8Array(16).fill(9), DEFAULT_PASSWORD_KDF);
    expect(key).toHaveLength(32);
  });

  it('rejects absurd parameters from a corrupted file', async () => {
    const salt = randomBytes(16);
    await expectCode(deriveKeyFromPassword('x', salt, { ...FAST, m: 64 * 1024 * 1024 }), 'VAULT_UNSUPPORTED');
    await expectCode(deriveKeyFromPassword('x', salt, { ...FAST, t: 0 }), 'VAULT_UNSUPPORTED');
    await expectCode(deriveKeyFromPassword('x', salt, { ...FAST, name: 'pbkdf2' as 'argon2id' }), 'VAULT_UNSUPPORTED');
  });

  it('derives passkey keys with HKDF', () => {
    const prf = randomBytes(32);
    const salt = randomBytes(32);
    expect(deriveKeyFromPrf(prf, salt)).toEqual(deriveKeyFromPrf(prf, salt));
    expect(deriveKeyFromPrf(prf, randomBytes(32))).not.toEqual(deriveKeyFromPrf(prf, salt));
    expect(() => deriveKeyFromPrf(randomBytes(16), salt)).toThrow();
  });
});

describe('vault', () => {
  it('opens with the right password and nothing else', async () => {
    const { vault, dek } = await createVault(SECRET, 'lobo-cinzento-do-norte', FAST);
    const opened = await openVaultWithPassword(vault, 'lobo-cinzento-do-norte');
    expect(opened.payload).toEqual(SECRET);
    expect(opened.dek).toEqual(dek);
    await expectCode(openVaultWithPassword(vault, 'lobo-cinzento-do-sul'), 'WRONG_PASSWORD');
    await expectCode(openVaultWithPassword(vault, ''), 'WRONG_PASSWORD');
  });

  it('never stores the payload or the key in the clear', async () => {
    const { vault, dek } = await createVault(SECRET, 'lobo-cinzento-do-norte', FAST);
    const onDisk = JSON.stringify(vault);
    expect(onDisk).not.toContain('secret payload');
    expect(onDisk).not.toContain(toBase64(SECRET));
    expect(onDisk).not.toContain(toBase64(dek));
    expect(onDisk).not.toContain('lobo');
  });

  it('survives a JSON round trip through storage', async () => {
    const { vault } = await createVault(SECRET, 'pw-12345678', FAST);
    const restored = parseVaultFile(JSON.parse(JSON.stringify(vault)));
    expect(restored).toEqual(vault);
    expect((await openVaultWithPassword(restored, 'pw-12345678')).payload).toEqual(SECRET);
  });

  it('produces different ciphertext for the same input', async () => {
    const a = await createVault(SECRET, 'pw-12345678', FAST);
    const b = await createVault(SECRET, 'pw-12345678', FAST);
    expect(a.vault.id).not.toBe(b.vault.id);
    expect(a.vault.data.ct).not.toBe(b.vault.data.ct);
    expect(a.vault.slots[0]!.ct).not.toBe(b.vault.slots[0]!.ct);
  });

  it('detects tampering with the encrypted data', async () => {
    const { vault } = await createVault(SECRET, 'pw-12345678', FAST);
    const tampered: VaultFile = { ...vault, data: { ...vault.data, ct: corrupt(vault.data.ct) } };
    await expectCode(openVaultWithPassword(tampered, 'pw-12345678'), 'VAULT_CORRUPT');
  });

  it('detects tampering with the wrapped key', async () => {
    const { vault } = await createVault(SECRET, 'pw-12345678', FAST);
    const slot = vault.slots[0]!;
    const tampered: VaultFile = { ...vault, slots: [{ ...slot, ct: corrupt(slot.ct) }] };
    await expectCode(openVaultWithPassword(tampered, 'pw-12345678'), 'WRONG_PASSWORD');
  });

  it('refuses pieces transplanted from another vault with the same password', async () => {
    const a = await createVault(SECRET, 'pw-12345678', FAST);
    const b = await createVault(utf8ToBytes('other payload'), 'pw-12345678', FAST);
    // slot of B placed into A: the context (vault id) no longer matches
    await expectCode(openVaultWithPassword({ ...a.vault, slots: b.vault.slots }, 'pw-12345678'), 'WRONG_PASSWORD');
    // data of B placed into A, opened with A's valid slot
    await expectCode(openVaultWithPassword({ ...a.vault, data: b.vault.data }, 'pw-12345678'), 'VAULT_CORRUPT');
  });

  it('re-opens with the data key and re-encrypts a changed payload', async () => {
    const { vault, dek } = await createVault(SECRET, 'pw-12345678', FAST);
    expect(await openVaultWithDek(vault, dek)).toEqual(SECRET);
    await expectCode(openVaultWithDek(vault, randomBytes(32)), 'VAULT_CORRUPT');

    const next = utf8ToBytes('changed payload');
    const updated = await updateVaultPayload(vault, dek, next);
    expect(updated.slots).toEqual(vault.slots);
    expect(updated.data.iv).not.toBe(vault.data.iv);
    expect((await openVaultWithPassword(updated, 'pw-12345678')).payload).toEqual(next);
  });

  it('changes the password without touching the data', async () => {
    const { vault, dek } = await createVault(SECRET, 'old-password-1', FAST);
    const changed = await setVaultPassword(vault, dek, 'new-password-2', FAST);
    expect(changed.data).toEqual(vault.data);
    expect(changed.slots).toHaveLength(1);
    expect((await openVaultWithPassword(changed, 'new-password-2')).payload).toEqual(SECRET);
    await expectCode(openVaultWithPassword(changed, 'old-password-1'), 'WRONG_PASSWORD');
  });

  it('unlocks with a passkey slot as well as the password', async () => {
    const { vault, dek } = await createVault(SECRET, 'pw-12345678', FAST);
    const prfSalt = randomBytes(32);
    const prfOutput = randomBytes(32);
    const withPasskey = await addPasskeySlot(vault, dek, { credentialId: 'Y3JlZC0x', prfSalt, prfOutput });

    expect(unlockMethods(vault)).toEqual(['password']);
    expect(unlockMethods(withPasskey)).toEqual(['password', 'passkey']);
    expect(parseVaultFile(JSON.parse(JSON.stringify(withPasskey)))).toEqual(withPasskey);

    const opened = await openVaultWithPasskey(withPasskey, 'Y3JlZC0x', prfOutput);
    expect(opened.payload).toEqual(SECRET);
    expect(opened.dek).toEqual(dek);
    expect((await openVaultWithPassword(withPasskey, 'pw-12345678')).payload).toEqual(SECRET);

    await expectCode(openVaultWithPasskey(withPasskey, 'Y3JlZC0x', randomBytes(32)), 'WRONG_PASSKEY');
    await expectCode(openVaultWithPasskey(withPasskey, 'b3RoZXI=', prfOutput), 'WRONG_PASSKEY');
    await expectCode(openVaultWithPasskey(vault, 'Y3JlZC0x', prfOutput), 'WRONG_PASSKEY');
  });

  it('rejects malformed vault files', async () => {
    const { vault } = await createVault(SECRET, 'pw-12345678', FAST);
    const bad = (patch: object) => () => parseVaultFile({ ...JSON.parse(JSON.stringify(vault)), ...patch });
    const code = (fn: () => unknown) => {
      try {
        fn();
      } catch (err) {
        return err instanceof WalletError ? err.code : 'not a WalletError';
      }
      return 'did not throw';
    };
    expect(code(() => parseVaultFile(null))).toBe('VAULT_CORRUPT');
    expect(code(() => parseVaultFile('vault'))).toBe('VAULT_CORRUPT');
    expect(code(bad({ version: 2 }))).toBe('VAULT_UNSUPPORTED');
    expect(code(bad({ id: 'nope' }))).toBe('VAULT_CORRUPT');
    expect(code(bad({ slots: [] }))).toBe('VAULT_CORRUPT');
    expect(code(bad({ data: { iv: 'AAAA', ct: vault.data.ct } }))).toBe('VAULT_CORRUPT');
    expect(code(bad({ data: { iv: vault.data.iv, ct: 'not base64!' } }))).toBe('VAULT_CORRUPT');
    expect(code(bad({ slots: [{ ...vault.slots[0], type: 'pin' }] }))).toBe('VAULT_CORRUPT');
    expect(code(bad({ slots: [{ ...vault.slots[0], kdf: { name: 'argon2id', m: 2 ** 40, t: 1, p: 1, salt: 'AAAAAAAAAAA=' } }] }))).toBe(
      'VAULT_UNSUPPORTED',
    );
  });
});

describe('payload', () => {
  const payload: VaultPayload = {
    v: 2,
    keyrings: [
      {
        id: 'k1',
        type: 'hd',
        mnemonic: 'test test test test test test test test test test test junk',
        createdAt: 1_700_000_000_000,
        backedUp: false,
        discoveredAt: null,
        accounts: [
          standardAccount('a0', 0),
          {
            id: 'a1',
            index: 1,
            name: 'Savings',
            evm: [{ scheme: 'bip44-account', index: 1 }, { scheme: 'bip44', index: 1 }],
            solana: [{ scheme: 'bip44', index: 1 }],
          },
        ],
      },
    ],
  };

  it('round-trips', () => {
    expect(decodePayload(encodePayload(payload))).toEqual({ payload, migrated: false });
  });

  it('upgrades the first format: same accounts on the standard paths, search still to do', () => {
    const v1 = {
      v: 1,
      keyrings: [
        {
          id: 'k1',
          type: 'hd',
          mnemonic: 'test test test test test test test test test test test junk',
          createdAt: 1_700_000_000_000,
          backedUp: true,
          accounts: [{ index: 0, name: null }, { index: 4, name: 'Savings' }],
        },
      ],
    };
    const decoded = decodePayload(utf8ToBytes(JSON.stringify(v1)));
    expect(decoded.migrated).toBe(true);
    expect(decoded.payload).toEqual({
      v: 2,
      keyrings: [
        {
          id: 'k1',
          type: 'hd',
          mnemonic: v1.keyrings[0]!.mnemonic,
          createdAt: 1_700_000_000_000,
          backedUp: true,
          discoveredAt: null,
          accounts: [standardAccount('k1:0', 0), standardAccount('k1:4', 4, 'Savings')],
        },
      ],
    });
    // and what it produces is itself a valid current payload
    expect(decodePayload(encodePayload(decoded.payload))).toEqual({ payload: decoded.payload, migrated: false });
  });

  it('rejects anything malformed', () => {
    const broken = (mutate: (p: any) => void) => {
      const copy = JSON.parse(JSON.stringify(payload));
      mutate(copy);
      try {
        decodePayload(utf8ToBytes(JSON.stringify(copy)));
      } catch (err) {
        return err instanceof WalletError ? err.code : 'not a WalletError';
      }
      return 'did not throw';
    };
    expect(broken((p) => (p.v = 3))).toBe('VAULT_UNSUPPORTED');
    expect(broken((p) => (p.keyrings = []))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].mnemonic = 'not a phrase'))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts = []))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts[1].index = 0))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts[0].index = -1))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].type = 'hardware'))).toBe('VAULT_CORRUPT');
    expect(broken((p) => delete p.keyrings[0].discoveredAt)).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts[1].id = 'a0'))).toBe('VAULT_CORRUPT');
    // keys must be of a known scheme, belong to their account, and not repeat
    expect(broken((p) => (p.keyrings[0].accounts[0].evm = []))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts[0].solana = []))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts[0].evm[0].scheme = "m/0'"))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts[0].evm[0].index = 7))).toBe('VAULT_CORRUPT');
    expect(broken((p) => p.keyrings[0].accounts[1].evm.push({ scheme: 'bip44', index: 1 }))).toBe('VAULT_CORRUPT');
    expect(broken((p) => (p.keyrings[0].accounts[1].solana[0].scheme = 'cli'))).toBe('VAULT_CORRUPT');
    expect(() => decodePayload(utf8ToBytes('{not json'))).toThrow(WalletError);
  });
});
