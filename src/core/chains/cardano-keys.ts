/**
 * Cardano keys and base addresses ("addr1…").
 *
 * - Keys follow Icarus (CIP-3), as most Cardano wallets do: the master key
 *   comes from the recovery phrase's entropy (not its BIP-39 seed), and
 *   children by BIP32-Ed25519, on m/1852'/1815'/i'/0/0 (payment) and
 *   m/1852'/1815'/i'/2/0 (stake).
 * - The `secp256k1-bip44` scheme (secp256k1CardanoKey), used by some wallets:
 *   one plain ed25519 secret (32 bytes) that both pays and stakes, so its
 *   address carries the same key hash twice.
 * - A base address is a header byte and the BLAKE2b-224 hashes of the
 *   payment and stake public keys, in bech32.
 *
 * Checked against published test vectors (tests/unit/cardano-keys.test.ts).
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { bech32 } from '@scure/base';

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const HARDENED = 0x80000000;
const le = (bytes: Uint8Array) => bytes.reduceRight((n, b) => (n << 8n) | BigInt(b), 0n);
const toLe = (n: bigint, length = 32) => Uint8Array.from({ length }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));
const u32le = (v: number) => Uint8Array.from([v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]);
const blake224 = (b: Uint8Array) => blake2b(b, { dkLen: 28 });

/** An extended private key: kL ‖ kR (64 bytes) and its chain code. */
interface XPrv {
  key: Uint8Array;
  chainCode: Uint8Array;
}

/** The public key of an extended private key: kL times the base point (no hashing, no clamping). */
export const cardanoPublicKey = (key: Uint8Array): Uint8Array => ed25519.Point.BASE.multiply(le(key.subarray(0, 32)) % L).toBytes();

/** Icarus: PBKDF2-HMAC-SHA512 of the phrase's entropy (empty passphrase), clamped. */
export function cardanoMasterKey(entropy: Uint8Array): XPrv {
  const raw = pbkdf2(sha512, new Uint8Array(), entropy, { c: 4096, dkLen: 96 });
  raw[0]! &= 0b1111_1000;
  raw[31]! &= 0b0001_1111;
  raw[31]! |= 0b0100_0000;
  return { key: raw.slice(0, 64), chainCode: raw.slice(64) };
}

/** One BIP32-Ed25519 (V2) step. */
function child(parent: XPrv, index: number): XPrv {
  const hardened = index >= HARDENED;
  const data = hardened ? concatBytes(Uint8Array.of(0), parent.key) : concatBytes(Uint8Array.of(2), cardanoPublicKey(parent.key));
  const i = u32le(index);
  const z = hmac(sha512, parent.chainCode, concatBytes(data, i));
  const c = hmac(sha512, parent.chainCode, concatBytes(Uint8Array.of(hardened ? 1 : 3), data.subarray(1), i));
  const kL = 8n * le(z.subarray(0, 28)) + le(parent.key.subarray(0, 32));
  const kR = (le(z.subarray(32)) + le(parent.key.subarray(32))) % 2n ** 256n;
  return { key: concatBytes(toLe(kL), toLe(kR)), chainCode: c.slice(32) };
}

function derive(master: XPrv, path: readonly number[]): XPrv {
  return path.reduce(child, master);
}

/** The payment key and the stake key of an account (64 bytes each, kL ‖ kR), together: 128 bytes. The caller wipes it. */
export function deriveCardanoKeys(entropy: Uint8Array, index: number): Uint8Array {
  const master = cardanoMasterKey(entropy);
  const account = derive(master, [1852 + HARDENED, 1815 + HARDENED, index + HARDENED]);
  const payment = derive(account, [0, 0]);
  const stake = derive(account, [2, 0]);
  const out = concatBytes(payment.key, stake.key);
  for (const k of [master, account, payment, stake]) {
    k.key.fill(0);
    k.chainCode.fill(0);
  }
  return out;
}

/** Base address, main network: header 0x01, payment key hash, stake key hash. */
export function cardanoAddress(paymentPublicKey: Uint8Array, stakePublicKey: Uint8Array): string {
  const bytes = concatBytes(Uint8Array.of(0x01), blake224(paymentPublicKey), blake224(stakePublicKey));
  return bech32.encode('addr', bech32.toWords(bytes), false);
}

/** Icarus keys are 128 bytes (payment ‖ stake, both extended); a `secp256k1-bip44` key is one 32-byte ed25519 secret. */
export const isSingleCardanoKey = (keys: Uint8Array) => keys.length === 32;

/**
 * The `secp256k1-bip44` Cardano key, from a secp256k1 BIP-32 key on m/44'/1815'/i'/0/0:
 * the Byron-era root seed step (HMAC-SHA512 keyed with that key, over
 * "Root Seed Chain n", until the hashed half has bit 5 of byte 31 clear). The
 * first half is the ed25519 secret. The caller wipes both.
 */
export function secp256k1CardanoKey(secret: Uint8Array): Uint8Array {
  for (let n = 1; n <= 1000; n++) {
    const digest = hmac(sha512, secret, new TextEncoder().encode(`Root Seed Chain ${n}`));
    const key = digest.slice(0, 32);
    const hashed = sha512(key);
    const usable = (hashed[31]! & 0x20) === 0;
    digest.fill(0);
    hashed.fill(0);
    if (usable) return key;
    key.fill(0);
  }
  throw new Error('No Cardano key on the secp256k1-bip44 scheme');
}

/** The payment public key of an account's keys, either form. */
export function cardanoPaymentPublicKey(keys: Uint8Array): Uint8Array {
  return isSingleCardanoKey(keys) ? ed25519.getPublicKey(keys) : cardanoPublicKey(keys.subarray(0, 64));
}

export function cardanoAddressFromKeys(keys: Uint8Array): string {
  if (isSingleCardanoKey(keys)) {
    const publicKey = ed25519.getPublicKey(keys);
    return cardanoAddress(publicKey, publicKey);
  }
  return cardanoAddress(cardanoPublicKey(keys.subarray(0, 64)), cardanoPublicKey(keys.subarray(64, 128)));
}
