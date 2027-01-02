/**
 * Stellar addresses ("G…", StrKey): a version byte, the ed25519 public key and
 * a CRC16-XModem checksum, in base32.
 *
 * Checked against published test vectors (tests/unit/stellar-address.test.ts).
 */
import { concatBytes } from '@noble/hashes/utils.js';
import { base32nopad } from '@scure/base';

/** The version byte of an account address ("G"). */
export const STELLAR_ACCOUNT_VERSION = 6 << 3;

/** CRC16-XModem, StrKey's checksum. */
export function stellarCrc16(bytes: Uint8Array): number {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

export function stellarAddressFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error('Not an ed25519 public key');
  const payload = concatBytes(Uint8Array.of(STELLAR_ACCOUNT_VERSION), publicKey);
  const crc = stellarCrc16(payload);
  return base32nopad.encode(concatBytes(payload, Uint8Array.of(crc & 0xff, crc >> 8)));
}
