/**
 * TON addresses. An account is a smart contract, the standard v4R2 wallet
 * (as most wallets use): its address is the hash of its initial state (the
 * v4R2 code and data holding the public key), on the base workchain. Wallets
 * show it "UQ…" (non-bounceable): base64url of a flag, the workchain, the
 * hash and a CRC16.
 *
 * Checked against published test vectors (tests/unit/ton-address.test.ts).
 */
import { base64, base64urlnopad } from '@scure/base';
import { Builder, type Cell, parseBoc } from './ton-cell.ts';

/** The standard v4R2 wallet contract's code. */
const WALLET_V4R2_CODE = 'te6cckECFAEAAtQAART/APSkE/S88sgLAQIBIAIDAgFIBAUE+PKDCNcYINMf0x/THwL4I7vyZO1E0NMf0x/T//QE0VFDuvKhUVG68qIF+QFUEGT5EPKj+AAkpMjLH1JAyx9SMMv/UhD0AMntVPgPAdMHIcAAn2xRkyDXSpbTB9QC+wDoMOAhwAHjACHAAuMAAcADkTDjDQOkyMsfEssfy/8QERITAubQAdDTAyFxsJJfBOAi10nBIJJfBOAC0x8hghBwbHVnvSKCEGRzdHK9sJJfBeAD+kAwIPpEAcjKB8v/ydDtRNCBAUDXIfQEMFyBAQj0Cm+hMbOSXwfgBdM/yCWCEHBsdWe6kjgw4w0DghBkc3RyupJfBuMNBgcCASAICQB4AfoA9AQw+CdvIjBQCqEhvvLgUIIQcGx1Z4MesXCAGFAEywUmzxZY+gIZ9ADLaRfLH1Jgyz8gyYBA+wAGAIpQBIEBCPRZMO1E0IEBQNcgyAHPFvQAye1UAXKwjiOCEGRzdHKDHrFwgBhQBcsFUAPPFiP6AhPLassfyz/JgED7AJJfA+ICASAKCwBZvSQrb2omhAgKBrkPoCGEcNQICEekk30pkQzmkD6f+YN4EoAbeBAUiYcVnzGEAgFYDA0AEbjJftRNDXCx+AA9sp37UTQgQFA1yH0BDACyMoHy//J0AGBAQj0Cm+hMYAIBIA4PABmtznaiaEAga5Drhf/AABmvHfaiaEAQa5DrhY/AAG7SB/oA1NQi+QAFyMoHFcv/ydB3dIAYyMsFywIizxZQBfoCFMtrEszMyXP7AMhAFIEBCPRR8qcCAHCBAQjXGPoA0z/IVCBHgQEI9FHyp4IQbm90ZXB0gBjIywXLAlAGzxZQBPoCFMtqEssfyz/Jc/sAAgBsgQEI1xj6ANM/MFIkgQEI9Fnyp4IQZHN0cnB0gBjIywXLAlAFzxZQA/oCE8tqyx8Syz/Jc/sAAAr0AMntVGliJeU=';
/** The wallet id every standard v4R2 wallet on the base workchain uses. */
export const TON_WALLET_ID = 0x29a9a317;
let code: Cell | null = null;
const walletCode = () => (code ??= parseBoc(base64.decode(WALLET_V4R2_CODE)));

/** CRC16-XModem, the checksum of an address written in base64url. */
export function tonCrc16(bytes: Uint8Array): number {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

export function formatTonAddress(address: { workchain: number; hash: Uint8Array }, bounceable: boolean): string {
  const body = new Uint8Array(36);
  body[0] = bounceable ? 0x11 : 0x51;
  body[1] = address.workchain & 0xff;
  body.set(address.hash, 2);
  const crc = tonCrc16(body.subarray(0, 34));
  body[34] = crc >> 8;
  body[35] = crc & 0xff;
  return base64urlnopad.encode(body);
}

/** The wallet's initial state: v4R2 code, and data (seqno 0, wallet id, public key, no plugins). */
export function tonStateInit(publicKey: Uint8Array): Cell {
  const data = new Builder().uint(0, 32).uint(TON_WALLET_ID, 32).bytes(publicKey).bit(0).end();
  // split_depth: none, special: none, code: yes, data: yes, library: none.
  return new Builder().bit(0).bit(0).bit(1).ref(walletCode()).bit(1).ref(data).bit(0).end();
}

/** The account's address (non-bounceable, as wallets show it). */
export function tonAddressFromPublicKey(publicKey: Uint8Array): string {
  return formatTonAddress({ workchain: 0, hash: tonStateInit(publicKey).hash() }, false);
}
