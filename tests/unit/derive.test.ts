import { describe, expect, it } from 'vitest';
import { bytesToHex } from '../../src/core/bytes.ts';
import {
  deriveEvmAddress,
  deriveEvmPrivateKey,
  evmDerivationPath,
  toChecksumAddress,
} from '../../src/core/derive/evm.ts';
import {
  deriveSolanaAddress,
  deriveSolanaSecretKey,
  slip10DeriveEd25519,
  solanaAddressFromSecretKey,
  solanaDerivationPath,
} from '../../src/core/derive/solana.ts';
import { deriveCandidates } from '../../src/core/accounts.ts';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58 } from '@scure/base';
import {
  createMnemonic,
  isValidMnemonic,
  mnemonicToSeed,
  mnemonicWords,
  normalizeMnemonic,
} from '../../src/core/mnemonic.ts';
import slip10 from '../fixtures/slip10-ed25519.json' with { type: 'json' };

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
// The public development phrase used by Hardhat and Anvil. Never fund it.
const TEST_JUNK = 'test test test test test test test test test test test junk';

const hexToBytes = (hex: string) => Uint8Array.from(hex.match(/.{2}/g)!.map((b) => parseInt(b, 16)));

describe('BIP-39 mnemonic', () => {
  it('generates valid 12 and 24 word phrases', () => {
    const twelve = createMnemonic();
    const twentyFour = createMnemonic(256);
    expect(mnemonicWords(twelve)).toHaveLength(12);
    expect(mnemonicWords(twentyFour)).toHaveLength(24);
    expect(isValidMnemonic(twelve)).toBe(true);
    expect(isValidMnemonic(twentyFour)).toBe(true);
  });

  it('never repeats a phrase', () => {
    const seen = new Set(Array.from({ length: 50 }, () => createMnemonic()));
    expect(seen.size).toBe(50);
  });

  it('derives the reference seed (BIP-39 vector, no passphrase)', () => {
    expect(bytesToHex(mnemonicToSeed(ABANDON))).toBe(
      '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4',
    );
  });

  it('normalizes case and whitespace', () => {
    expect(normalizeMnemonic(`  ABANDON\tabandon\n abandon   abandon abandon abandon abandon abandon abandon abandon abandon About `)).toBe(ABANDON);
  });

  it('rejects a bad checksum, unknown words and wrong lengths', () => {
    expect(isValidMnemonic(ABANDON.replace(/about$/, 'abandon'))).toBe(false);
    expect(isValidMnemonic(ABANDON.replace(/about$/, 'fenvard'))).toBe(false);
    expect(isValidMnemonic('abandon abandon about')).toBe(false);
    expect(isValidMnemonic('')).toBe(false);
    // a phrase made for pictures and examples: its checksum is wrong on purpose, so nobody can use it
    expect(isValidMnemonic('ethics cliff scene medal country rice blanket humble word hobby vintage camera')).toBe(false);
  });
});

describe('EVM derivation (BIP-32/44, secp256k1)', () => {
  it('uses the standard path', () => {
    expect(evmDerivationPath(0)).toBe("m/44'/60'/0'/0/0");
    expect(evmDerivationPath(7)).toBe("m/44'/60'/0'/0/7");
  });

  it('matches the well-known Hardhat/Anvil accounts', () => {
    const seed = mnemonicToSeed(TEST_JUNK);
    expect(bytesToHex(deriveEvmPrivateKey(seed, 0))).toBe(
      'ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
    );
    expect(deriveEvmAddress(seed, 0)).toBe('0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266');
    expect(deriveEvmAddress(seed, 1)).toBe('0x70997970C51812dc3A010C7d01b50e0d17dc79C8');
    expect(deriveEvmAddress(seed, 2)).toBe('0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC');
  });

  it('matches the reference address of the all-zero-entropy phrase', () => {
    expect(deriveEvmAddress(mnemonicToSeed(ABANDON), 0)).toBe('0x9858EfFD232B4033E47d90003D41EC34EcaEda94');
  });

  it('applies the EIP-55 checksum (vectors from the EIP)', () => {
    for (const address of [
      '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
      '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
      '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
      '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
    ]) {
      expect(toChecksumAddress(address.toLowerCase())).toBe(address);
      expect(toChecksumAddress(address.toUpperCase().replace('0X', '0x'))).toBe(address);
    }
    expect(() => toChecksumAddress('0x1234')).toThrow();
  });

  it('knows the paths other wallets use', () => {
    expect(evmDerivationPath(3, 'bip44')).toBe("m/44'/60'/0'/0/3");
    expect(evmDerivationPath(3, 'bip44-account')).toBe("m/44'/60'/3'/0/0");
    expect(evmDerivationPath(3, 'legacy')).toBe("m/44'/60'/0'/3");

    const seed = mnemonicToSeed(TEST_JUNK);
    // the first bip44-account address is the standard one; later ones are not
    expect(deriveEvmAddress(seed, 0, 'bip44-account')).toBe(deriveEvmAddress(seed, 0, 'bip44'));
    expect(deriveEvmAddress(seed, 1, 'bip44-account')).not.toBe(deriveEvmAddress(seed, 1, 'bip44'));
    const all = [0, 1, 2].flatMap((i) => (['bip44', 'bip44-account', 'legacy'] as const).map((s) => deriveEvmAddress(seed, i, s)));
    expect(new Set(all).size).toBe(8); // 9 derivations, one shared
  });

  it('rejects out-of-range account indexes', () => {
    const seed = mnemonicToSeed(ABANDON);
    expect(() => deriveEvmAddress(seed, -1)).toThrow();
    expect(() => deriveEvmAddress(seed, 1.5)).toThrow();
    expect(() => deriveEvmAddress(seed, 0x80000000)).toThrow();
  });
});

describe('Solana derivation (SLIP-0010, ed25519)', () => {
  for (const vector of slip10.vectors) {
    it(`matches the official ${vector.name}`, () => {
      expect(vector.chains.length).toBeGreaterThanOrEqual(6);
      for (const chain of vector.chains) {
        const path = chain.path === 'm' ? [] : chain.path.slice(2).split('/').map((part) => parseInt(part, 10));
        const node = slip10DeriveEd25519(hexToBytes(vector.seed), path);
        expect(bytesToHex(node.key), chain.path).toBe(chain.privateKey);
        expect(bytesToHex(node.chainCode), chain.path).toBe(chain.chainCode);
        // SLIP-0010 prefixes ed25519 public keys with a zero byte
        expect('00' + bytesToHex(ed25519.getPublicKey(node.key)), chain.path).toBe(chain.publicKey);
      }
    });
  }

  it("derives the standard Solana address (m/44'/501'/0'/0')", () => {
    const seed = mnemonicToSeed(ABANDON);
    expect(deriveSolanaAddress(seed, 0)).toBe('HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk');
    expect(deriveSolanaAddress(seed, 1)).not.toBe(deriveSolanaAddress(seed, 0));
  });

  it('encodes addresses as the base58 public key', () => {
    const secret = slip10DeriveEd25519(mnemonicToSeed(ABANDON), [44, 501, 0, 0]).key;
    const address = solanaAddressFromSecretKey(secret);
    expect(base58.decode(address)).toHaveLength(32);
    expect(bytesToHex(base58.decode(address))).toBe(bytesToHex(ed25519.getPublicKey(secret)));
  });

  it("matches a published test vector on the m/44'/501'/0' path", () => {
    const seed = mnemonicToSeed('shoot island position soft burden budget tooth cruel issue economy destroy above');
    expect(deriveSolanaAddress(seed, 0, 'bip44')).toBe('2bUBiBNZyD29gP1oV6de7nxowMLoDBtopMMTGgMvjG5m');
    expect(deriveSolanaAddress(seed, 0, 'bip44-change')).not.toBe('2bUBiBNZyD29gP1oV6de7nxowMLoDBtopMMTGgMvjG5m');
  });

  it('derives the older schemes', () => {
    const seed = mnemonicToSeed(ABANDON);
    expect(solanaDerivationPath(2, 'bip44-change')).toBe("m/44'/501'/2'/0'");
    expect(solanaDerivationPath(2, 'bip44')).toBe("m/44'/501'/2'");
    expect(solanaDerivationPath(2, 'secp256k1-501')).toBe("m/501'/2'/0/0");

    // solana-keygen: the key is simply the first half of the BIP-39 seed
    expect(bytesToHex(deriveSolanaSecretKey(seed, 0, 'cli'))).toBe(bytesToHex(seed.slice(0, 32)));
    expect(() => deriveSolanaSecretKey(seed, 1, 'cli')).toThrow();

    const all = (['bip44-change', 'bip44', 'secp256k1-bip44', 'secp256k1-501', 'cli'] as const).map((s) => deriveSolanaAddress(seed, 0, s));
    expect(new Set(all).size).toBe(5);
    expect(all[0]).toBe('HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk');
  });

  it('lists every candidate address for an account number, without repeats', () => {
    const [first, second] = deriveCandidates(TEST_JUNK, 0, 2);
    expect(first!.evm.map((a) => a.scheme)).toEqual(['bip44', 'legacy']); // bip44-account is the same address at 0
    expect(first!.evm[0]!.address).toBe('0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266');
    expect(first!.solana.map((a) => a.scheme)).toEqual(['bip44-change', 'bip44', 'secp256k1-bip44', 'secp256k1-501', 'cli']);
    expect(second!.evm.map((a) => a.scheme)).toEqual(['bip44', 'bip44-account', 'legacy']);
    expect(second!.evm[0]!.address).toBe('0x70997970C51812dc3A010C7d01b50e0d17dc79C8');
    expect(second!.solana.map((a) => a.scheme)).toEqual(['bip44-change', 'bip44', 'secp256k1-bip44', 'secp256k1-501']);
    expect(second!.evm.map((a) => a.path)).toEqual(["m/44'/60'/0'/0/1", "m/44'/60'/1'/0/0", "m/44'/60'/0'/1"]);
  });

  it('rejects non-hardenable indexes', () => {
    const seed = mnemonicToSeed(ABANDON);
    expect(() => slip10DeriveEd25519(seed, [0x80000000])).toThrow();
    expect(() => slip10DeriveEd25519(seed, [-1])).toThrow();
  });
});
