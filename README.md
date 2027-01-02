# fenvard-keys

The code from the [Fenvard](https://fenvard.com) wallet extension that creates your recovery phrase and keys, and encrypts them with your password. Every file under `src/` and `tests/` is copied unchanged from the extension's source code.

Fenvard is a self-custody crypto wallet that runs as a browser extension. Your keys are made on your computer and encrypted there; this is the code that does it.

## What is in it

| Path | What it does |
| --- | --- |
| `src/core/mnemonic.ts` | Creates and checks recovery phrases (BIP-39, English word list, 12 to 24 words) and turns them into a seed. |
| `src/core/derive/` | Keys and addresses for EVM networks, Solana, and Bitcoin and the coins built like it, on the standard paths and on the other layouts wallets use. |
| `src/core/chains/` | Keys and addresses for Tron, XRP, Stellar, NEAR, Cosmos, Aptos, Sui, TON and Cardano: how each network's keys are derived, and its address written from the public key. |
| `src/core/utxo/` | Bitcoin, Litecoin, Dogecoin, Bitcoin Cash, Dash and Zcash: what each coin's keys need, and writing its addresses. |
| `src/core/vault/` | The vault. Your phrase is encrypted with a random 256-bit key (AES-256-GCM, through WebCrypto); that key is wrapped by your password through Argon2id (64 MiB, 3 passes), or by a passkey. |
| `src/core/accounts.ts` | An account's addresses on every chain, worked out from the phrase. |
| `src/shared/password.ts` | The shortest password the wallet accepts. |
| `src/core/bytes.ts`, `src/core/key-errors.ts`, `src/core/evm-address.ts` | Helpers the files above import. |
| `tests/unit/` | Unit tests for the recovery phrase, EVM and Solana derivation, Bitcoin and the coins built like it, the vault, and the keys and addresses of Tron, XRP, Stellar, NEAR, Cosmos, Aptos, Sui, TON and Cardano, including the published test vectors of BIP-39, BIP-84, BIP-86, SLIP-0010, EIP-55 and RFC 9106 (Argon2id). |
| `tests/fixtures/` | The SLIP-0010 ed25519 test vectors. |

## What is not in it

The extension's interface, sending and signing transactions, swaps, connections to websites and the rest of the extension, and Fenvard's server. Those are not open source.

## Run the tests

```sh
npm ci
npm test        # the unit tests (Vitest)
npm run check   # type checks (TypeScript)
```

## Dependencies

Pinned to the same versions the extension uses:

- `@noble/curves` 2.4.0
- `@noble/hashes` 2.4.0
- `@scure/base` 2.4.0
- `@scure/bip32` 2.4.0
- `@scure/bip39` 2.4.0
- `@scure/btc-signer` 2.4.1

For development only: TypeScript 7.0.2 and Vitest 5.1.0.

## License

GNU General Public License v3.0 only (GPL-3.0-only). See [LICENSE](LICENSE).

## Get Fenvard

Install the extension from [fenvard.com](https://fenvard.com). Questions: support@fenvard.com.
