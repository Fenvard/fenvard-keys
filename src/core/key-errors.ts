/**
 * The errors the key code raises, each with a stable code. The rest of the
 * extension adds its own codes to WalletErrorCodes.
 */

/** The error codes, with what each one means. */
export interface WalletErrorCodes {
  /** The password does not open the vault. */
  WRONG_PASSWORD: true;
  /** The passkey does not open the vault. */
  WRONG_PASSKEY: true;
  /** The vault has been changed or damaged: it fails its checks. */
  VAULT_CORRUPT: true;
  /** The vault, or its settings, come from a version this code cannot read. */
  VAULT_UNSUPPORTED: true;
  /** A value passed in does not have the expected form. */
  BAD_REQUEST: true;
}

export type WalletErrorCode = keyof WalletErrorCodes;

/**
 * Numbers the UI needs to explain an error (e.g. a minimum amount). Only ever
 * values the wallet computed itself, never text from elsewhere, so they are
 * safe to pass to the pages.
 */
export type ErrorDetail = Record<string, string>;

/** An error the UI is expected to handle. The code is stable; the message is for logs. */
export class WalletError extends Error {
  readonly code: WalletErrorCode;
  readonly detail: ErrorDetail | undefined;

  constructor(code: WalletErrorCode, message?: string, detail?: ErrorDetail) {
    super(message ?? code);
    this.name = 'WalletError';
    this.code = code;
    this.detail = detail;
  }
}
