import { KeyPair } from "./types.js";

/**
 * Verifies signatures / MACs over token bytes.
 *
 * The algorithm is never encoded in the token. It is determined solely by the
 * algorithm instance a `Verifier` is constructed with, which prevents algorithm
 * confusion attacks (as known from JWT's `alg` header).
 */
export interface VerificationAlgorithm {
  verify(data: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

/** Produces (and verifies) signatures / MACs over token bytes. */
export interface SigningAlgorithm extends VerificationAlgorithm {
  sign(data: Uint8Array): Promise<Uint8Array>;
}

/**
 * Ed25519 verification with a public key.
 * Requires the optional peer dependency `@noble/ed25519`.
 */
export class Ed25519Verifier implements VerificationAlgorithm {
  #publicKey: Uint8Array;
  constructor(publicKey: Uint8Array) {
    this.#publicKey = publicKey;
  }

  async verify(data: Uint8Array, signature: Uint8Array): Promise<boolean> {
    const ed25519 = await import("@noble/ed25519");
    return ed25519.verifyAsync(signature, data, this.#publicKey);
  }
}

/**
 * Ed25519 signing with a key pair.
 * Requires the optional peer dependency `@noble/ed25519`.
 */
export class Ed25519 extends Ed25519Verifier implements SigningAlgorithm {
  #privateKey: Uint8Array;
  constructor(keyPair: KeyPair) {
    super(keyPair.publicKey);
    this.#privateKey = keyPair.privateKey;
  }

  async sign(data: Uint8Array): Promise<Uint8Array> {
    const ed25519 = await import("@noble/ed25519");
    return ed25519.signAsync(data, this.#privateKey);
  }
}

const HMAC_SHA256_TAG_LENGTH = 32;

/**
 * Symmetric HMAC-SHA256.
 *
 * The same secret key is used for signing and verifying, so every party able to
 * verify tokens is also able to create them. Only use this if all verifying parties
 * are trusted. Never ship the key to a browser.
 *
 * With a uniformly random key of at least 32 bytes, HMAC-SHA256 retains ~128 bit
 * security against quantum adversaries, i.e. it is considered post-quantum secure,
 * unlike Ed25519.
 *
 * Uses the WebCrypto API (`globalThis.crypto.subtle`): available in all modern
 * browsers (secure contexts only) and Node.js >= 19. No additional dependency needed.
 */
export class HmacSha256 implements SigningAlgorithm {
  static readonly MIN_KEY_LENGTH = 32;

  #key: Promise<CryptoKey>;

  constructor(secret: Uint8Array) {
    if (secret.length < HmacSha256.MIN_KEY_LENGTH) {
      throw new Error(
        `HMAC key is too short: got ${secret.length} bytes, need at least ${HmacSha256.MIN_KEY_LENGTH}`
      );
    }
    this.#key = subtle().importKey(
      "raw",
      // copy, so later mutation of the caller's buffer has no effect
      new Uint8Array(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"]
    );
    // Avoid unhandled rejection warnings; the error surfaces on first use.
    this.#key.catch(() => {});
  }

  /** Generates a new random 32 byte secret using a CSPRNG. */
  static generateSecret(): Uint8Array {
    return webCrypto().getRandomValues(
      new Uint8Array(HmacSha256.MIN_KEY_LENGTH)
    );
  }

  async sign(data: Uint8Array): Promise<Uint8Array> {
    const tag = await subtle().sign(
      "HMAC",
      await this.#key,
      asArrayBufferView(data)
    );
    return new Uint8Array(tag);
  }

  async verify(data: Uint8Array, signature: Uint8Array): Promise<boolean> {
    if (signature.length !== HMAC_SHA256_TAG_LENGTH) {
      return false;
    }
    // WebCrypto's verify compares in constant time.
    return subtle().verify(
      "HMAC",
      await this.#key,
      asArrayBufferView(signature),
      asArrayBufferView(data)
    );
  }
}

function webCrypto(): Crypto {
  const crypto = globalThis.crypto;
  if (!crypto?.subtle) {
    throw new Error(
      "WebCrypto (globalThis.crypto.subtle) is not available. " +
        "Browsers only expose it in secure contexts (https or localhost); Node.js needs version 19 or newer."
    );
  }
  return crypto;
}

function subtle(): SubtleCrypto {
  return webCrypto().subtle;
}

/**
 * WebCrypto only accepts views on a regular `ArrayBuffer` (not a `SharedArrayBuffer`).
 * Copies only if necessary.
 */
function asArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return bytes.buffer instanceof ArrayBuffer
    ? (bytes as Uint8Array<ArrayBuffer>)
    : new Uint8Array(bytes);
}
