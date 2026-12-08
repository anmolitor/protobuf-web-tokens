import { base64encode, IMessageType } from "@protobuf-ts/runtime";
import { Timestamp } from "./google/protobuf/timestamp.js";
import { SignedToken, Token } from "./pwt.js";
import { KeyPair } from "./types.js";
import { Verifier } from "./verifier.js";
import { Ed25519, SigningAlgorithm } from "./algorithm.js";

export class Signer<T extends object> extends Verifier<T> {
  #algorithm: SigningAlgorithm;

  /**
   * @param key Either an Ed25519 `KeyPair` or a `SigningAlgorithm`
   *   such as `new HmacSha256(secret)`.
   */
  constructor(codec: IMessageType<T>, key: KeyPair | SigningAlgorithm) {
    const algorithm = isSigningAlgorithm(key) ? key : new Ed25519(key);
    super(codec, algorithm);
    this.#algorithm = algorithm;
  }

  async sign(claims: T, validForMilliseconds: number): Promise<string> {
    const { data, signature } = await this.#signClaims(
      claims,
      validForMilliseconds
    );
    return urlSafeBase64Encode(data) + "." + urlSafeBase64Encode(signature);
  }

  async signToBytes(
    claims: T,
    validForMilliseconds: number
  ): Promise<Uint8Array> {
    const signed = await this.#signClaims(claims, validForMilliseconds);
    return SignedToken.toBinary(signed);
  }

  async #signClaims(
    claims: T,
    validForMilliseconds: number
  ): Promise<{ data: Uint8Array; signature: Uint8Array }> {
    const validUntil = new Date(new Date().getTime() + validForMilliseconds);
    const data = Token.toBinary({
      claims: this.codec.toBinary(claims),
      validUntil: Timestamp.fromDate(validUntil),
    });
    const signature = await this.#algorithm.sign(data);
    return { data, signature };
  }
}

function isSigningAlgorithm(
  key: KeyPair | SigningAlgorithm
): key is SigningAlgorithm {
  return typeof (key as SigningAlgorithm).sign === "function";
}

function urlSafeBase64Encode(bytes: Uint8Array) {
  const base64 = base64encode(bytes);
  return base64.replace(/\//g, "_").replace(/\+/g, "-").replace(/=+$/, "");
}
