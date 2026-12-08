import { base64decode, IMessageType } from "@protobuf-ts/runtime";
import { TokenData } from "./types.js";
import { Decoder } from "./decoder.js";
import { Ed25519Verifier, VerificationAlgorithm } from "./algorithm.js";

export class Verifier<T extends object> extends Decoder<T> {
  #algorithm: VerificationAlgorithm;

  /**
   * @param key Either an Ed25519 public key (raw 32 bytes) or a `VerificationAlgorithm`
   *   such as `new HmacSha256(secret)`.
   */
  constructor(codec: IMessageType<T>, key: Uint8Array | VerificationAlgorithm) {
    super(codec);
    this.#algorithm =
      key instanceof Uint8Array ? new Ed25519Verifier(key) : key;
  }

  async verify(token: string): Promise<TokenData<T>> {
    const data = await this.#verifySignature(token);
    return this.fromBinaryData(data);
  }

  async verifyAndCheckExpiry(token: string): Promise<T> {
    const data = await this.#verifySignature(token);
    const tokenData = this.fromBinaryData(data);
    if (tokenData.validUntil <= new Date()) {
      throw new Error("Token expired");
    }
    return tokenData.claims;
  }

  async #verifySignature(token: string): Promise<Uint8Array> {
    const [base64Data, base64Signature] = token.split(".");
    if (base64Data === undefined || base64Signature === undefined) {
      throw new Error("Invalid token format");
    }
    const data = base64decode(base64Data);
    const signature = base64decode(base64Signature);
    const isValid = await this.#algorithm.verify(data, signature);
    if (!isValid) {
      throw new Error("Invalid signature!");
    }
    return data;
  }
}
