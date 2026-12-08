import assert from "node:assert";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import rustFuzz from "../fuzz/rust.json";
import { Decoder, HmacSha256, Signer, Verifier } from "../src/index";
import { pemToKeyPair } from "./pem-to-key";
import { Simple } from "./test_resources/test";

describe("pwt", async () => {
  const pem = readFileSync("test_resources/private.pem", {
    encoding: "utf-8",
  });
  const keyPair = await pemToKeyPair(pem);

  it("works for an example", async () => {
    const verifier = new Verifier(Simple, keyPair.publicKey);

    const { claims, validUntil } = await verifier.verify(
      "CgsImpnrqQYQzMKlCRIPEg10ZXN0IGNvbnRlbnRz.gNAqudBxRzCSbwjIYGhvVgWuhUk17BBoXgZk-uqKNVXRfXQZ2qDvG-4I-BRDkxJTKYlwgEATeEplbv7idBVFBA"
    );
    assert.deepStrictEqual({ ...claims }, { someClaim: "test contents" });
    assert.strictEqual(validUntil?.getTime(), 1698352282020);
  });

  it("can decode its own tokens", async () => {
    const signer = new Signer(Simple, keyPair);
    const someClaim =
      "testsfaosiqwF121413513   928RT938TG  Q93GQW3Q73BG8QW7BVQ8A37VBQ938QB983BVQ _-sdgae/aw=";
    const token = await signer.sign(
      {
        someClaim,
      },
      1000
    );
    const claims = await signer.verifyAndCheckExpiry(token);
    assert.strictEqual(claims.someClaim, someClaim);
  });

  it("checks expiry correctly", async () => {
    const signer = new Signer(Simple, keyPair);
    const someClaim = "test";
    const token = await signer.sign(
      {
        someClaim,
      },
      100
    );
    await new Promise((res) => setTimeout(res, 100));
    await assert.rejects(() => signer.verifyAndCheckExpiry(token));
  });

  describe("works for rust generated fuzzed tokens", () => {
    rustFuzz.forEach(({ input, output, timestamp }) => {
      const { claims, validUntil } = new Decoder(Simple).decode(output);
      assert.strictEqual(claims.someClaim, input);
      const validUntilInSeconds = Math.floor(validUntil!.getTime() / 1000);
      assert.strictEqual(validUntilInSeconds, timestamp);
    });
  });

  describe("hmac-sha256", () => {
    // Same key and token as the Rust test `hmac_cross_language_test_vector`.
    const secret = new Uint8Array(Array.from({ length: 32 }, (_, i) => i));
    const testVector =
      "CgsImpnrqQYQgNrECRIPEg10ZXN0IGNvbnRlbnRz.KEUxuiEq3PcGfuOadnTGE19rhd_bjfNVvn9YB8Q0Ua8";

    it("verifies the cross-language test vector", async () => {
      const verifier = new Verifier(Simple, new HmacSha256(secret));
      const { claims, validUntil } = await verifier.verify(testVector);
      assert.strictEqual(claims.someClaim, "test contents");
      assert.strictEqual(validUntil.getTime(), 1698352282020);
    });

    it("produces the same signature as the Rust implementation", async () => {
      const [data, signature] = testVector.split(".");
      const tag = await new HmacSha256(secret).sign(
        Buffer.from(data, "base64url")
      );
      assert.strictEqual(Buffer.from(tag).toString("base64url"), signature);
    });

    it("can verify its own tokens", async () => {
      const signer = new Signer(Simple, new HmacSha256(secret));
      const token = await signer.sign({ someClaim: "abc" }, 1000);
      const claims = await signer.verifyAndCheckExpiry(token);
      assert.strictEqual(claims.someClaim, "abc");
      const signature = Buffer.from(token.split(".")[1], "base64url");
      assert.strictEqual(signature.length, 32);
    });

    it("can sign to bytes", async () => {
      const signer = new Signer(Simple, new HmacSha256(secret));
      const bytes = await signer.signToBytes({ someClaim: "abc" }, 1000);
      assert.ok(bytes.length > 32);
    });

    it("rejects tokens signed with another key", async () => {
      const signer = new Signer(
        Simple,
        new HmacSha256(HmacSha256.generateSecret())
      );
      const token = await signer.sign({ someClaim: "abc" }, 1000);
      const verifier = new Verifier(Simple, new HmacSha256(secret));
      await assert.rejects(() => verifier.verify(token), /Invalid signature/);
    });

    it("rejects tampered tokens", async () => {
      const signer = new Signer(Simple, new HmacSha256(secret));
      const original = await signer.sign({ someClaim: "user" }, 1000);
      const tampered = await signer.sign({ someClaim: "admin" }, 1000);
      const forged = tampered.split(".")[0] + "." + original.split(".")[1];
      await assert.rejects(() => signer.verify(forged), /Invalid signature/);
    });

    it("rejects Ed25519 tokens", async () => {
      const edToken = await new Signer(Simple, keyPair).sign(
        { someClaim: "abc" },
        1000
      );
      const verifier = new Verifier(Simple, new HmacSha256(secret));
      await assert.rejects(() => verifier.verify(edToken), /Invalid signature/);
    });

    it("rejects keys shorter than 32 bytes", () => {
      assert.throws(() => new HmacSha256(new Uint8Array(31)), /too short/);
    });
  });
});
