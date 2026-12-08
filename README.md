# Protobuf Web Token (PWT)

Collection of libraries for different languages to implement signing/verification/decoding of tokens.
The approach is similar to the one used in [JWT](https://jwt.io/introduction) (Json Web Token).
The rest of this README assumes that you are familiar what JWTs are used for.

## What is suboptimal with JWTs

The JSON format is rather inefficient to transfer data with in comparison to a compact binary encoding such as [Protocol Buffers](https://protobuf.dev/).
It is in most cases both larger in size and takes longer to encode and decode.
However, the advantages of JSON include its human-readability and its typeless nature -
the client does not need to know all keys/all value types the server sends in a response.
But in a scenario where you have both authorization server and application in your hands this seems like a disadvantage instead:
There is a possibility for errors since there is an implicit dependency that will not be caught at compile time.

## Protobuf to the rescue

So assuming we have both authorization server and application in our control we can do "better" (there are still coupling tradeoffs here of course).

We introduce a `.proto` file which contains the data we wish to put in the token.
Examples:
- The users id
- The users name
- The users email
- A list of roles or permissions
- ...

The token will also include standardized metadata which right now is just one field:
- `valid_until`, a unix timestamp of the time where the token should expire

We generate the bindings for the languages using libraries or protoc plugins. For the currently supported languages these are:
- [prost](https://github.com/tokio-rs/prost) for Rust
- [protoc-gen-elm](https://github.com/anmolitor/protoc-gen-elm) for Elm

Then the authorization server can use the `sign` method to sign an object which precisely matches the shape you defined in your `.proto` file and the client or other servers can use `verify` or `decode` to read the contents.

## Supported Encryption Algorithms

| Algorithm | Kind | Signature size | Post-quantum secure | Rust key type | TypeScript |
|-----------|------|----------------|---------------------|---------------|------------|
| Ed25519 (default) | asymmetric | 64 bytes | no | `ed25519::SigningKey` / `ed25519::VerifyingKey` | `KeyPair` / public key `Uint8Array` (needs `@noble/ed25519`) |
| HMAC-SHA256 | symmetric | 32 bytes | yes (≥ 32 byte random key) | `HmacSha256Key` | `new HmacSha256(secret)` (WebCrypto, no extra dependency) |

The token does **not** include information about which algorithm was used. The algorithm is determined solely by the key
the `Signer`/`Verifier` is constructed with. This keeps tokens small and rules out algorithm confusion attacks
(such as JWT's `alg: none` or HS256/RS256 key swapping).

### Choosing an algorithm

- **Ed25519**: only the authorization server holds the private key; every other party can verify but not create tokens.
  Not secure against a future large-scale quantum computer.
- **HMAC-SHA256**: the same secret signs and verifies, so **every party that can verify tokens can also forge them**.
  Only use it when all verifying services are equally trusted, and never ship the secret to a browser.
  The secret must be at least 32 bytes from a cryptographically secure random source. Shorter secrets are rejected.
  HMAC is also considerably faster (~0.8µs vs ~51µs for a sign + verify round trip in the Rust benchmark, `cargo bench --all-features`).

### Rust

All algorithms are behind cargo features, and no feature is enabled by default, so you only pull in the
cryptography you actually use. Without any feature the crate can still `decode` tokens.

| Feature | Enables | Dependencies |
|---------|---------|--------------|
| `ed25519` | `Signer`/`Verifier` default to Ed25519 keys, re-export of `ed25519_dalek` as `protobuf_web_token::ed25519` | `ed25519-dalek` |
| `pem` | Loading Ed25519 keys from PKCS#8 PEM/DER (implies `ed25519`) | `ed25519-dalek/pem` |
| `hmac` | `HmacSha256Key` | `hmac`, `sha2` |

```toml
protobuf-web-token = { version = "0.8", features = ["hmac"] }
```

```rust
use protobuf_web_token::{HmacSha256Key, Signer};

let key = HmacSha256Key::new(&secret_bytes)?; // secret_bytes: >= 32 random bytes
let signer = Signer::new(key);
let token = signer.sign(&claims, Duration::from_secs(300));
let claims: MyClaims = signer.as_verifier().verify_and_check_expiry(&token)?;
```

Ed25519 usage is unchanged (`Signer::new(signing_key)`), but requires the `ed25519` feature (and `pem` for PEM key loading). Custom algorithms can be plugged in by implementing the
`SigningAlgorithm` and `VerificationAlgorithm` traits.

### TypeScript

```ts
import { HmacSha256, Signer, Verifier } from "protobuf-web-token";

const secret = HmacSha256.generateSecret(); // or load your 32+ byte secret
const signer = new Signer(MyClaims, new HmacSha256(secret));
const token = await signer.sign(claims, 300_000);
const verified = await new Verifier(MyClaims, new HmacSha256(secret)).verifyAndCheckExpiry(token);
```

Ed25519 usage is unchanged (`new Signer(codec, keyPair)`, `new Verifier(codec, publicKey)`).

The TypeScript library works in browsers and Node.js:
- HMAC uses the WebCrypto API (`globalThis.crypto.subtle`), which is available in Node.js >= 19 and in browsers in
  secure contexts (https or localhost).
- Ed25519 needs the optional peer dependency `@noble/ed25519`, which is ESM-only. The CommonJS build loads it lazily,
  which works with bundlers and with Node.js versions that support `require()` of ES modules (20.19+ / 22.12+).
