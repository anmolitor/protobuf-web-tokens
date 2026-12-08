use std::{
    fmt::Display,
    time::{Duration, SystemTime},
};

use prost::Message;

use base64::{engine::general_purpose, Engine as _};

mod algorithm;
#[cfg(all(test, feature = "pem"))]
mod jwt;

#[cfg(feature = "hmac")]
pub use algorithm::{HmacSha256Key, KeyTooShort};
pub use algorithm::{SigningAlgorithm, VerificationAlgorithm};

mod proto {
    include!(concat!(env!("OUT_DIR"), "/pwt.rs"));
}
#[cfg(feature = "ed25519")]
pub extern crate ed25519_dalek as ed25519;

/// Signs (and verifies) PWTs.
///
/// The signature algorithm is determined by the key type `K`, which must implement
/// [`SigningAlgorithm`]. With the `ed25519` feature, `K` defaults to [`ed25519::SigningKey`].
/// With the `hmac` feature, use [`HmacSha256Key`] for symmetric, post-quantum secure HMAC-SHA256.
#[cfg(feature = "ed25519")]
#[derive(Clone)]
pub struct Signer<K = ed25519::SigningKey> {
    key: K,
}

/// Signs (and verifies) PWTs.
///
/// The signature algorithm is determined by the key type `K`, which must implement
/// [`SigningAlgorithm`].
#[cfg(not(feature = "ed25519"))]
#[derive(Clone)]
pub struct Signer<K> {
    key: K,
}

/// Verifies and decodes PWTs.
///
/// The signature algorithm is determined by the key type `K`, which must implement
/// [`VerificationAlgorithm`]. With the `ed25519` feature, `K` defaults to [`ed25519::VerifyingKey`].
#[cfg(feature = "ed25519")]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Verifier<K = ed25519::VerifyingKey> {
    key: K,
}

/// Verifies and decodes PWTs.
///
/// The signature algorithm is determined by the key type `K`, which must implement
/// [`VerificationAlgorithm`].
#[cfg(not(feature = "ed25519"))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Verifier<K> {
    key: K,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenData<CLAIMS> {
    pub valid_until: SystemTime,
    pub claims: CLAIMS,
}

struct Base64Claims<'a>(&'a str);

struct Base64Signature<'a>(&'a str);

struct BytesClaims(Vec<u8>);

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidFormat,
    InvalidBase64,
    InvalidSignature,
    SignatureMismatch,
    ProtobufDecodeError,
    MissingValidUntil,
    TokenExpired,
}

impl<K: SigningAlgorithm> Signer<K> {
    /// Creates a new `Signer` from a signing key, e.g. an ed25519 `SigningKey` (private key)
    /// or an `HmacSha256Key`.
    pub fn new(key: K) -> Self {
        Signer { key }
    }

    /// Creates a `Verifier` which can decode and verify PWT.
    /// For asymmetric algorithms (Ed25519) the verifier can not sign tokens.
    /// For symmetric algorithms (HMAC) the verifier holds the same secret key.
    pub fn as_verifier(&self) -> Verifier<K::Verifier> {
        Verifier {
            key: self.key.verifier(),
        }
    }

    /// Encodes a `Message` into a PWT. Uses the URL-safe string representation:
    /// {data_in_base64}.{signature_of_encoded_bytes_in_base64}.
    pub fn sign<T: Message>(&self, data: &T, valid_for: Duration) -> String {
        let proto_token = self.create_proto_token(data, valid_for);
        let (base64, signature) = self.sign_proto_token(&proto_token);
        format!("{base64}.{signature}")
    }

    /// Encodes a `Message` into a PWT. Uses the compact byte representation via a protobuf message with
    /// 2 fields (data and signature).
    pub fn sign_to_bytes<T: Message>(&self, data: &T, valid_for: Duration) -> Vec<u8> {
        let proto_token = self.create_proto_token(data, valid_for);
        let bytes = proto_token.encode_to_vec();
        let signature = self.key.sign(&bytes);
        proto::SignedToken {
            data: bytes,
            signature,
        }
        .encode_to_vec()
    }

    fn create_proto_token<T: Message>(&self, data: &T, valid_for: Duration) -> proto::Token {
        let bytes = data.encode_to_vec();
        proto::Token {
            valid_until: Some((SystemTime::now() + valid_for).into()),
            claims: bytes,
        }
    }

    fn sign_proto_token(&self, proto_token: &proto::Token) -> (String, String) {
        let bytes = proto_token.encode_to_vec();
        let signature = self.key.sign(&bytes);
        let base64 = general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
        let signature = general_purpose::URL_SAFE_NO_PAD.encode(signature);
        (base64, signature)
    }
}

impl<K: VerificationAlgorithm> Verifier<K> {
    /// Creates a new `Verifier` from a verification key, e.g. an ed25519 `VerifyingKey`
    /// or an `HmacSha256Key`.
    pub fn new(key: K) -> Self {
        Self { key }
    }

    pub fn verify<CLAIMS: Message + Default>(
        &self,
        token: &str,
    ) -> Result<TokenData<CLAIMS>, Error> {
        let (claims, signature) = parse_token(token)?;
        let bytes = claims.to_bytes()?;
        self.verify_signature(&bytes, &signature)?;
        decode_claims(bytes)
    }

    pub fn verify_bytes<CLAIMS: Message + Default>(
        &self,
        token: &[u8],
    ) -> Result<TokenData<CLAIMS>, Error> {
        let bytes = self.verify_signed_token_bytes(token)?;
        decode_claims(bytes)
    }

    pub fn verify_and_check_expiry<CLAIMS: Message + Default>(
        &self,
        token: &str,
    ) -> Result<CLAIMS, Error> {
        let (claims, signature) = parse_token(token)?;
        let bytes = claims.to_bytes()?;
        self.verify_signature(&bytes, &signature)?;
        decode_claims_and_check_expiry(bytes)
    }

    pub fn verify_bytes_and_check_expiry<CLAIMS: Message + Default>(
        &self,
        token: &[u8],
    ) -> Result<CLAIMS, Error> {
        let bytes = self.verify_signed_token_bytes(token)?;
        decode_claims_and_check_expiry(bytes)
    }

    fn verify_signed_token_bytes(&self, token: &[u8]) -> Result<BytesClaims, Error> {
        let proto::SignedToken { data, signature } =
            proto::SignedToken::decode(token).map_err(|_| Error::ProtobufDecodeError)?;
        self.key.verify(&data, &signature)?;
        Ok(BytesClaims(data))
    }

    fn verify_signature(
        &self,
        bytes: &BytesClaims,
        signature: &Base64Signature,
    ) -> Result<(), Error> {
        let signature = general_purpose::URL_SAFE_NO_PAD
            .decode(signature.0)
            .map_err(|_| Error::InvalidBase64)?;
        self.key.verify(&bytes.0, &signature)
    }
}

fn decode_claims<CLAIMS: Message + Default>(
    bytes: BytesClaims,
) -> Result<TokenData<CLAIMS>, Error> {
    let token_data = bytes.decode_metadata()?;
    let claims =
        CLAIMS::decode(token_data.claims.as_slice()).map_err(|_| Error::ProtobufDecodeError)?;
    Ok(TokenData {
        valid_until: token_data.valid_until,
        claims,
    })
}

fn decode_claims_and_check_expiry<CLAIMS: Message + Default>(
    bytes: BytesClaims,
) -> Result<CLAIMS, Error> {
    let token_data = bytes.decode_metadata()?;
    if SystemTime::now() > token_data.valid_until {
        return Err(Error::TokenExpired);
    }
    CLAIMS::decode(token_data.claims.as_slice()).map_err(|_| Error::ProtobufDecodeError)
}

impl<'a> Base64Claims<'a> {
    pub fn to_bytes(&'a self) -> Result<BytesClaims, Error> {
        general_purpose::URL_SAFE_NO_PAD
            .decode(self.0)
            .map(BytesClaims)
            .map_err(|_| Error::InvalidBase64)
    }
}

impl BytesClaims {
    pub fn decode_metadata(&self) -> Result<TokenData<Vec<u8>>, Error> {
        let token =
            proto::Token::decode(self.0.as_slice()).map_err(|_| Error::ProtobufDecodeError)?;
        let valid_until: SystemTime = token
            .valid_until
            .ok_or(Error::MissingValidUntil)?
            .try_into()
            .map_err(|_| Error::MissingValidUntil)?;
        Ok(TokenData {
            valid_until,
            claims: token.claims,
        })
    }
}

fn parse_token(token: &str) -> Result<(Base64Claims<'_>, Base64Signature<'_>), Error> {
    let (data, signature) = token.split_once('.').ok_or(Error::InvalidFormat)?;
    Ok((Base64Claims(data), Base64Signature(signature)))
}

pub fn decode<CLAIMS: Message + Default>(token: &str) -> Result<TokenData<CLAIMS>, Error> {
    let (data, _signature) = token.split_once('.').ok_or(Error::InvalidFormat)?;
    let bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(data)
        .map_err(|_| Error::InvalidBase64)?;

    let decoded_metadata =
        proto::Token::decode(bytes.as_slice()).map_err(|_| Error::ProtobufDecodeError)?;
    let valid_until = decoded_metadata
        .valid_until
        .ok_or(Error::MissingValidUntil)?
        .try_into()
        .map_err(|_| Error::MissingValidUntil)?;
    let claims = CLAIMS::decode(decoded_metadata.claims.as_slice())
        .map_err(|_| Error::ProtobufDecodeError)?;
    Ok(TokenData {
        valid_until,
        claims,
    })
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidFormat => f.write_str(
                "Invalid Token Format. Expected two string segments seperated by a dot ('.')",
            ),
            Error::InvalidBase64 => f.write_str(
                "A part of the token was not valid base64 (A-Z, a-z, 0-9, -, _, no padding)",
            ),
            Error::InvalidSignature => {
                f.write_str("The signature is not a valid signature for the configured algorithm")
            }
            Error::SignatureMismatch => f.write_str(
                "The signature does not match the given data (probably the token was manipulated)",
            ),
            Error::ProtobufDecodeError => f.write_str(
                "The data encoded in the token did not match the expected protobuf format.",
            ),
            Error::MissingValidUntil => {
                f.write_str("The data encoded in the token did not include an expiry time")
            }
            Error::TokenExpired => f.write_str("The token is expired"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(all(test, feature = "pem"))]
mod tests {
    use std::time::{Duration, SystemTime};

    use ed25519::pkcs8::DecodePrivateKey;
    use serde::Serialize;

    use super::*;
    use crate::jwt;

    mod proto {
        include!(concat!(env!("OUT_DIR"), "/test.rs"));
    }

    #[derive(Debug, Clone, Serialize)]
    struct Simple {
        some_claim: String,
    }

    pub(super) fn init_signer() -> Signer {
        let pem = std::fs::read("test_resources/private.pem").unwrap();
        let pem = String::from_utf8(pem).unwrap();
        let key = ed25519::SigningKey::from_pkcs8_pem(&pem).unwrap();
        Signer { key }
    }

    #[test]
    fn happy_case() {
        let pwt_signer = init_signer();
        let simple = proto::Simple {
            some_claim: "testabcd".to_string(),
        };
        let pwt = pwt_signer.sign(&simple, Duration::from_secs(5));
        assert_eq!(
            pwt_signer
                .as_verifier()
                .verify_and_check_expiry::<proto::Simple>(&pwt),
            Result::Ok(simple)
        );
    }

    #[test]
    fn happy_case_bytes() {
        let pwt_signer = init_signer();
        let simple = proto::Simple {
            some_claim: "testabcd".to_string(),
        };
        let pwt = pwt_signer.sign_to_bytes(&simple, Duration::from_secs(5));
        println!("{}{pwt:?}", pwt.len());
        assert_eq!(
            pwt_signer
                .as_verifier()
                .verify_bytes_and_check_expiry::<proto::Simple>(&pwt),
            Result::Ok(simple)
        );
    }

    #[test]
    fn signature_is_verified_and_prevents_tampering() {
        let pwt_signer = init_signer();
        let proto_token = pwt_signer.create_proto_token(
            &proto::Simple {
                some_claim: "test contents".to_string(),
            },
            Duration::from_secs(5),
        );
        let (_data, signature) = pwt_signer.sign_proto_token(&proto_token);
        let other_proto_token = pwt_signer.create_proto_token(
            &proto::Simple {
                some_claim: "tampered contents".to_string(),
            },
            Duration::from_secs(5),
        );
        let (other_data, _) = pwt_signer.sign_proto_token(&other_proto_token);

        let tampered_token = format!("{other_data}.{signature}");

        assert_eq!(
            pwt_signer
                .as_verifier()
                .verify::<proto::Simple>(&tampered_token),
            Result::Err(Error::SignatureMismatch)
        );
    }

    #[test]
    fn signature_is_verified_and_prevents_tampering_bytes() {
        let pwt_signer = init_signer();
        let proto_token = pwt_signer.create_proto_token(
            &proto::Simple {
                some_claim: "test contents".to_string(),
            },
            Duration::from_secs(5),
        );

        let data = proto_token.encode_to_vec();
        let signature = SigningAlgorithm::sign(&pwt_signer.key, &data);
        let other_proto_token = pwt_signer.create_proto_token(
            &proto::Simple {
                some_claim: "tampered contents".to_string(),
            },
            Duration::from_secs(5),
        );
        let other_data = other_proto_token.encode_to_vec();

        let tampered_token = super::proto::SignedToken {
            data: other_data,
            signature,
        }
        .encode_to_vec();

        assert_eq!(
            pwt_signer
                .as_verifier()
                .verify_bytes::<proto::Simple>(&tampered_token),
            Result::Err(Error::SignatureMismatch)
        );
    }

    #[test]
    fn invalid_format() {
        let pwt_signer = init_signer();
        assert_eq!(
            pwt_signer.as_verifier().verify::<()>("invalid"),
            Result::Err(Error::InvalidFormat)
        );
    }

    #[test]
    fn invalid_base64() {
        let pwt_signer = init_signer();
        assert_eq!(
            pwt_signer.as_verifier().verify::<()>("invalid.base64"),
            Result::Err(Error::InvalidBase64)
        );
    }

    #[test]
    fn invalid_signature() {
        let pwt_signer = init_signer();
        let base64 = general_purpose::URL_SAFE_NO_PAD.encode("base64");
        assert_eq!(
            pwt_signer
                .as_verifier()
                .verify::<()>(&format!("{base64}.{base64}")),
            Result::Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn protobuf_decode_mismatch() {
        let pwt_signer = init_signer();
        let pwt = pwt_signer.sign(
            &proto::Simple {
                some_claim: "test contents".to_string(),
            },
            Duration::from_secs(5),
        );
        assert_eq!(
            pwt_signer.as_verifier().verify::<proto::Complex>(&pwt),
            Result::Err(Error::ProtobufDecodeError)
        );
    }

    #[test]
    fn size_is_smaller_than_jwt() {
        let jwt_signer = jwt::init_jwt_signer();
        let pwt_signer = init_signer();

        let pwt = pwt_signer.sign(
            &proto::Simple {
                some_claim: "test contents".to_string(),
            },
            Duration::from_secs(300),
        );
        println!("{pwt}");
        let jwt = jwt::jwt_encode(
            &jwt_signer,
            Simple {
                some_claim: "test contents".to_string(),
            },
            300,
        );
        let pwt_len = f64::from(u32::try_from(pwt.len()).unwrap());
        let jwt_len = f64::from(u32::try_from(jwt.len()).unwrap());
        assert!(
            pwt_len * 1.2 < jwt_len,
            "{pwt} was not small enough in comparison to {jwt}"
        );
    }

    #[derive(Debug, Clone, Serialize)]
    struct Complex {
        email: String,
        user_name: String,
        user_id: String,
        valid_until: SystemTime,
        roles: Vec<String>,
        nested: Nested,
    }

    #[derive(Debug, Clone, Serialize)]
    struct Nested {
        team_id: String,
        team_name: String,
    }

    #[test]
    fn size_is_smaller_than_jwt_complex() {
        let jwt_signer = jwt::init_jwt_signer();
        let pwt_signer = init_signer();
        let now = SystemTime::now();

        let pwt = pwt_signer.sign(
            &proto::Complex {
                email: "andreas.molitor@andrena.de".to_string(),
                user_name: "Andreas Molitor".to_string(),
                user_id: 123456789,
                roles: vec![
                    proto::Role::ReadFeatureFoo.into(),
                    proto::Role::WriteFeatureFoo.into(),
                    proto::Role::ReadFeatureBar.into(),
                ],
                nested: Some(proto::Nested {
                    team_id: 3432535236263,
                    team_name: "andrena".to_string(),
                }),
            },
            Duration::from_secs(300),
        );
        let jwt = jwt::jwt_encode(
            &jwt_signer,
            Complex {
                email: "andreas.molitor@andrena.de".to_string(),
                user_name: "Andreas Molitor".to_string(),
                user_id: "123456789".to_string(),
                valid_until: (now + Duration::from_secs(5)),
                roles: vec![
                    "ReadFeatureFoo".to_string(),
                    "WriteFeatureFoo".to_string(),
                    "ReadFeatureBar".to_string(),
                ],
                nested: Nested {
                    team_id: "3432535236263".to_string(),
                    team_name: "andrena".to_string(),
                },
            },
            300,
        );
        let pwt_len = f64::from(u32::try_from(pwt.len()).unwrap());
        let jwt_len = f64::from(u32::try_from(jwt.len()).unwrap());
        assert!(
            pwt_len * 2.0 < jwt_len,
            "{pwt} was not small enough in comparison to {jwt}"
        );
    }

    #[test]
    #[ignore] // generate only if specifically requested (with cargo test -- --ignored)
    fn generate_fuzz_outputs() -> Result<(), Box<dyn std::error::Error>> {
        use rand::distr::SampleString as _;
        use rand_distr::Alphanumeric;

        let pwt_signer = init_signer();
        let mut fuzz_output = Vec::new();

        for i in 1..100 {
            let random_string = Alphanumeric.sample_string(&mut rand::rng(), i);
            let pwt = pwt_signer.sign(
                &proto::Simple {
                    some_claim: random_string.clone(),
                },
                Duration::from_secs(500),
            );
            let pwt_bytes = pwt_signer.sign_to_bytes(
                &proto::Simple {
                    some_claim: random_string.clone(),
                },
                Duration::from_secs(500),
            );
            let data: TokenData<proto::Simple> = pwt_signer.as_verifier().verify(&pwt)?;
            let timestamp = data
                .valid_until
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            let json = serde_json::json!({
                "input": random_string,
                "output": pwt,
                "output_binary": pwt_bytes,
                "timestamp": timestamp
            });
            fuzz_output.push(json);
        }
        let file_contents = serde_json::to_string_pretty(&fuzz_output)?;
        std::fs::create_dir_all("fuzz")?;
        std::fs::write("fuzz/rust.json", file_contents)?;
        Ok(())
    }
}

#[cfg(all(test, feature = "hmac"))]
mod hmac_tests {
    use std::time::Duration;

    use base64::{engine::general_purpose, Engine as _};
    use prost::Message;

    use super::*;

    mod proto {
        include!(concat!(env!("OUT_DIR"), "/test.rs"));
    }

    fn hmac_key() -> HmacSha256Key {
        let bytes: Vec<u8> = (0u8..32).collect();
        HmacSha256Key::new(&bytes).unwrap()
    }

    /// Fixed token shared with the TypeScript test suite to ensure both implementations agree.
    const HMAC_TEST_VECTOR: &str =
        "CgsImpnrqQYQgNrECRIPEg10ZXN0IGNvbnRlbnRz.KEUxuiEq3PcGfuOadnTGE19rhd_bjfNVvn9YB8Q0Ua8";

    #[test]
    fn hmac_happy_case() {
        let signer = Signer::new(hmac_key());
        let simple = proto::Simple {
            some_claim: "testabcd".to_string(),
        };
        let pwt = signer.sign(&simple, Duration::from_secs(5));
        assert_eq!(
            signer
                .as_verifier()
                .verify_and_check_expiry::<proto::Simple>(&pwt),
            Ok(simple.clone())
        );
        let pwt_bytes = signer.sign_to_bytes(&simple, Duration::from_secs(5));
        assert_eq!(
            signer
                .as_verifier()
                .verify_bytes_and_check_expiry::<proto::Simple>(&pwt_bytes),
            Ok(simple)
        );
    }

    #[test]
    fn hmac_signature_is_32_bytes() {
        let signer = Signer::new(hmac_key());
        let pwt = signer.sign(&proto::Simple::default(), Duration::from_secs(5));
        let (_, signature) = pwt.split_once('.').unwrap();
        assert_eq!(
            general_purpose::URL_SAFE_NO_PAD
                .decode(signature)
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn hmac_rejects_wrong_key() {
        let signer = Signer::new(hmac_key());
        let other = Verifier::new(HmacSha256Key::new(&[7u8; 32]).unwrap());
        let pwt = signer.sign(&proto::Simple::default(), Duration::from_secs(5));
        assert_eq!(
            other.verify::<proto::Simple>(&pwt),
            Err(Error::SignatureMismatch)
        );
    }

    #[test]
    fn hmac_rejects_tampering() {
        let signer = Signer::new(hmac_key());
        let token = |claim: &str| {
            signer.sign(
                &proto::Simple {
                    some_claim: claim.to_string(),
                },
                Duration::from_secs(5),
            )
        };
        let original = token("test contents");
        let tampered = token("tampered contents");
        let (_, signature) = original.split_once('.').unwrap();
        let (data, _) = tampered.split_once('.').unwrap();
        assert_eq!(
            signer
                .as_verifier()
                .verify::<proto::Simple>(&format!("{data}.{signature}")),
            Err(Error::SignatureMismatch)
        );
    }

    #[test]
    fn hmac_rejects_short_key() {
        assert_eq!(
            HmacSha256Key::new(&[0u8; 31]).unwrap_err(),
            KeyTooShort {
                actual: 31,
                minimum: 32
            }
        );
    }

    #[test]
    fn hmac_matches_rfc4231_test_case_2() {
        // RFC 4231 test case 2 uses a short key, so check the underlying primitive directly.
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(mac.finalize().into_bytes().as_slice(), &expected);
    }

    #[test]
    fn hmac_cross_language_test_vector() {
        let signer = Signer::new(hmac_key());
        let proto_token = super::proto::Token {
            valid_until: Some(prost_types::Timestamp {
                seconds: 1698352282,
                nanos: 20_000_000,
            }),
            claims: proto::Simple {
                some_claim: "test contents".to_string(),
            }
            .encode_to_vec(),
        };
        let (data, signature) = signer.sign_proto_token(&proto_token);
        let token = format!("{data}.{signature}");
        assert_eq!(token, HMAC_TEST_VECTOR);
        let decoded = signer
            .as_verifier()
            .verify::<proto::Simple>(&token)
            .unwrap();
        assert_eq!(decoded.claims.some_claim, "test contents");
    }

    #[cfg(feature = "pem")]
    #[test]
    fn hmac_rejects_ed25519_token_and_vice_versa() {
        let ed_signer = super::tests::init_signer();
        let hmac_signer = Signer::new(hmac_key());
        let ed_token = ed_signer.sign(&proto::Simple::default(), Duration::from_secs(5));
        let hmac_token = hmac_signer.sign(&proto::Simple::default(), Duration::from_secs(5));
        assert_eq!(
            hmac_signer.as_verifier().verify::<proto::Simple>(&ed_token),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ed_signer.as_verifier().verify::<proto::Simple>(&hmac_token),
            Err(Error::InvalidSignature)
        );
    }
}
