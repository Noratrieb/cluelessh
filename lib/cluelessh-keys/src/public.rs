//! Operations on SSH keys.

// <https://datatracker.ietf.org/doc/html/rfc4716> exists but is kinda weird

use std::{
    fmt::{Debug, Display},
    str::FromStr,
};

use base64::Engine;

use cluelessh_format::{ParseError, Reader, Writer};
use ml_dsa::MlDsa44;

use crate::signature::Signature;

#[derive(Clone, PartialEq)]
pub enum PublicKey {
    Ed25519 {
        public_key: ed25519_dalek::VerifyingKey,
    },
    EcdsaSha2NistP256 {
        public_key: p256::ecdsa::VerifyingKey,
    },
    MlDsa44Ed25519 {
        public_key: (ml_dsa::VerifyingKey<MlDsa44>, ed25519_dalek::VerifyingKey),
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct PublicKeyWithComment {
    pub key: PublicKey,
    pub comment: String,
}

impl FromStr for PublicKeyWithComment {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split_ascii_whitespace();
        let alg = parts
            .next()
            .ok_or_else(|| ParseError("missing algorithm on line".to_owned()))?;
        let key_blob = parts
            .next()
            .ok_or_else(|| ParseError("missing key on line".to_owned()))?;
        let key_blob = base64::prelude::BASE64_STANDARD
            .decode(key_blob)
            .map_err(|err| ParseError(format!("invalid base64 encoding for key: {err}")))?;
        let comment = parts.next().unwrap_or_default();

        let public_key = PublicKey::from_wire_encoding(&key_blob)
            .map_err(|err| ParseError(format!("unsupported key: {err}")))?;

        if public_key.algorithm_name() != alg {
            return Err(ParseError(format!(
                "algorithm name mismatch: {} != {}",
                public_key.algorithm_name(),
                alg
            )));
        }

        Ok(Self {
            key: public_key,
            comment: comment.to_owned(),
        })
    }
}

impl PublicKey {
    /// Parses an SSH public key from its wire encoding as specified in
    /// RFC4253, RFC5656, and RFC8709.
    pub fn from_wire_encoding(bytes: &[u8]) -> cluelessh_format::Result<Self> {
        let mut p = Reader::new(bytes);
        let alg = p.utf8_string()?;

        let k =
            match alg {
                "ssh-ed25519" => {
                    // <https://datatracker.ietf.org/doc/html/rfc8709#name-public-key-format>
                    let len = p.u32()?;
                    if len != 32 {
                        return Err(ParseError(format!("incorrect ed25519 len: {len}")));
                    }
                    let public_key = p.array::<32>()?;
                    let public_key = ed25519_dalek::VerifyingKey::from_bytes(&public_key)
                        .map_err(|_| ParseError(format!("invalid ed25519 public key")))?;
                    Self::Ed25519 { public_key }
                }
                "ecdsa-sha2-nistp256" => {
                    // <https://datatracker.ietf.org/doc/html/rfc5656#section-3.1>
                    let params = p.utf8_string()?;
                    if params != "nistp256" {
                        return Err(ParseError(format!("curve parameter mismatch: {params}")));
                    }
                    let q = p.string()?;
                    let public_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(q)
                        .map_err(|_| ParseError("invalid public key format".to_owned()))?;

                    Self::EcdsaSha2NistP256 { public_key }
                }
                crate::SSH_MLDSA44_ED25519_NAME => {
                    // <https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs/#section-4.1.3>

                    const MLDSA_LEN: usize = 1312;

                    let key = p.string()?;
                    if key.len() != MLDSA_LEN + 32 {
                        return Err(ParseError(format!(
                            "invalid public key length: {}",
                            key.len()
                        )));
                    }

                    let (mldsa_key, ed25519_key) = key.split_at(MLDSA_LEN);

                    let mldsa_key =
                        ml_dsa::VerifyingKey::decode(mldsa_key.try_into().map_err(|err| {
                            ParseError(format!("invalid ML-DSA key length {err}"))
                        })?);

                    let ed25519_key =
                        ed25519_dalek::VerifyingKey::from_bytes(ed25519_key.try_into().map_err(
                            |err| ParseError(format!("invalid ed25519 key length {err}")),
                        )?)
                        .map_err(|_| ParseError(format!("invalid ed25519 public key")))?;

                    Self::MlDsa44Ed25519 {
                        public_key: (mldsa_key, ed25519_key),
                    }
                }
                _ => return Err(ParseError(format!("unsupported key type: {alg}"))),
            };
        Ok(k)
    }

    pub fn to_wire_encoding(&self) -> Vec<u8> {
        let mut p = Writer::new();
        p.string(self.algorithm_name());
        match self {
            Self::Ed25519 { public_key } => {
                // <https://datatracker.ietf.org/doc/html/rfc8709#name-public-key-format>
                p.string(public_key.as_bytes());
            }
            Self::EcdsaSha2NistP256 { public_key } => {
                // <https://datatracker.ietf.org/doc/html/rfc5656#section-3.1>
                p.string(b"nistp256");
                // > point compression MAY be used.
                // But OpenSSH does not appear to support that, so let's NOT use it.
                p.string(public_key.to_sec1_point(false).as_bytes());
            }
            Self::MlDsa44Ed25519 { public_key } => {
                // <https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs/#section-4.1.2>
                p.multipart_string(&[public_key.0.encode().as_slice(), public_key.1.as_bytes()]);
            }
        }
        p.finish()
    }

    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Ed25519 { .. } => "ssh-ed25519",
            Self::EcdsaSha2NistP256 { .. } => "ecdsa-sha2-nistp256",
            Self::MlDsa44Ed25519 { .. } => crate::SSH_MLDSA44_ED25519_NAME,
        }
    }

    pub fn verify_signature(&self, data: &[u8], signature: &Signature) -> bool {
        match self {
            PublicKey::Ed25519 { public_key } => match signature {
                Signature::Ed25519 { signature } => {
                    public_key.verify_strict(data, &signature).is_ok()
                }
                _ => false,
            },
            PublicKey::EcdsaSha2NistP256 { .. } => {
                todo!("ecdsa-sha2-nistp256 signature verification")
            }
            PublicKey::MlDsa44Ed25519 { .. } => {
                todo!("ssh-mldsa44-ed25519 signature verification")
            }
        }
    }
}

impl Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self, f)
    }
}

impl Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let encoded_pubkey = b64encode(&self.to_wire_encoding());
        write!(f, "{} {encoded_pubkey}", self.algorithm_name())
    }
}

fn b64encode(bytes: &[u8]) -> String {
    base64::prelude::BASE64_STANDARD.encode(bytes)
}

impl serde::Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.to_wire_encoding())
    }
}

impl<'de> serde::Deserialize<'de> for PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de;

        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = PublicKey;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, "bytes encoded as an SSH public key")
            }

            fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                PublicKey::from_wire_encoding(bytes).map_err(|err| {
                    serde::de::Error::custom(format_args!(
                        "invalid value: {}: {err}",
                        de::Unexpected::Bytes(bytes),
                    ))
                })
            }
        }
        deserializer.deserialize_bytes(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;

    use super::PublicKey;

    #[track_caller]
    fn test_roundtrip(keys: &[&str]) {
        for key_bytes in keys {
            eprintln!("{key_bytes}");
            let input_bytes: Vec<u8> = base64::prelude::BASE64_STANDARD.decode(key_bytes).unwrap();

            let key = PublicKey::from_wire_encoding(&input_bytes).unwrap();
            let roundtripped_key = key.to_wire_encoding();

            if roundtripped_key != input_bytes {
                let _ = std::fs::write("_expected", &input_bytes);
                let _ = std::fs::write("_found", &roundtripped_key);
            }

            assert_eq!(key.to_wire_encoding(), input_bytes);
        }
    }

    #[test]
    fn ed25519() {
        test_roundtrip(&[
            "AAAAC3NzaC1lZDI1NTE5AAAAIJJKT1n+xPwS4ECXXPVB5U5gWwMpqa+FMvVuyFwbfvEg",
            "AAAAC3NzaC1lZDI1NTE5AAAAINZ1yLdDhI2Vou/9qrPIUP8RU8Sg0WxLI2njtP5hkdL7",
            "AAAAC3NzaC1lZDI1NTE5AAAAIAIIWlDvWkMEX8XIu6lxvd4cFOxeFUpH4ZReKuyS3h9l",
        ]);
    }

    #[test]
    fn ecdsa_sha2_nistp256() {
        test_roundtrip(&[
            "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHZTdlJoLNb701EWnahywBv032Aby+Piza7TzKW1H6Z//Hni/rBcUgnMmG+Kc4XWp6zgny3FMFpviuL01eJbpY8=",
            "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCv8bAwK5tZBEpOgFe6tmnog6GHKzeXnOK/qewbH4yiGb9fq4LkSY8oK3WhVZdIwtc1n8j9dNc4aGMURNlVBNKc=",
        ]);
    }

    #[test]
    fn mldsa44_25519() {
        test_roundtrip(&[
            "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",
        ]);
    }
}
