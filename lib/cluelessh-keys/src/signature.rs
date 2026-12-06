use cluelessh_format::{ParseError, Reader, Writer};
use ml_dsa::{MlDsa44, Signer};
use sha2::Digest;

use crate::{private::PrivateKey, public::PublicKey};

pub fn signature_data(session_id: [u8; 32], username: &str, pubkey: &PublicKey) -> Vec<u8> {
    let mut s = Writer::new();

    s.string(session_id);
    s.u8(cluelessh_format::numbers::SSH_MSG_USERAUTH_REQUEST);
    s.string(username);
    s.string("ssh-connection");
    s.string("publickey");
    s.bool(true);
    s.string(pubkey.algorithm_name());
    s.string(pubkey.to_wire_encoding());

    s.finish()
}

#[derive(Debug, Clone)]
pub enum Signature {
    Ed25519 {
        signature: ed25519_dalek::Signature,
    },
    EcdsaSha2NistP256 {
        signature: p256::ecdsa::Signature,
    },
    Mldsa44Ed25519 {
        signature: (ml_dsa::Signature<MlDsa44>, ed25519_dalek::Signature),
    },
}

impl Signature {
    pub fn from_wire_encoding(data: &[u8]) -> Result<Self, ParseError> {
        let mut sig = Reader::new(data);

        let algorithm_name = sig.utf8_string()?;

        let signature = match algorithm_name {
            "ssh-ed25519" => {
                // <https://datatracker.ietf.org/doc/html/rfc8709#name-signature-format>
                let signature = sig
                    .string()?
                    .try_into()
                    .map_err(|_| ParseError(format!("invalid signature length")))?;
                Self::Ed25519 {
                    signature: ed25519_dalek::Signature::from_bytes(&signature),
                }
            }
            "ecdsa-sha2-nistp256" => {
                // <https://datatracker.ietf.org/doc/html/rfc5656#section-3.1.2>
                let r: [u8; 32] = sig
                    .mpint()?
                    .try_into()
                    .map_err(|_| ParseError(format!("invalid r scaler byte length")))?;
                let s: [u8; 32] = sig
                    .mpint()?
                    .try_into()
                    .map_err(|_| ParseError(format!("invalid s scaler byte length")))?;

                // TODO: fix stupid length

                let signature = p256::ecdsa::Signature::from_scalars(r, s)
                    .map_err(|_| ParseError(format!("invalid signature")))?;

                Self::EcdsaSha2NistP256 { signature }
            }
            crate::SSH_MLDSA44_ED25519_NAME => {
                // <https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs/#section-4.2.2.1>

                const MLDSA_SIG_SIZE: usize = 2420;
                const ED25519_SIG_SIZE: usize = 64;

                let signatures = sig.string()?;

                if signatures.len() != MLDSA_SIG_SIZE + ED25519_SIG_SIZE {
                    return Err(ParseError(format!(
                        "invalid signature size: {}",
                        signatures.len()
                    )));
                }

                let (mldsa_sig, ed25519_sig) = signatures.split_at(MLDSA_SIG_SIZE);

                let mldsa_sig = ml_dsa::Signature::decode(
                    mldsa_sig
                        .try_into()
                        .map_err(|_| ParseError(format!("invalid ML-DSA signature length")))?,
                )
                .ok_or_else(|| ParseError(format!("invalid ML-DSA signature format")))?;

                let ed25519_sig = ed25519_sig
                    .try_into()
                    .map_err(|_| ParseError(format!("invalid ed25519 signature length")))?;

                Self::Mldsa44Ed25519 {
                    signature: (mldsa_sig, ed25519_sig),
                }
            }
            _ => {
                return Err(ParseError(format!(
                    "unsupported signature algorithm: {algorithm_name}"
                )))
            }
        };
        Ok(signature)
    }

    pub fn to_wire_encoding(&self) -> Vec<u8> {
        let mut data = Writer::new();
        data.string(self.algorithm_name());
        match self {
            Self::Ed25519 { signature } => {
                // <https://datatracker.ietf.org/doc/html/rfc8709#name-signature-format>
                data.string(signature.to_bytes());
            }
            Self::EcdsaSha2NistP256 { signature } => {
                // <https://datatracker.ietf.org/doc/html/rfc5656#section-3.1.2>

                let (r, s) = signature.split_scalars();

                let mut signature_blob = Writer::new();
                signature_blob.mpint(p256::U256::from(r.as_ref()));
                signature_blob.mpint(p256::U256::from(s.as_ref()));
                data.string(signature_blob.finish());
            }
            Self::Mldsa44Ed25519 { signature } => {
                // <https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs/#section-4.2.2.1>
                data.multipart_string(&[signature.0.encode().as_slice(), &signature.1.to_bytes()]);
            }
        }
        data.finish()
    }

    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Ed25519 { .. } => "ssh-ed25519",
            Self::EcdsaSha2NistP256 { .. } => "ecdsa-sha2-nistp256",
            Self::Mldsa44Ed25519 { .. } => crate::SSH_MLDSA44_ED25519_NAME,
        }
    }
}

impl serde::Serialize for Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.to_wire_encoding())
    }
}

impl<'de> serde::Deserialize<'de> for Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de;

        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Signature;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, "bytes encoded as an SSH signature")
            }

            fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Signature::from_wire_encoding(bytes).map_err(|err| {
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

impl PrivateKey {
    pub fn sign(&self, message: &[u8]) -> Signature {
        match self {
            Self::Ed25519 { private_key, .. } => {
                use ed25519_dalek::Signer;

                let sig = private_key.sign(message);
                Signature::Ed25519 { signature: sig }
            }
            Self::EcdsaSha2NistP256 { private_key, .. } => {
                use p256::ecdsa::signature::Signer;

                let sig = private_key.sign(message);
                Signature::EcdsaSha2NistP256 { signature: sig }
            }
            Self::MlDsa44Ed25519 { private_key, .. } => {
                // https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs/#section-4.2.2
                const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

                let mut sign_msg = vec![];
                sign_msg.extend_from_slice(b"CompositeAlgorithmSignatures2025");
                sign_msg.extend_from_slice(LABEL);
                sign_msg.extend_from_slice(&[0]); // Context
                let mut original_m_digest = sha2::Sha512::new();
                original_m_digest.update(message);
                sign_msg.extend_from_slice(&original_m_digest.finalize());

                // TODO: Use sign_digest for better perf

                let mldsa_sig = private_key.0.sign_deterministic(&sign_msg, LABEL).unwrap();
                let ed25519_sig = private_key.1.sign(&sign_msg);

                Signature::Mldsa44Ed25519 {
                    signature: (mldsa_sig, ed25519_sig),
                }
            }
        }
    }
}
