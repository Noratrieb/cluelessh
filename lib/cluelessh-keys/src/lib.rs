pub mod authorized_keys;
mod crypto;
pub mod host_keys;
pub mod private;
pub mod public;
pub mod signature;
mod util;

// TODO: good typed error messages so the user knows what's going on

pub use crate::crypto::{KeyGenerationParams, KeyType};

pub const SSH_MLDSA44_ED25519_NAME: &str = "ssh-mldsa44-ed25519";
