//! User authentication.

use std::io;

use cluelessh_keys::{
    authorized_keys::{self, AuthorizedKeys},
    public::{PublicKey, PublicKeyWithComment},
    signature::Signature,
};
use cluelessh_protocol::auth::VerifySignature;
use eyre::eyre;
use tracing::debug;
use users::{User, os::unix::UserExt};

/// A known-authorized public key for a user.
pub struct UserPublicKey {
    key: PublicKeyWithComment,
    user: User,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("unknown user")]
    UnknownUser,
    #[error("~/.ssh/authorized_keys not found")]
    NoAuthorizedKeys(#[source] io::Error),
    #[error("invalid ~/.ssh/authorized_keys")]
    InvalidAuthorizedKeys(#[from] authorized_keys::Error),
    #[error("public key not authorized")]
    UnauthorizedPublicKey,
}

impl UserPublicKey {
    pub async fn for_user_and_key(
        user: String,
        provided_key: &PublicKey,
    ) -> Result<Self, AuthError> {
        let user = tokio::task::spawn_blocking(move || {
            users::get_user_by_name(&user).ok_or(AuthError::UnknownUser)
        })
        .await
        .unwrap()?;

        let user_home = user.home_dir();

        let sshd_dir = user_home.join(".ssh").join("authorized_keys");

        let file = tokio::fs::read_to_string(sshd_dir)
            .await
            .map_err(AuthError::NoAuthorizedKeys)?;

        let authorized_keys = AuthorizedKeys::parse(&file)?;

        if let Some(key) = authorized_keys.contains(provided_key) {
            Ok(Self {
                key: key.clone(),
                user,
            })
        } else {
            Err(AuthError::UnauthorizedPublicKey)
        }
    }

    pub fn verify_signature(&self, data: &[u8], signature: &Signature) -> bool {
        self.key.key.verify_signature(data, signature)
    }
}

pub async fn verify_signature(auth: VerifySignature) -> eyre::Result<Option<AuthenticatedUser>> {
    let result = UserPublicKey::for_user_and_key(auth.user.clone(), &auth.public_key).await;

    debug!(user = %auth.user, err = ?result.as_ref().err(), "Attempting publickey signature");

    match result {
        Ok(user_key) => {
            // Verify signature...

            let sign_data = cluelessh_keys::signature::signature_data(
                auth.session_id.0,
                &auth.user,
                &auth.public_key,
            );

            if user_key.verify_signature(&sign_data, &auth.signature) {
                Ok(Some(AuthenticatedUser(user_key.user)))
            } else {
                Ok(None)
            }
        }
        Err(
            AuthError::UnknownUser
            | AuthError::UnauthorizedPublicKey
            | AuthError::NoAuthorizedKeys(_),
        ) => Ok(None),
        Err(AuthError::InvalidAuthorizedKeys(err)) => Err(eyre!(err)),
    }
}

pub async fn check_pubkey(user: String, public_key: PublicKey) -> eyre::Result<bool> {
    let result = UserPublicKey::for_user_and_key(user.clone(), &public_key).await;

    debug!(%user, err = ?result.as_ref().err(), key = ?result.as_ref().ok().map(|x| &x.key), "Attempting publickey check");

    match result {
        Ok(_) => Ok(true),
        Err(
            AuthError::UnknownUser
            | AuthError::UnauthorizedPublicKey
            | AuthError::NoAuthorizedKeys(_),
        ) => Ok(false),
        Err(AuthError::InvalidAuthorizedKeys(err)) => Err(eyre!(err)),
    }
}

#[derive(Clone)]
pub(crate) struct AuthenticatedUser(users::User);
impl AuthenticatedUser {
    pub(crate) fn user(&self) -> &users::User {
        &self.0
    }
}
