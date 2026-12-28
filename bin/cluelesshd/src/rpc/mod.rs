//! [`postcard`]-based RPC between the different processes.

mod client;
mod server;

use cluelessh_keys::public::PublicKey;
use cluelessh_keys::signature::Signature;
use cluelessh_transport::SessionId;
use cluelessh_transport::crypto::KexAlgorithmType;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use eyre::ensure;
use rustix::net::RecvAncillaryBuffer;
use rustix::net::RecvAncillaryMessage;
use rustix::net::RecvFlags;
use rustix::net::SendAncillaryBuffer;
use rustix::net::SendAncillaryMessage;
use rustix::net::SendFlags;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt::Debug;
use std::io;
use std::io::IoSlice;
use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::os::fd::OwnedFd;
use tokio::io::Interest;
use tokio::net::UnixDatagram;
use zeroize::Zeroizing;

use crate::auth::AuthenticatedUser;
use crate::config::Config;

pub(crate) use self::client::Client;
pub(crate) use self::server::Server;

#[derive(Debug, Serialize, Deserialize)]
enum Request {
    /// Performs the key exchange by generating a private key, deriving the shared secret,
    /// computing the hash and signing it.
    /// This is combined into one operation to ensure that no signature forgery can happen,
    /// as the only thing we sign here is a hash, and this hash is guaranteed to contain
    /// some random bytes from us, making it entirely unpredictable and useless to forge anything.
    KeyExchange(KeyExchangeRequest),
    CheckPublicKey {
        user: String,
        pubkey: PublicKey,
    },
    /// Verify that the public key signature for the user is okay.
    /// If it is okay, store the user so we can later spawn a process as them.
    VerifySignature {
        user: String,
        public_key: PublicKey,
        signature: Signature,
    },
    /// Request a PTY. We create a new PTY and give the client an FD to the controller.
    PtyReq(PtyRequest),
    /// Executes a command on the host.
    /// IMPORTANT: This is the critical operation, and we must ensure that it is secure.
    /// To ensure that even a compromised auth process cannot escalate privileges via this RPC,
    /// the RPC server keeps track of the authenciated user
    Shell(ShellRequest),
    /// Wait for the currently running command to finish.
    Wait,
}

#[derive(Serialize, Deserialize)]
pub struct KeyExchangeRequest {
    pub client_ident: Vec<u8>,
    pub server_ident: Vec<u8>,
    pub client_kexinit: Vec<u8>,
    pub server_kexinit: Vec<u8>,
    pub eph_client_public_key: Vec<u8>,
    pub server_host_key: PublicKey,
    pub kex_algorithm: String,
}

impl Debug for KeyExchangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyExchangeRequest")
            .field("client_ident", &"[...]")
            .field("server_ident", &"[...]")
            .field("client_kexinit", &"[...]")
            .field("server_kexinit", &"[...]")
            .field("eph_client_public_key", &"[...]")
            .field("server_host_key", &self.server_host_key)
            .field("kex_algorithm", &self.kex_algorithm)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializableSharedSecret(Vec<u8>);
impl zeroize::Zeroize for SerializableSharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize()
    }
}
impl Debug for SerializableSharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SerializableSharedSecret")
            .finish_non_exhaustive()
    }
}
impl secrecy::CloneableSecret for SerializableSharedSecret {}
impl secrecy::SerializableSecret for SerializableSharedSecret {}

#[derive(Serialize, Deserialize)]
pub struct KeyExchangeResponse {
    pub hash: SessionId,
    pub server_ephemeral_public_key: Vec<u8>,
    pub shared_secret_bytes: secrecy::SecretBox<SerializableSharedSecret>,
    pub shared_secret_kex_algorithm_type: KexAlgorithmType,
    pub signature: Signature,
}

impl Debug for KeyExchangeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyExchangeResponse")
            .field("hash", &self.hash)
            .field("server_ephemeral_public_key", &"..")
            .field("shared_secret_bytes", &"..")
            .field(
                "shared_secret_kex_algorithm_type",
                &self.shared_secret_kex_algorithm_type,
            )
            .field("signature", &"..")
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PtyRequest {
    height_rows: u32,
    width_chars: u32,
    width_px: u32,
    height_px: u32,
    term_modes: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ShellRequest {
    /// Whether a PTY is used and if yes, the TERM env var.
    pty_term: Option<String>,
    command: Option<String>,
    subsystem: Option<String>,
    env: Vec<(String, String)>,
}

type VerifySignatureResponse = bool;
type CheckPublicKeyResponse = bool;
type ShellResponse = ();
type PtyReqResponse = ();
type WaitResponse = Option<i32>;

type ResponseResult<T> = Result<T, String>;

const MAX_DATA_SIZE: usize = 8192;

pub async fn send_with_fds(
    socket: &UnixDatagram,
    data: &[u8],
    fds: &[BorrowedFd<'_>],
) -> Result<()> {
    ensure!(
        data.len() <= MAX_DATA_SIZE,
        "Trying to send too much data: {} > {MAX_DATA_SIZE}",
        data.len()
    );

    socket
        .async_io(Interest::WRITABLE, || {
            let mut space = [MaybeUninit::new(0); rustix::cmsg_space!(ScmRights(3))]; //we send up to 3 fds at once
            let mut ancillary = SendAncillaryBuffer::new(&mut space);

            ancillary.push(SendAncillaryMessage::ScmRights(fds));
            rustix::net::sendmsg(
                socket,
                &[IoSlice::new(data)],
                &mut ancillary,
                SendFlags::empty(),
            )
            .map_err(io::Error::from)?;
            Ok(())
        })
        .await
        .wrap_err("failed to write to socket")
}

pub async fn receive_with_fds<R: DeserializeOwned>(
    socket: &UnixDatagram,
) -> Result<(R, Vec<OwnedFd>)> {
    let mut data = Zeroizing::new([0; MAX_DATA_SIZE]);
    let mut space = [MaybeUninit::new(0); rustix::cmsg_space!(ScmRights(3))]; // maximum size
    let mut cmesg_buf = RecvAncillaryBuffer::new(&mut space);

    let read = socket
        .async_io(Interest::READABLE, || {
            rustix::net::recvmsg(
                socket,
                &mut [IoSliceMut::new(&mut *data)],
                &mut cmesg_buf,
                RecvFlags::empty(),
            )
            .map_err(io::Error::from)
        })
        .await?;

    let mut fds = Vec::new();

    let data_parsed = postcard::from_bytes::<R>(&data[..read.bytes]).wrap_err("invalid request")?;

    for msg in cmesg_buf.drain() {
        match msg {
            RecvAncillaryMessage::ScmRights(fd) => fds.extend(fd),
            _ => bail!("unexpected ancillery msg"),
        }
    }

    Ok((data_parsed, fds))
}
