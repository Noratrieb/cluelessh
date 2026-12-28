use std::fmt::Debug;
use std::os::fd::OwnedFd;

use cluelessh_keys::public::PublicKey;
use cluelessh_keys::signature::Signature;
use cluelessh_transport::crypto::AlgorithmName;
use eyre::Context;
use eyre::Result;
use eyre::ensure;
use eyre::eyre;
use secrecy::ExposeSecret;
use serde::de::DeserializeOwned;
use tokio::net::UnixDatagram;
use tracing::trace;

use super::*;

pub struct Client {
    socket: UnixDatagram,
}

impl Client {
    pub fn from_fd(fd: OwnedFd) -> Result<Self> {
        let socket = UnixDatagram::from_std(std::os::unix::net::UnixDatagram::from(fd))?;
        Ok(Self { socket })
    }

    pub async fn kex_exchange(
        &self,
        params: cluelessh_transport::server::KeyExchangeParameters,
    ) -> Result<cluelessh_transport::server::KeyExchangeResponse> {
        let resp = self
            .request_response::<KeyExchangeResponse>(&Request::KeyExchange(KeyExchangeRequest {
                client_ident: params.client_ident,
                server_ident: params.server_ident,
                client_kexinit: params.client_kexinit,
                server_kexinit: params.server_kexinit,
                eph_client_public_key: params.eph_client_public_key,
                server_host_key: params.server_host_key_algorithm.public_key(),
                kex_algorithm: params.kex_algorithm.name().to_owned(),
            }))
            .await?;

        Ok(cluelessh_transport::server::KeyExchangeResponse {
            hash: resp.hash,
            server_ephemeral_public_key: resp.server_ephemeral_public_key,
            shared_secret: cluelessh_transport::crypto::SharedSecret {
                bytes: cluelessh_transport::crypto::SecretSlice::new(
                    resp.shared_secret_bytes
                        .expose_secret()
                        .0
                        .clone()
                        .into_boxed_slice(),
                ),
                kex_alg_type: resp.shared_secret_kex_algorithm_type,
            },
            signature: resp.signature,
        })
    }

    pub async fn check_public_key(&self, user: String, pubkey: PublicKey) -> Result<bool> {
        self.request_response::<CheckPublicKeyResponse>(&Request::CheckPublicKey { user, pubkey })
            .await
    }

    pub async fn verify_signature(
        &self,
        user: String,
        public_key: PublicKey,
        signature: Signature,
    ) -> Result<bool> {
        self.request_response::<VerifySignatureResponse>(&Request::VerifySignature {
            user,
            public_key,
            signature,
        })
        .await
    }

    pub async fn pty_req(
        &self,
        width_chars: u32,
        height_rows: u32,
        width_px: u32,
        height_px: u32,
        term_modes: Vec<u8>,
    ) -> Result<OwnedFd> {
        self.send_request(&Request::PtyReq(PtyRequest {
            height_rows,
            width_chars,
            width_px,
            height_px,
            term_modes,
        }))
        .await?;

        let (_, mut fds) = self.recv_response_ancillary::<PtyReqResponse>().await?;
        ensure!(
            fds.len() == 1,
            "Incorrect amount of FDs received: {}",
            fds.len()
        );

        let controller = fds.remove(0);

        Ok(controller)
    }

    pub async fn shell(
        &self,
        command: Option<String>,
        subsystem: Option<String>,
        pty_term: Option<String>,
        env: Vec<(String, String)>,
    ) -> Result<Vec<OwnedFd>> {
        self.send_request(&Request::Shell(ShellRequest {
            pty_term,
            command,
            subsystem,
            env,
        }))
        .await?;

        let (_, fds) = self.recv_response_ancillary::<ShellResponse>().await?;

        Ok(fds)
    }

    pub async fn wait(&self) -> Result<Option<i32>> {
        self.request_response::<WaitResponse>(&Request::Wait).await
    }

    async fn request_response<R: DeserializeOwned + Debug + Send + 'static>(
        &self,
        req: &Request,
    ) -> Result<R> {
        self.send_request(req).await?;
        Ok(self.recv_response_ancillary::<R>().await?.0)
    }

    async fn send_request(&self, req: &Request) -> Result<()> {
        trace!(?req, "Sending RPC request");

        let data = postcard::to_allocvec(&req)?;

        send_with_fds(&self.socket, &data, &[]).await?;
        Ok(())
    }

    async fn recv_response_ancillary<R: DeserializeOwned + Debug + Send + 'static>(
        &self,
    ) -> Result<(R, Vec<OwnedFd>)> {
        let (resp, fds) = receive_with_fds::<ResponseResult<R>>(&self.socket)
            .await
            .wrap_err("parsing response from server")?;

        trace!(?resp, ?fds, "Received RPC response");

        let resp = resp.map_err(|err| eyre!(err))?;

        Ok((resp, fds))
    }
}
