use std::os::fd::AsFd;
use std::os::fd::BorrowedFd;
use std::os::fd::OwnedFd;
use std::process::Stdio;

use cluelessh_keys::private::PlaintextPrivateKey;
use cluelessh_protocol::auth::VerifySignature;
use cluelessh_transport::SessionId;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use eyre::ensure;
use rustix::termios::Winsize;
use secrecy::ExposeSecret;
use secrecy::SecretBox;
use serde::Serialize;
use tokio::net::UnixDatagram;
use tokio::process::Child;
use tokio::process::Command;
use tracing::debug;
use tracing::trace;
use tracing::warn;
use uzers::os::unix::UserExt;
use zeroize::Zeroizing;

use crate::sandbox;

use super::*;

pub struct Server {
    server: UnixDatagram,
    client: UnixDatagram,
    host_keys: Vec<PlaintextPrivateKey>,
    /// The user that we have authenticated the peer as.
    /// They can create shells and execute arbitrary commands as this user,
    /// but must not do so as any other user.
    /// By storing the `User` value here we ensure that we don't accidentally access other users.
    authenticated_user: Option<AuthenticatedUser>,
    /// The session ID from the key exchange. We can only verify signatures for this known value.
    session_id: Option<SessionId>,

    config: Config,

    pty_user: Option<OwnedFd>,
    shell_process: Option<Child>,
}

impl Server {
    pub fn new(config: Config, host_keys: Vec<PlaintextPrivateKey>) -> Result<Self> {
        let (server, client) = UnixDatagram::pair().wrap_err("creating socketpair")?;

        Ok(Self {
            server,
            client,
            config,
            host_keys,
            session_id: None,
            authenticated_user: None,
            pty_user: None,
            shell_process: None,
        })
    }

    pub fn client_fd(&self) -> BorrowedFd<'_> {
        self.client.as_fd()
    }

    pub async fn process(&mut self) -> Result<()> {
        loop {
            let (recv, fds) = receive_with_fds::<Request>(&self.server)
                .await
                .wrap_err("parsing request from client")?;
            ensure!(fds.is_empty(), "Client sent FDs in request");
            self.receive_message(recv).await?;
        }
    }

    async fn receive_message(&mut self, req: Request) -> Result<()> {
        trace!(?req, "Received RPC message");

        match req {
            Request::KeyExchange(req) => {
                let Some(private) = self
                    .host_keys
                    .iter()
                    .find(|privkey| privkey.private_key.public_key() == req.server_host_key)
                else {
                    self.respond_err("missing private key".to_owned()).await?;
                    return Ok(());
                };

                let Some(kex_algorithm) =
                    cluelessh_transport::crypto::kex_algorithm_by_name(&req.kex_algorithm)
                else {
                    self.respond_err("invalid kex algorithm".to_owned()).await?;
                    return Ok(());
                };

                let req = cluelessh_transport::server::KeyExchangeParameters {
                    client_ident: req.client_ident,
                    server_ident: req.server_ident,
                    client_kexinit: req.client_kexinit,
                    server_kexinit: req.server_kexinit,
                    eph_client_public_key: req.eph_client_public_key,
                    server_host_key_algorithm:
                        cluelessh_transport::crypto::HostKeySigningAlgorithm::new(
                            req.server_host_key,
                        ),
                    kex_algorithm,
                };

                let resp = match cluelessh_transport::server::do_key_exchange(
                    req,
                    private,
                    &mut cluelessh_protocol::OsRng,
                ) {
                    Ok(resp) => resp,
                    Err(err) => {
                        warn!(?err, "key exchange failed");
                        // TODO: Propagate SshStatus through RPC
                        self.respond_err("key exchange failed".to_owned()).await?;
                        return Ok(());
                    }
                };

                self.session_id = Some(resp.hash);

                let resp = KeyExchangeResponse {
                    hash: resp.hash,
                    server_ephemeral_public_key: resp.server_ephemeral_public_key,
                    shared_secret_bytes: SecretBox::new(Box::new(SerializableSharedSecret(
                        resp.shared_secret.bytes.expose_secret().to_vec(),
                    ))),
                    shared_secret_kex_algorithm_type: resp.shared_secret.kex_alg_type,
                    signature: resp.signature,
                };

                self.respond::<KeyExchangeResponse>(Ok(resp)).await?;
            }
            Request::CheckPublicKey {
                user,
                pubkey: public_key,
            } => {
                let is_ok = crate::auth::check_pubkey(user, public_key)
                    .await
                    .map_err(|err| err.to_string());

                self.respond::<CheckPublicKeyResponse>(is_ok).await?;
            }
            Request::VerifySignature {
                user,
                public_key,
                signature,
            } => {
                if self.authenticated_user.is_some() {
                    self.respond_err("user already authenticated".to_owned())
                        .await?;
                    return Ok(());
                }
                let Some(session_id) = self.session_id else {
                    self.respond_err("no key exchange completed".to_owned())
                        .await?;
                    return Ok(());
                };
                let is_ok = crate::auth::verify_signature(VerifySignature {
                    user,
                    session_id,
                    public_key,
                    signature,
                })
                .await
                .map_err(|err| err.to_string())
                .map(|user| match user {
                    Some(user) => {
                        self.authenticated_user = Some(user);
                        true
                    }
                    None => false,
                });

                self.respond::<VerifySignatureResponse>(is_ok).await?;
            }
            Request::PtyReq(req) => {
                if self.pty_user.is_some() {
                    self.respond_err("already requests pty".to_owned()).await?;

                    return Ok(());
                }

                let Some(AuthenticatedUser { .. }) = self.authenticated_user else {
                    self.respond_err("unauthenticated".to_owned()).await?;
                    return Ok(());
                };

                let result = crate::pty::Pty::new(
                    Winsize {
                        ws_row: req.width_chars as u16,
                        ws_col: req.height_rows as u16,
                        ws_xpixel: req.width_px as u16,
                        ws_ypixel: req.height_px as u16,
                    },
                    req.term_modes,
                )
                .await;

                let (controller, user) = match &result {
                    Ok(pty) => (vec![pty.controller.as_fd()], Ok(pty.user_pty.try_clone()?)),
                    Err(err) => (vec![], Err(err)),
                };

                self.respond_ancillary::<PtyReqResponse>(
                    user.as_ref().map(drop).map_err(ToString::to_string),
                    &controller,
                )
                .await?;

                self.pty_user = user.ok();
            }
            Request::Shell(req) => {
                if self.shell_process.is_some() {
                    self.respond_err("process already running".to_owned())
                        .await?;

                    return Ok(());
                }

                let Some(user) = self.authenticated_user.clone() else {
                    self.respond_err("unauthenticated".to_owned()).await?;
                    return Ok(());
                };

                let result = self.shell(&user, req).await.map_err(|err| err.to_string());

                let (resp, fds) = match result {
                    Ok(fds) => (Ok(()), fds),
                    Err(err) => (Err(err), vec![]),
                };

                self.respond_ancillary::<ShellResponse>(
                    resp,
                    &fds.iter().map(|fd| fd.as_fd()).collect::<Vec<_>>(),
                )
                .await?;
            }
            Request::Wait => match &mut self.shell_process {
                None => {
                    self.respond_err("no child running".to_owned()).await?;
                }
                Some(child) => {
                    let result = child.wait().await;

                    let result = result
                        .map(|status| status.code())
                        .map_err(|err| err.to_string());
                    debug!(?result, "Child process exited");

                    self.respond::<WaitResponse>(result).await?;

                    // implicitly drop stdio
                    self.shell_process = None;
                }
            },
        }
        Ok(())
    }

    async fn shell(&mut self, user: &AuthenticatedUser, req: ShellRequest) -> Result<Vec<OwnedFd>> {
        let user = user.user();

        let subsystem = match req.subsystem.as_deref() {
            Some(subsystem) => match self.config.subsystem.get(subsystem) {
                Some(system) => Some(system.path.clone()),
                None => bail!("unsupported subsystem: {subsystem}"),
            },
            None => None,
        };

        let shell = user.shell();

        let cmd_arg0 = subsystem.as_deref().unwrap_or(shell);

        // TODO: the SSH RFC mentions subsystems going through shell... should we?
        let mut cmd = Command::new(cmd_arg0);

        if subsystem.is_none() {
            if let Some(shell_command) = req.command {
                cmd.arg("-c");
                cmd.arg(shell_command);
            }
        };

        cmd.env_clear();

        let has_pty = req.pty_term.is_some();

        ensure!(
            has_pty == self.pty_user.is_some(),
            "Mismatch between client and server PTY requests"
        );

        if let Some(term) = req.pty_term {
            let Some(pty_fd) = &self.pty_user else {
                bail!("no pty requested before");
            };
            let pty_fd = pty_fd.try_clone()?;

            crate::pty::start_session_for_command(pty_fd, term, &mut cmd)?;
        } else {
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());

            crate::pty::start_session_without_tty_for_command(&mut cmd);
        }

        // SAFETY: All other FDs are not relied on by the child or spawning (hopefully)
        unsafe {
            cmd.pre_exec(move || {
                sandbox::close_all_fd_except(&mut [0, 1, 2])?;
                Ok(())
            });
        }

        cmd.current_dir(user.home_dir());
        cmd.env("USER", user.name());
        cmd.uid(user.uid());
        cmd.gid(user.primary_group_id());

        // Restricted login shells like git may rely on not passing certain evil environment vars
        // (same concept as sudo), so we don't allow any by default, like OpenSSH.
        // OpenSSH has an option AcceptEnv taking a list which is empty by default. 
        if self.config.accept_env {
            for (k, v) in req.env {
                cmd.env(k, v);
            }
        }

        debug!(cmd = %cmd_arg0.display(), uid = %user.uid(), gid = %user.primary_group_id(), "Executing process");

        let mut shell = cmd.spawn()?;

        // See Server::shell_process
        let mut fds1 = Vec::new();

        if !has_pty {
            let stdin = shell.stdin.take().unwrap().into_owned_fd()?;
            let stdout = shell.stdout.take().unwrap().into_owned_fd()?;
            let stderr = shell.stderr.take().unwrap().into_owned_fd()?;

            fds1.push(stdin);
            fds1.push(stdout);
            fds1.push(stderr);
        }

        self.shell_process = Some(shell);

        Ok(fds1)
    }

    async fn respond_err(&self, resp: String) -> Result<()> {
        self.respond::<()>(Err(resp)).await
    }

    async fn respond<T: Serialize>(&self, resp: ResponseResult<T>) -> Result<()> {
        self.respond_ancillary(resp, &[]).await
    }

    async fn respond_ancillary<T: Serialize>(
        &self,
        resp: ResponseResult<T>,
        fds: &[BorrowedFd<'_>],
    ) -> Result<()> {
        let data = Zeroizing::new(postcard::to_allocvec(&resp)?);
        send_with_fds(&self.server, &data, fds).await?;

        Ok(())
    }
}
