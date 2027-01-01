mod auth;
mod config;
mod connection;
mod pty;
mod read_file;
mod rpc;
mod sandbox;
mod utils;

use std::{
    io::{Read, Seek, SeekFrom},
    marker::PhantomData,
    net::SocketAddr,
    os::fd::OwnedFd,
    path::PathBuf,
};

use clap::Parser;
use cluelessh_keys::{host_keys::HostKeySet, private::EncryptedPrivateKeys, public::PublicKey};
use config::Config;
use eyre::{Context, Result, bail};
use rustix::fs::MemfdFlags;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

use tracing_subscriber::EnvFilter;

#[derive(clap::Parser)]
struct Args {
    /// The path to the config file
    #[arg(long)]
    config: Option<PathBuf>,
}

fn main() -> eyre::Result<()> {
    match std::env::var("CLUELESSH_PRIVSEP_PROCESS") {
        Ok(privsep_process) => match privsep_process.as_str() {
            "connection" => {
                if let Err(err) = connection::connection() {
                    eprintln!("Error in connection child process: {err:?}");

                    std::process::exit(1);
                }
                Ok(())
            }
            "read-file" => {
                read_file::read_file();
                Ok(())
            }
            _ => bail!("unknown CLUELESSH_PRIVSEP_PROCESS: {privsep_process}"),
        },
        Err(_) => {
            // Initial setup
            let args = Args::parse();

            let config = config::Config::load(&args)?;

            setup_tracing(&config);

            for (name, system) in &config.subsystem {
                info!(%name, path = %system.path.display(), "Loaded subsystem");
            }

            if !rustix::process::getuid().is_root() {
                warn!("Daemon not started as root. This doesn't allow logging in as other users");
            }

            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(main_process(config))
        }
    }
}

struct MemFd<T> {
    fd: std::fs::File,
    _data: PhantomData<T>,
}

impl<T: serde::Serialize + serde::de::DeserializeOwned> MemFd<T> {
    fn new(data: &T) -> Result<Self> {
        let fd = rustix::fs::memfd_create("cluelesshd-state.postcard", MemfdFlags::empty())
            .wrap_err("failed to memfd memfd")?;
        let mut fd: std::fs::File = std::fs::File::from(fd);
        std::io::Write::write_all(&mut fd, &postcard::to_allocvec(data)?)
            .wrap_err("failed to write config")?;

        Ok(Self {
            fd,
            _data: PhantomData,
        })
    }

    unsafe fn from_fd(fd: OwnedFd) -> Result<Self> {
        let fd = std::fs::File::from(fd);
        Ok(Self {
            fd,
            _data: PhantomData,
        })
    }

    fn read(&mut self) -> Result<T> {
        self.fd.seek(SeekFrom::Start(0))?;
        let mut data = Vec::new();
        self.fd.read_to_end(&mut data).wrap_err("reading data")?;
        postcard::from_bytes(&data).wrap_err("failed to deserialize")
    }
}

/// The connection state passed to the child in the STATE_FD
#[derive(Serialize, Deserialize)]
struct SerializedConnectionState {
    peer_addr: SocketAddr,
    pub_host_keys: Vec<PublicKey>,
    config: Config,
}

async fn main_process(config: Config) -> Result<()> {
    let host_keys = load_host_keys(&config.auth.host_keys).await?.into_keys();

    if host_keys.is_empty() {
        bail!("no host keys found");
    }

    let pub_host_keys = host_keys
        .iter()
        .map(|key| key.private_key.public_key())
        .collect::<Vec<_>>();

    let addr: SocketAddr = SocketAddr::new(config.net.ip, config.net.port);

    let listener = TcpListener::bind(addr)
        .await
        .wrap_err_with(|| format!("trying to listen on {addr}"))?;

    let addr = listener
        .local_addr()
        .wrap_err("getting local address of listener")?;
    info!(%addr, "Started server");

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    notify_address(&listener);

    loop {
        let accept_result = listener.accept().await;

        let (next_stream, peer_addr) = match accept_result {
            Ok((next_stream, peer_addr)) => (next_stream, peer_addr),
            Err(err) => {
                warn!(?err, "accept error");
                continue;
            }
        };

        info!("Received connection from {peer_addr}");

        let config = config.clone();
        let pub_host_keys = pub_host_keys.clone();
        let host_keys = host_keys.clone();
        tokio::spawn(async move {
            let err = sandbox::spawn_connection_child(
                next_stream,
                peer_addr,
                pub_host_keys,
                config,
                host_keys,
            )
            .await;
            if let Err(err) = err {
                error!(?err, "child failed");
            }
        });
    }
}

async fn load_host_keys(keys: &[PathBuf]) -> Result<HostKeySet> {
    let mut host_keys = HostKeySet::new();

    for key_path in keys {
        load_host_key(key_path, &mut host_keys)
            .await
            .wrap_err_with(|| format!("loading host key at '{}'", key_path.display()))?;
    }

    Ok(host_keys)
}

async fn load_host_key(key_path: &PathBuf, host_keys: &mut HostKeySet) -> Result<()> {
    let key = tokio::fs::read_to_string(key_path)
        .await
        .wrap_err("failed to open")?;
    let key =
        EncryptedPrivateKeys::parse(key.as_bytes()).wrap_err("failed to parse public part")?;

    if key.requires_passphrase() {
        bail!("host key requires a passphrase, which is not allowed");
    }
    let mut key = key.decrypt(None).wrap_err("failed to parse")?;
    if key.len() != 1 {
        bail!("host key must contain a single key");
    }
    let key = key.remove(0);
    let algorithm = key.private_key.algorithm_name();
    host_keys.insert(key)?;

    info!(?key_path, ?algorithm, "Loaded host key");
    Ok(())
}

fn setup_tracing(config: &Config) {
    // Log to stdout
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.log_level));

    tracing_subscriber::fmt().with_env_filter(env_filter).init();
}

fn notify_address(listener: &TcpListener) {
    if let Ok(path) = std::env::var("CLUELESSHD_TEST_PORT_SOCKET") {
        let socket = std::os::unix::net::UnixDatagram::unbound().unwrap();
        socket.connect(path).unwrap();
        socket
            .send(listener.local_addr().unwrap().port().to_string().as_bytes())
            .unwrap();
    }
}
