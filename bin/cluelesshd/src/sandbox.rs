use std::{
    net::SocketAddr,
    os::fd::{AsFd, AsRawFd, RawFd},
    process::Stdio,
};

use cluelessh_keys::{private::PlaintextPrivateKey, public::PublicKey};
use eyre::{Context, Result, bail};
use tokio::{net::TcpStream, process::Command};
use tracing::error;

use crate::{MemFd, SerializedConnectionState, config::Config, rpc};

pub(crate) async fn spawn_connection_child(
    stream: TcpStream,
    peer_addr: SocketAddr,
    pub_host_keys: Vec<PublicKey>,
    config: Config,
    host_keys: Vec<PlaintextPrivateKey>,
) -> Result<()> {
    let mut cmd: Command = Command::new("bwrap");

    let exe = std::env::current_exe().wrap_err("failed to get current executable path")?;
    let exe = tokio::fs::canonicalize(&exe)
        .await
        .wrap_err_with(|| format!("failed to read link of current exe ({})", exe.display()))?;

    let (init_server, init_client) =
        tokio::net::UnixDatagram::pair().wrap_err("failed to create init socket")?;

    let init_client_fd =
        rustix::io::dup(init_client.as_fd()).wrap_err("duping init client socket fd")?;
    let init_client_raw_fd = init_client_fd.as_raw_fd();

    cmd.arg("--unshare-all");
    cmd.arg("--unshare-user");
    cmd.arg("--new-session");
    cmd.args(["--hostname", "cluelessh-connection"]);
    cmd.args(["--cap-drop", "ALL"]);
    cmd.args(["--uid", "65534"]);
    cmd.args(["--gid", "65534"]);
    cmd.arg("--die-with-parent");
    cmd.args([
        "--sync-fd",
        init_client.as_fd().as_raw_fd().to_string().as_str(),
    ]);
    cmd.args(["--proc", "/proc"]);

    let dependency_paths = dependencies::load_dependencies()
        .await
        .wrap_err("failed to load dependency paths")?;
    for dep in dependency_paths {
        cmd.arg("--ro-bind");
        cmd.arg(&dep);
        cmd.arg(&dep);
    }

    cmd.arg("--clearenv");
    cmd.args(["--setenv", "CLUELESSH_PRIVSEP_PROCESS", "connection"]);
    cmd.args([
        "--setenv",
        "CLUELESSH_INIT_SOCKET_FD",
        init_client_raw_fd.to_string().as_str(),
    ]);

    cmd.arg(exe);

    cmd.stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // SAFETY: We don't call functions that aren't async-signal-safe
    unsafe {
        cmd.pre_exec(move || {
            close_all_fd_except(&mut [1, 2, init_client_raw_fd])?;

            Ok(())
        });
    }

    let mut listen_child = cmd
        .spawn()
        .wrap_err("failed to spawn bwrap connection process")?;

    let mut rpc_server =
        rpc::Server::new(config.clone(), host_keys).wrap_err("creating RPC server")?;

    let state_fd = MemFd::new(&SerializedConnectionState {
        peer_addr,
        pub_host_keys,
        config,
    })?;

    rpc::send_with_fds(
        &init_server,
        &[1],
        &[state_fd.fd.as_fd(), stream.as_fd(), rpc_server.client_fd()],
    )
    .await
    .wrap_err("sending init FDs")?;

    let mut exited = false;

    tokio::select! {
        server_err = rpc_server.process() => {
            error!(err = ?server_err, "RPC server error");
        }
        status = listen_child.wait() => {
            let status = status?;
            if !status.success() {
                bail!("connection child process failed: {}", status);
            }
            exited = true;
        }
    }

    if !exited {
        let status = listen_child.wait().await?;
        if !status.success() {
            bail!("connection child process failed: {}", status);
        }
    }

    Ok(())
}

pub unsafe fn close_all_fd_except(except: &mut [RawFd]) -> std::io::Result<()> {
    unsafe fn close_range(from: RawFd, to: RawFd) -> std::io::Result<()> {
        if from >= to {
            return Ok(());
        }
        // libc close_range is not async-signal-safe, so syscall directly.
        let result = unsafe { libc::syscall(libc::SYS_close_range, from, to, 0) };
        if result.is_negative() {
            Err(std::io::Error::from_raw_os_error(-(result as i32)))
        } else {
            Ok(())
        }
    }

    except.sort_unstable();

    let mut start_range = 0;
    for open_fd in except {
        let last = *open_fd - 1;
        unsafe {
            close_range(start_range, last)?;
        }
        start_range = *open_fd + 1;
    }
    unsafe {
        close_range(start_range, RawFd::MAX)?;
    }

    Ok(())
}

mod dependencies {
    use eyre::{Context, Result};
    use std::{
        ffi::{OsStr, c_void},
        os::unix::ffi::OsStrExt,
        path::PathBuf,
    };

    pub(super) async fn load_dependencies() -> Result<Vec<PathBuf>> {
        let current_exe =
            tokio::fs::canonicalize(std::env::current_exe().wrap_err("getting current exe")?)
                .await
                .wrap_err("canonicalizing current exe")?;

        struct State(Vec<PathBuf>);

        let mut state = State(vec![current_exe]);

        unsafe extern "C" fn cb(
            info: *mut libc::dl_phdr_info,
            size: libc::size_t,
            data: *mut c_void,
        ) -> i32 {
            if size < std::mem::size_of::<libc::dl_phdr_info>() || info.is_null() {
                return 1;
            }

            // SAFETY: Pointer created mutably earlier
            let state = unsafe { &mut *data.cast::<State>() };

            // SAFETY: Pointer is not null, must be valid from libc
            let info = unsafe { info.read() };

            if info.dlpi_name.is_null() {
                return 0;
            }

            // SAFETY: Pointer is not null, must be valid from libc
            let name = unsafe { std::ffi::CStr::from_ptr(info.dlpi_name) };
            // SAFETY: String comes from libc
            let name = unsafe { OsStr::from_encoded_bytes_unchecked(name.to_bytes()) };

            if name.as_bytes().get(0) == Some(&b'/') {
                state.0.push(PathBuf::from(name));
            }

            0
        }
        // SAFETY: Callback is correct
        unsafe {
            libc::dl_iterate_phdr(Some(cb), (&raw mut state).cast::<c_void>());
        }

        Ok(state.0)
    }
}
