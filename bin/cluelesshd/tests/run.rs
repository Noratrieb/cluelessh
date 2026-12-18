use std::{
    assert_matches,
    fs::{self, File, Permissions},
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixDatagram},
    path::{Path, PathBuf},
    time::Duration,
};

use cluelessh_keys::{
    private::{KeyEncryptionParams, PlaintextPrivateKey},
    public::PublicKey,
};
use users::os::unix::UserExt;

struct TestDirectory {
    #[allow(dead_code)]
    dir: tempfile::TempDir,
    user_key_path: PathBuf,
    host_key: PublicKey,
    server_data: PathBuf,
    user_home: PathBuf,
    user_ssh: PathBuf,
}
impl TestDirectory {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();

        let user_home = path.join("user_home");
        let user_ssh = user_home.join(".ssh");

        fs::create_dir_all(&user_ssh).unwrap();

        let user_key_path = user_ssh.join("id_ed25519");
        let user_key = PlaintextPrivateKey::generate(
            "user_key".into(),
            cluelessh_keys::KeyGenerationParams {
                key_type: cluelessh_keys::KeyType::Ed25519,
            },
        );
        let mut private_key = File::create(&user_key_path).unwrap();
        private_key
            .set_permissions(Permissions::from_mode(0o700))
            .unwrap();
        private_key
            .write_all(
                user_key
                    .encrypt(KeyEncryptionParams::plaintext())
                    .unwrap()
                    .to_bytes_armored()
                    .as_bytes(),
            )
            .unwrap();

        std::fs::write(
            user_home.join(".ssh").join("authorized_keys"),
            user_key.private_key.public_key().to_string(),
        )
        .unwrap();

        let server_data = path.join("server_data");

        fs::create_dir_all(&server_data).unwrap();

        let host_key_path = server_data.join("ssh_host_ed25519_key");
        let host_key = PlaintextPrivateKey::generate(
            "host".into(),
            cluelessh_keys::KeyGenerationParams {
                key_type: cluelessh_keys::KeyType::Ed25519,
            },
        );
        std::fs::write(
            &host_key_path,
            host_key
                .encrypt(KeyEncryptionParams::plaintext())
                .unwrap()
                .to_bytes_armored(),
        )
        .unwrap();

        std::fs::write(
            server_data.join("cluelesshd.toml"),
            r#"
log_level = "warn"

[net]
ip = "127.0.0.1"
port = 0

[auth]
host_keys = [
    "ssh_host_ed25519_key",
]
password_login = false
[security]
experimental_seccomp = false
        "#,
        )
        .unwrap();

        Self {
            dir,
            user_key_path,
            host_key: host_key.private_key.public_key(),
            server_data,
            user_home,
            user_ssh,
        }
    }
}

struct CluelesshdProcess {
    child: std::process::Child,
    port: u16,
}
impl CluelesshdProcess {
    fn start(dir: &TestDirectory) -> CluelesshdProcess {
        let notify_socket_path = dir.server_data.join("notify.socket");
        let notify_socket = UnixDatagram::bind(&notify_socket_path).unwrap();

        let manifest_path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let sh = xshell::Shell::new().unwrap();
        xshell::cmd!(
            sh,
            "cargo build --manifest-path {manifest_path} --bin cluelesshd"
        )
        .run()
        .unwrap();

        let metadata = xshell::cmd!(
            sh,
            "cargo metadata  --manifest-path {manifest_path} --format-version 1 --no-deps"
        )
        .read()
        .unwrap();
        #[derive(serde::Deserialize)]
        struct Metadata {
            target_directory: String,
        }
        let target_dir = &serde_json::from_str::<Metadata>(&metadata)
            .unwrap()
            .target_directory;

        let child = std::process::Command::new("bwrap")
            .arg("--unshare-all")
            .arg("--share-net")
            .args(["--ro-bind", "/", "/"])
            .args([
                Path::new("--ro-bind"),
                dir.user_ssh.as_ref(),
                users::get_user_by_uid(users::get_current_uid())
                    .unwrap()
                    .home_dir()
                    .join(".ssh")
                    .as_ref(),
            ])
            .args(["--proc", "/proc"])
            .args(["--dev", "/dev"])
            .arg(Path::new(target_dir).join("debug").join("cluelesshd"))
            .current_dir(&dir.server_data)
            .env("CLUELESSHD_TEST_PORT_SOCKET", notify_socket_path)
            .spawn()
            .unwrap();

        notify_socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        let mut buf = [0; 1024];
        let (len, _) = notify_socket.recv_from(&mut buf).unwrap();
        let address = str::from_utf8(&buf[..len]).unwrap();
        let port: u16 = address.parse().unwrap();

        Self { child, port }
    }
}

impl Drop for CluelesshdProcess {
    fn drop(&mut self) {
        self.child.kill().unwrap();
    }
}

fn setup() -> (TestDirectory, String, PathBuf) {
    let dir = TestDirectory::new();

    let cluelessshd = CluelesshdProcess::start(&dir);
    let port = cluelessshd.port.to_string();

    let known_hosts = dir.user_home.join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!("[localhost]:{} {}\n", port, dir.host_key),
    )
    .unwrap();

    (dir, port, known_hosts)
}

#[test]
fn crypto_algorithms() {
    let (dir, port, known_hosts) = setup();
    let user_key = &dir.user_key_path;

    let sh = xshell::Shell::new().unwrap();

    for opt in [
        "-oKexAlgorithms=curve25519-sha256",
        "-oKexAlgorithms=ecdh-sha2-nistp256",
        "-oKexAlgorithms=mlkem768x25519-sha256",
        "-oCiphers=chacha20-poly1305@openssh.com",
        "-oCiphers=aes256-gcm@openssh.com",
        "-oHostKeyAlgorithms=ssh-ed25519", // TODO: test others as well
    ] {
        xshell::cmd!(
            sh,
            "ssh localhost -p {port} -i {user_key} -o UserKnownHostsFile={known_hosts} {opt} true"
        )
        .run()
        .unwrap();
    }
}

#[test]
fn stdout() {
    let (dir, port, known_hosts) = setup();
    let user_key = &dir.user_key_path;

    let sh = xshell::Shell::new().unwrap();

    let output = xshell::cmd!(
        sh,
        "ssh localhost -p {port} -i {user_key} -o UserKnownHostsFile={known_hosts} 'echo stdout'"
    )
    .read()
    .unwrap();

    assert_eq!(output, "stdout");
}

#[test]
fn stderr() {
    let (dir, port, known_hosts) = setup();
    let user_key = &dir.user_key_path;

    let sh = xshell::Shell::new().unwrap();

    let output = xshell::cmd!(
        sh,
        "ssh localhost -p {port} -i {user_key} -o UserKnownHostsFile={known_hosts} 'echo stderr > /dev/stderr'"
    )
    .read_stderr().unwrap();

    assert_eq!(output, "stderr");
}

#[test]
fn stdout_pty() {
    let (dir, port, known_hosts) = setup();
    let user_key = &dir.user_key_path;

    let sh = xshell::Shell::new().unwrap();

    let output = xshell::cmd!(
        sh,
        "ssh localhost -p {port} -i {user_key} -o UserKnownHostsFile={known_hosts} -oRequestTTY=force 'echo stdout'"
    )
    .read()
    .unwrap();

    assert_eq!(output, "stdout");
}

#[test]
fn stderr_pty() {
    let (dir, port, known_hosts) = setup();
    let user_key = &dir.user_key_path;

    let sh = xshell::Shell::new().unwrap();

    let output = xshell::cmd!(
        sh,
        "ssh localhost -p {port} -i {user_key} -o UserKnownHostsFile={known_hosts} -oRequestTTY=force 'echo stderr > /dev/stderr'"
    )
    // forwarded to stderr since it goes through a PTY
    .read().unwrap();

    assert_eq!(output, "stderr");
}

#[test]
fn invalid_key() {
    let (dir, port, known_hosts) = setup();

    let user_key_path = dir.user_home.join("invalid_other_key");

    let user_key = PlaintextPrivateKey::generate(
        "invalid_user_key".into(),
        cluelessh_keys::KeyGenerationParams {
            key_type: cluelessh_keys::KeyType::Ed25519,
        },
    );
    let mut private_key = File::create(&user_key_path).unwrap();
    private_key
        .set_permissions(Permissions::from_mode(0o700))
        .unwrap();
    private_key
        .write_all(
            user_key
                .encrypt(KeyEncryptionParams::plaintext())
                .unwrap()
                .to_bytes_armored()
                .as_bytes(),
        )
        .unwrap();

    let sh = xshell::Shell::new().unwrap();

    let output = xshell::cmd!(
        sh,
        "ssh localhost -p {port} -i {user_key_path} -o UserKnownHostsFile={known_hosts} -oRequestTTY=force true"
    ).run();

    // we can't do closer matching sadly :(
    // just hope the test isn't accidentally incorrect
    // i'd want to match on stderr containing "Permission denied (publickey)"
    assert_matches!(output, Err(_));
}
