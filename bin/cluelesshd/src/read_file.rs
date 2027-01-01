use std::{
    io::{BufReader, ErrorKind, Read, Write},
    path::Path,
    process::Stdio,
    time::Duration,
};

use eyre::{Context, eyre};

use crate::{
    sandbox,
    utils::{self, ChildResult},
};

pub fn read_file() {
    let path = std::env::var("CLUELESSH_READ_FILE_PATH").unwrap();

    let data = read_with_limit(&path);

    let result = match data {
        Ok(data) => ChildResult::Ok(data),
        Err(err) => ChildResult::Err(format!("{path}: {err}")),
    };

    std::io::stdout()
        .lock()
        .write_all(&postcard::to_allocvec(&result).unwrap())
        .unwrap();
}

// max size: 32MiB
const SIZE_LIMIT: u64 = 1024 * 1024 * 32;
const PARENT_SIZE_LIMIT: u64 = 1024 * 1024 * 33;

fn read_with_limit(path: &str) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut v = Vec::new();
    // TODO: doing this silently sucks
    let mut file = BufReader::new(file.take(SIZE_LIMIT));

    file.read_to_end(&mut v)?;

    if v.len() as u64 == SIZE_LIMIT {
        return Err(std::io::Error::new(
            ErrorKind::FileTooLarge,
            "file too large",
        ));
    }

    Ok(v)
}

pub async fn read_file_as(path: &Path, user: &uzers::User) -> eyre::Result<Vec<u8>> {
    let exe = std::env::current_exe().wrap_err("failed to get current exe")?;
    let mut cmd = tokio::process::Command::new(exe);

    cmd.env_clear();
    cmd.env("CLUELESSH_PRIVSEP_PROCESS", "read-file");
    cmd.env("CLUELESSH_READ_FILE_PATH", path);
    cmd.uid(user.uid());
    cmd.gid(user.primary_group_id());

    unsafe {
        cmd.pre_exec(move || sandbox::close_all_fd_except(&mut [1, 2]));
    }

    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let data = utils::read_untrusted_process(cmd, Duration::from_secs(5), PARENT_SIZE_LIMIT)
        .await
        .wrap_err("failed to read")?;

    let result = postcard::from_bytes::<ChildResult<Vec<u8>, String>>(&data)
        .wrap_err("failed to read data from child")?;

    match result {
        ChildResult::Ok(data) => Ok(data),
        ChildResult::Err(data) => Err(eyre!("{data}")),
    }
}
