use std::{process::Stdio, time::Duration};

use eyre::Context;
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(serde::Serialize, serde::Deserialize)]
pub enum ChildResult<T, E> {
    Ok(T),
    Err(E),
}

pub async fn read_untrusted_process(
    mut cmd: tokio::process::Command,
    timeout: Duration,
    stdio_limit: u64,
) -> eyre::Result<Vec<u8>> {
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    cmd.kill_on_drop(true);

    let mut child = cmd.spawn().wrap_err("failed to spawn")?;

    let stderr = child.stderr.take().unwrap();
    let stdout = child.stdout.take().unwrap();

    let status = tokio::time::timeout(timeout, child.wait())
        .await
        // kill_on_drop will kill the process now
        .wrap_err("process timeout")?
        .wrap_err("process failed")?;

    async fn read_limited(
        reader: impl AsyncRead + Unpin,
        timeout: Duration,
        limit: u64,
    ) -> eyre::Result<Vec<u8>> {
        let mut buf = Vec::new();
        let mut reader = reader.take(limit);

        tokio::time::timeout(timeout, reader.read_to_end(&mut buf))
            .await
            .wrap_err("read timeout")?
            .wrap_err("read failed")?;
        Ok(buf)
    }

    if !status.success() {
        let stderr_buf = read_limited(stderr, timeout, stdio_limit).await?;

        eyre::bail!(
            "child failed with {}: {}",
            status,
            String::from_utf8_lossy(&stderr_buf)
        );
    }

    let stdout_buf = read_limited(stdout, timeout, stdio_limit).await?;

    Ok(stdout_buf)
}
