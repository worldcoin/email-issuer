use std::{
    fmt, io,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, time::timeout};

#[derive(Debug)]
pub enum ProveKitError {
    Spawn(io::Error),
    Timeout,
    Failed(Option<i32>),
}

impl fmt::Display for ProveKitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(err) => write!(f, "failed to spawn provekit-cli: {err}"),
            Self::Timeout => f.write_str("provekit-cli timed out"),
            Self::Failed(Some(code)) => write!(f, "provekit-cli exited with status {code}"),
            Self::Failed(None) => f.write_str("provekit-cli terminated by signal"),
        }
    }
}

impl std::error::Error for ProveKitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(err) => Some(err),
            Self::Timeout | Self::Failed(_) => None,
        }
    }
}

#[derive(Clone)]
pub struct ProveKit {
    cli: PathBuf,
}

impl ProveKit {
    pub fn new(cli: PathBuf) -> Self {
        Self { cli }
    }

    pub async fn prove(
        &self,
        prover: &Path,
        witness: &Path,
        output: &Path,
        limit: Duration,
    ) -> Result<(), ProveKitError> {
        let mut command = Command::new(&self.cli);
        command
            .arg("prove")
            .arg("--prover")
            .arg(prover)
            .arg("--input")
            .arg(witness)
            .arg("--out")
            .arg(output);
        run_quiet(&mut command, limit).await
    }

    pub async fn verify(
        &self,
        verifier: &Path,
        proof: &Path,
        limit: Duration,
    ) -> Result<(), ProveKitError> {
        let mut command = Command::new(&self.cli);
        command
            .arg("verify")
            .arg("--verifier")
            .arg(verifier)
            .arg("--proof")
            .arg(proof);
        run_quiet(&mut command, limit).await
    }
}

async fn run_quiet(command: &mut Command, limit: Duration) -> Result<(), ProveKitError> {
    let status = timeout(
        limit,
        command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await
    .map_err(|_| ProveKitError::Timeout)?
    .map_err(ProveKitError::Spawn)?;

    if status.success() {
        Ok(())
    } else {
        Err(ProveKitError::Failed(status.code()))
    }
}
