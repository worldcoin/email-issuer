use base64::{Engine, engine::general_purpose::STANDARD};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufRead, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::ExitCode,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use walletkit_core::{
    Authenticator, Environment, FieldElement,
    storage::{CredentialStore, StorageKeys, StoragePaths},
};
use world_id_proof::artifacts::{
    cached::CachedZkArtifactSource, filesystem::FileSystemZkArtifacts,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "method", deny_unknown_fields)]
enum Request {
    Subject {
        schema: u64,
    },
    Prove {
        subject: String,
        nonce: String,
        context: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    // Never print upstream errors, which can include request data.
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn read_seed(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("expected a private seed file".into());
    }
    let mut encoded = Zeroizing::new(String::new());
    file.take(67).read_to_string(&mut encoded)?;
    let encoded = encoded.trim_end_matches(['\r', '\n']);
    if encoded.len() != 64 || metadata.len() > 66 {
        return Err("expected 32 hex-encoded bytes".into());
    }
    Ok(hex::decode(encoded)?)
}

fn artifacts(root: &Path) -> CachedZkArtifactSource {
    let circom = root.join("proof/.tools/world-id-protocol/circom");
    let source = FileSystemZkArtifacts::new()
        .with_query_paths(
            circom.join("OPRFQuery.arks.zkey"),
            circom.join("OPRFQueryGraph.bin"),
        )
        .with_ownership_paths(
            root.join("proof/.tools/ownership.pkp"),
            root.join("artifacts/ownership.pkv"),
        );
    CachedZkArtifactSource::new(source)
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let account = std::env::args_os().nth(1).ok_or("missing account")?;
    let seed = if account == "--staging-fixture" {
        // Public test account from walletkit/web/walletkit/tests/staging-ownership.spec.ts.
        // It is shared by all test clients. Never use it outside staging.
        vec![19; 32]
    } else {
        read_seed(Path::new(&account))?
    };
    let directory = tempfile::tempdir()?;
    let mut key = vec![0; 32];
    OsRng.fill_bytes(&mut key);
    let store = CredentialStore::with_keys(
        StoragePaths::new(directory.path()),
        Arc::new(StorageKeys::from_bytes(key)?),
    )?;
    let wallet = Authenticator::init_with_defaults(
        seed,
        None,
        &Environment::Staging,
        None,
        Arc::new(artifacts(Path::new("."))),
        Arc::new(store),
    )
    .await
    .inspect_err(|_| eprintln!("WalletKit staging account lookup failed."))?;
    wallet.init_storage(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;

    let mut slots = HashMap::new();
    for line in io::stdin().lock().lines() {
        let reply = match serde_json::from_str(&line?)? {
            Request::Subject { schema } => {
                let factor = wallet
                    .generate_credential_blinding_factor_remote(schema)
                    .await
                    .inspect_err(|_| eprintln!("WalletKit staging subject derivation failed."))?;
                let sub = wallet.compute_credential_sub(&factor);
                let subject = sub.to_hex_string();
                slots.insert(subject.clone(), (factor, sub));
                subject
            }
            Request::Prove {
                subject,
                nonce,
                context,
            } => {
                let (factor, sub) = slots.remove(&subject).ok_or("unprepared subject")?;
                let proof = wallet
                    .prove_credential_sub(
                        &FieldElement::try_from_hex_string(&nonce)?,
                        &FieldElement::try_from_hex_string(&context)?,
                        &factor,
                        &sub,
                    )
                    .await
                    .inspect_err(|_| eprintln!("WalletKit staging ownership proof failed."))?;
                // WalletKit's encode_b64 uses unpadded base64url; the email issuer uses standard Base64.
                STANDARD.encode(proof.encode()?)
            }
        };
        println!("{reply}");
        io::stdout().flush()?;
    }
    Ok(())
}

#[test]
fn local_artifacts_match_walletkit() {
    use world_id_proof::artifacts::ZkArtifactSource;

    let source = artifacts(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .as_path(),
    );
    source.query_material().expect("WalletKit OPRF material");
    let prover = source
        .ownership_prover()
        .expect("WalletKit ownership prover");
    let verifier = source
        .ownership_verifier()
        .expect("issuer ownership verifier");
    assert_eq!(prover.r1cs.num_public_inputs, 4);
    assert_eq!(verifier.r1cs.num_public_inputs, 4);
    assert_eq!(prover.r1cs.hash(), verifier.r1cs.hash());
    assert_eq!(prover.whir_for_witness.r1cs_hash, verifier.r1cs.hash());
}
