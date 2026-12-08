use super::sessions::random_token;
use crate::{
    Config,
    error::{Error, Result},
    requests::is_lowercase_hex,
};
use aws_sdk_s3::{error::SdkError, operation::get_object::GetObjectError, primitives::ByteStream};
use std::{fs, path::PathBuf};

pub(crate) const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

const SAVE_ERROR: Error =
    Error::unavailable("storage_error", "The issuance record could not be saved.");
const READ_ERROR: Error =
    Error::unavailable("storage_error", "The issuance record could not be read.");
const NOT_FOUND_ERROR: Error =
    Error::not_found("issuance_not_found", "The issuance record was not found.");

pub enum IssuanceStore {
    Local {
        directory: PathBuf,
    },
    S3 {
        client: aws_sdk_s3::Client,
        bucket: String,
        prefix: String,
    },
}

impl IssuanceStore {
    pub async fn from_config(config: &Config) -> anyhow::Result<Self> {
        if let Some(bucket) = &config.issuance_s3_bucket {
            let aws_cfg = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
            let s3_config = aws_sdk_s3::config::Builder::from(&aws_cfg)
                .force_path_style(config.issuance_s3_path_style)
                .build();
            tracing::info!(
                bucket = %bucket,
                prefix = %config.issuance_s3_prefix,
                "Using S3 issuance proof store"
            );
            return Ok(Self::S3 {
                client: aws_sdk_s3::Client::from_conf(s3_config),
                bucket: bucket.clone(),
                prefix: config.issuance_s3_prefix.clone(),
            });
        }

        let directory = config.private_dir.join("issuances");
        fs::create_dir_all(&directory)?;
        tracing::warn!(
            directory = %directory.display(),
            "ISSUANCE_S3_BUCKET is unset; storing public issuance proofs on local disk"
        );
        Ok(Self::Local { directory })
    }

    pub async fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        validate_record_id(id)?;
        match self {
            Self::Local { directory } => {
                let staging = directory.join(format!(".{id}.{}.tmp", random_token()));
                let destination = directory.join(format!("{id}.json"));
                tokio::fs::write(&staging, bytes)
                    .await
                    .map_err(|_| SAVE_ERROR)?;
                if tokio::fs::rename(&staging, &destination).await.is_err() {
                    let _ = tokio::fs::remove_file(&staging).await;
                    return Err(SAVE_ERROR);
                }
                Ok(())
            }
            Self::S3 {
                client,
                bucket,
                prefix,
            } => {
                client
                    .put_object()
                    .bucket(bucket)
                    .key(s3_key(prefix, id))
                    .content_type("application/json")
                    .cache_control(IMMUTABLE_CACHE_CONTROL)
                    .body(ByteStream::from(bytes.to_vec()))
                    .send()
                    .await
                    .map_err(|err| {
                        tracing::error!(reason = %err, "Failed to upload issuance record to S3");
                        SAVE_ERROR
                    })?;
                Ok(())
            }
        }
    }

    pub async fn get(&self, id: &str) -> Result<Vec<u8>> {
        validate_record_id(id)?;
        match self {
            Self::Local { directory } => tokio::fs::read(directory.join(format!("{id}.json")))
                .await
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        NOT_FOUND_ERROR
                    } else {
                        READ_ERROR
                    }
                }),
            Self::S3 {
                client,
                bucket,
                prefix,
            } => {
                let output = client
                    .get_object()
                    .bucket(bucket)
                    .key(s3_key(prefix, id))
                    .send()
                    .await
                    .map_err(|err| {
                        if is_s3_not_found(&err) {
                            NOT_FOUND_ERROR
                        } else {
                            tracing::error!(
                                reason = %err,
                                "Failed to fetch issuance record from S3"
                            );
                            READ_ERROR
                        }
                    })?;
                output
                    .body
                    .collect()
                    .await
                    .map(|data| data.into_bytes().to_vec())
                    .map_err(|_| READ_ERROR)
            }
        }
    }

    pub async fn check_ready(&self) -> std::result::Result<(), &'static str> {
        match self {
            Self::Local { directory } if directory.is_dir() => Ok(()),
            Self::Local { .. } => Err("Local issuance proof directory is missing."),
            Self::S3 { client, bucket, .. } => client
                .head_bucket()
                .bucket(bucket)
                .send()
                .await
                .map(|_| ())
                .map_err(|_| "Issuance proof S3 bucket is unreachable."),
        }
    }
}

pub fn validate_record_id(id: &str) -> Result<()> {
    if !is_lowercase_hex(id, 64) {
        return Err(Error::bad_request(
            "invalid_issuance_id",
            "Invalid issuance record identifier.",
        ));
    }
    Ok(())
}

fn s3_key(prefix: &str, id: &str) -> String {
    format!("{prefix}{id}.json")
}

fn is_s3_not_found(err: &SdkError<GetObjectError>) -> bool {
    matches!(
        err,
        SdkError::ServiceError(ctx)
            if matches!(ctx.err(), GetObjectError::NoSuchKey(_))
                || ctx.raw().status().as_u16() == 404
    )
}
