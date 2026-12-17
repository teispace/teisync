//! S3-compatible object stores through `object_store`.

use std::time::Duration;

use object_store::ObjectStoreExt;
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::path::Path;
use object_store::signer::Signer;

use crate::{BlobStore, BlobStoreError, ObjectStream, Presigned, check_key, now_ms};

/// An S3 bucket (AWS, R2, MinIO…). Configure with the usual `AWS_*` variables or the builder.
#[derive(Debug)]
pub struct S3BlobStore {
    s3: AmazonS3,
}

fn backend(e: impl std::fmt::Display) -> BlobStoreError {
    BlobStoreError::Backend(e.to_string())
}

impl S3BlobStore {
    /// A store for `bucket`, reading credentials, region and endpoint from `AWS_*` environment variables.
    pub fn from_env(bucket: &str) -> Result<Self, BlobStoreError> {
        Ok(Self { s3: AmazonS3Builder::from_env().with_bucket_name(bucket).build().map_err(backend)? })
    }

    /// A store from a configured builder.
    pub fn from_builder(b: AmazonS3Builder) -> Result<Self, BlobStoreError> {
        Ok(Self { s3: b.build().map_err(backend)? })
    }

    async fn sign(&self, method: &'static str, key: &str, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        check_key(key)?;
        let m = if method == "PUT" { object_store::signer::Method::PUT } else { object_store::signer::Method::GET };
        let url = self.s3.signed_url(m, &Path::from(key), ttl).await.map_err(backend)?;
        Ok(Presigned {
            method,
            url: url.to_string(),
            headers: Vec::new(),
            expires_at_ms: now_ms() + ttl.as_millis() as u64,
        })
    }
}

impl BlobStore for S3BlobStore {
    async fn presign_put(&self, key: &str, _size: u64, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        self.sign("PUT", key, ttl).await
    }

    async fn presign_get(&self, key: &str, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        self.sign("GET", key, ttl).await
    }

    async fn get(&self, key: &str) -> Result<Option<ObjectStream>, BlobStoreError> {
        use futures_util::{StreamExt, TryStreamExt};
        check_key(key)?;
        match self.s3.get(&Path::from(key)).await {
            Ok(r) => Ok(Some(r.into_stream().map_err(backend).boxed())),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(backend(e)),
        }
    }

    async fn head(&self, key: &str) -> Result<Option<u64>, BlobStoreError> {
        check_key(key)?;
        match self.s3.head(&Path::from(key)).await {
            Ok(m) => Ok(Some(m.size)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(backend(e)),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), BlobStoreError> {
        check_key(key)?;
        match self.s3.delete(&Path::from(key)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(backend(e)),
        }
    }

    async fn delete_prefix(&self, prefix: &str) -> Result<u64, BlobStoreError> {
        use futures_util::StreamExt;
        use object_store::ObjectStore;
        check_key(prefix)?;
        let listed = self.s3.list(Some(&Path::from(prefix))).map(|m| m.map(|m| m.location)).boxed();
        let mut deleted = self.s3.delete_stream(listed);
        let mut n = 0u64;
        while let Some(r) = deleted.next().await {
            match r {
                Ok(_) => n += 1,
                // Gone already, by another delete.
                Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => return Err(backend(e)),
            }
        }
        Ok(n)
    }
}
