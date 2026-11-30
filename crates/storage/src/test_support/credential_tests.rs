//! Issue 36: credential-resolution failures are distinct from transport failures.
//! Synthetic providers only; no shared config, profile, SSO cache or live AWS is read.

use aws_credential_types::provider::{self, ProvideCredentials, error::CredentialsError};
use aws_sdk_s3::{
    Client,
    config::{BehaviorVersion, Credentials, Region, retry::RetryConfig, timeout::TimeoutConfig},
};
use tokio::net::TcpListener;

use super::{MockS3, tests::options};
use crate::{CancellationToken, ObjectStore as _, SdkStore, StoreError, sdk::request_error};

/// Test double standing in for an SSO/profile provider that cannot produce credentials.
#[derive(Debug)]
struct FailingProvider;

impl ProvideCredentials for FailingProvider {
    fn provide_credentials<'a>(&'a self) -> provider::future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        provider::future::ProvideCredentials::ready(Err(CredentialsError::provider_error(
            "synthetic expired session",
        )))
    }
}

fn client(endpoint: &str, failing: bool) -> Client {
    let builder = aws_sdk_s3::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new("us-east-1"))
        .endpoint_url(endpoint)
        .force_path_style(true)
        .retry_config(RetryConfig::standard().with_max_attempts(2))
        .timeout_config(
            TimeoutConfig::builder()
                .connect_timeout(std::time::Duration::from_secs(2))
                .operation_attempt_timeout(std::time::Duration::from_secs(4))
                .operation_timeout(std::time::Duration::from_secs(15))
                .build(),
        );
    let builder = if failing {
        builder.credentials_provider(FailingProvider)
    } else {
        builder.credentials_provider(Credentials::new(
            "synthetic-id",
            "synthetic-key",
            None,
            None,
            "synthetic",
        ))
    };
    Client::from_conf(builder.build())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failing_credential_provider_is_credentials_not_transport()
-> Result<(), Box<dyn std::error::Error>> {
    let mock = MockS3::start().await?;
    let store = SdkStore::new(client(mock.endpoint(), true), options())?;
    let key = "synthetic/v1/credential-probe";
    let cancel = CancellationToken::new();
    assert_eq!(
        store.put_manifest(key, b"{}", cancel.clone()).await,
        Err(StoreError::Credentials)
    );
    assert_eq!(
        store.head(key, None, cancel).await.err(),
        Some(StoreError::Credentials)
    );
    // Identity resolution precedes signing and dispatch: nothing reached the service.
    assert_eq!(mock.source_put_attempts(), 0);
    store.drain().await?;
    mock.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_endpoint_with_valid_credentials_remains_transport()
-> Result<(), Box<dyn std::error::Error>> {
    // Bind then drop to obtain a closed loopback port.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    drop(listener);
    let store = SdkStore::new(client(&endpoint, false), options())?;
    assert_eq!(
        store
            .put_manifest(
                "synthetic/v1/transport-probe",
                b"{}",
                CancellationToken::new()
            )
            .await,
        Err(StoreError::Transport)
    );
    store.drain().await?;
    Ok(())
}

#[test]
fn classification_uses_error_type_not_message_text() {
    let credentials = CredentialsError::not_loaded("synthetic");
    assert_eq!(request_error(&credentials), StoreError::Credentials);
    let wrapped = Wrapper(Box::new(CredentialsError::not_loaded("synthetic")));
    assert_eq!(request_error(&wrapped), StoreError::Credentials);
    let lookalike = std::io::Error::other("CredentialsError: not loaded");
    assert_eq!(request_error(&lookalike), StoreError::Transport);
}

/// Outer error exposing its cause through `source()`, as SDK dispatch wrappers do.
#[derive(Debug)]
struct Wrapper(Box<dyn std::error::Error + 'static>);

impl std::fmt::Display for Wrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("synthetic wrapper")
    }
}

impl std::error::Error for Wrapper {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}
