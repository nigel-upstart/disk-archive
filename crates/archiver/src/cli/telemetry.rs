//! A single best-effort OTLP export from the CLI's completed run report.

use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use crate::pipeline::Report;
use disk_archive_core::config::MetricsEndpoint;
use http::{Uri, header};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_rustls::{ConfigBuilderExt as _, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use opentelemetry::{KeyValue, metrics::MeterProvider as _};
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};
use opentelemetry_otlp::{MetricExporter, Protocol, RetryPolicy, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{
    Resource,
    metrics::{PeriodicReader, SdkMeterProvider, Temporality},
};

const EXPORT_BUDGET: Duration = Duration::from_secs(2);
const MAX_RESPONSE_BYTES: usize = 65_536;
const SERVICE_NAME: &str = "disk-archive";

pub(super) fn export(endpoint: Option<&MetricsEndpoint>, report: &Report, elapsed: Duration) {
    let deadline = Instant::now() + EXPORT_BUDGET;
    let Some(endpoint) = endpoint_uri(endpoint) else {
        return;
    };
    let archived = report.deleted;
    let retained: Vec<_> = report.retention.labeled_counts().collect();
    let (finished, completion) = mpsc::channel();
    // The SDK's shutdown wait is fixed upstream. Keep even SDK startup, trust-store
    // loading and shutdown off the CLI thread so its deadline covers the whole export.
    if std::thread::Builder::new()
        .spawn(move || {
            let _ = export_once(&endpoint, deadline, archived, &retained, elapsed);
            let _ = finished.send(());
        })
        .is_ok()
    {
        let _ = completion.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

fn endpoint_uri(endpoint: Option<&MetricsEndpoint>) -> Option<Uri> {
    let (value, append_metrics_path) = match endpoint {
        Some(MetricsEndpoint::Signal(value)) => (value.to_str()?, false),
        Some(MetricsEndpoint::Base(value)) => (value.to_str()?, true),
        None => ("http://localhost:4318/v1/metrics", false),
    };
    let uri: Uri = value.parse().ok()?;
    let authority = uri.authority()?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || authority.as_str().contains('@')
        || authority.host().is_empty()
        || (authority.as_str() != authority.host() && authority.port_u16().is_none())
        || value.contains(['?', '#'])
    {
        return None;
    }
    if append_metrics_path {
        return format!("{}/v1/metrics", value.strip_suffix('/').unwrap_or(value))
            .parse()
            .ok();
    }
    Some(uri)
}

fn export_once(
    endpoint: &Uri,
    deadline: Instant,
    archived: usize,
    retained: &[(&'static str, usize)],
    elapsed: Duration,
) -> Result<(), HttpError> {
    let transport = Transport::new(endpoint, deadline)?;
    let exporter = MetricExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(endpoint.to_string())
        .with_timeout(EXPORT_BUDGET)
        .with_retry_policy(RetryPolicy::default().with_max_retries(0))
        .with_temporality(Temporality::Delta)
        .with_http_client(transport)
        .build()?;
    // The provider is created at shutdown. The interval prevents a periodic
    // collection while shutdown triggers the single export of this run's deltas.
    let provider = SdkMeterProvider::builder()
        .with_resource(
            Resource::builder_empty()
                .with_attribute(KeyValue::new("service.name", SERVICE_NAME))
                .build(),
        )
        .with_reader(
            PeriodicReader::builder(exporter)
                .with_interval(Duration::from_secs(60))
                .build(),
        )
        .build();
    let meter = provider.meter(SERVICE_NAME);
    meter
        .u64_counter("disk_archive.files.archived")
        .with_unit("{file}")
        .build()
        .add(u64::try_from(archived)?, &[]);
    let retained_files = meter
        .u64_counter("disk_archive.files.retained")
        .with_unit("{event}")
        .build();
    for &(reason, count) in retained {
        retained_files.add(u64::try_from(count)?, &[KeyValue::new("reason", reason)]);
    }
    meter
        .f64_histogram("disk_archive.run.duration")
        .with_unit("s")
        .build()
        .record(elapsed.as_secs_f64(), &[]);
    provider.shutdown()?;
    Ok(())
}

#[derive(Debug)]
struct Transport {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    deadline: Instant,
}

impl Transport {
    fn new(endpoint: &Uri, deadline: Instant) -> Result<Self, HttpError> {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?;
        let tls = if endpoint.scheme_str() == Some("https") {
            tls.with_native_roots()?
        } else {
            tls.with_root_certificates(rustls::RootCertStore::empty())
        };
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls.with_no_client_auth())
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new())
                .retry_canceled_requests(false)
                .build(connector),
            deadline,
        })
    }

    // The SDK invokes the transport on its own synchronous metric reader thread.
    // A dedicated runtime keeps DNS and transport shutdown independent of the archive runtime.
    fn send(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(async {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
            }
            tokio::time::timeout(remaining, async {
                let response = self.client.request(request.map(Full::new)).await?;
                let (parts, body) = response.into_parts();
                let bytes = Limited::new(body, MAX_RESPONSE_BYTES).collect().await?;
                Ok(Response::from_parts(parts, bytes.to_bytes()))
            })
            .await?
        });
        runtime.shutdown_background();
        result
    }
}

#[async_trait::async_trait]
impl HttpClient for Transport {
    async fn send_bytes(&self, mut request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        // The upstream builder reads ambient OTLP headers. Only the fixed wire
        // content type crosses the transport boundary.
        request.headers_mut().clear();
        request.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/x-protobuf"),
        );
        self.send(request)
    }
}

#[cfg(test)]
mod tests {
    use super::{MetricsEndpoint, endpoint_uri};

    #[test]
    fn invalid_endpoints_do_not_fall_back_to_a_different_destination() {
        for value in [
            "/relative",
            "ftp://localhost/metrics",
            "http://user@localhost/metrics",
            "http://localhost:99999/metrics",
            "http://localhost/metrics?private=marker",
            "http://localhost/metrics#private",
        ] {
            assert!(endpoint_uri(Some(&MetricsEndpoint::Signal(value.into()))).is_none());
        }
    }
}
