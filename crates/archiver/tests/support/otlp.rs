//! Loopback HTTP receiver and schema assertions using the official OTLP message types.

use std::collections::BTreeMap;
use std::time::Duration;

use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use opentelemetry_http::Bytes;
use opentelemetry_proto::tonic::{
    collector::metrics::v1::ExportMetricsServiceRequest,
    common::v1::{KeyValue, any_value},
    metrics::v1::{AggregationTemporality, Metric, Sum, metric, number_data_point},
};
use prost::Message as _;
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle};

pub fn serve(
    listener: TcpListener,
    status: Option<StatusCode>,
) -> (mpsc::Receiver<Request<Bytes>>, JoinHandle<()>) {
    let (received, requests) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let service = service_fn(move |request: Request<Incoming>| {
            let received = received.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = body.collect().await?.to_bytes();
                let _ = received.send(Request::from_parts(parts, bytes)).await;
                let status = match status {
                    Some(status) => status,
                    None => std::future::pending().await,
                };
                let body = if status == StatusCode::SERVICE_UNAVAILABLE {
                    Bytes::from_static(b"synthetic-collector-error-body")
                } else {
                    Bytes::new()
                };
                let mut response = Response::new(Full::new(body));
                *response.status_mut() = status;
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static("application/x-protobuf"),
                );
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    response.headers_mut().insert(
                        header::RETRY_AFTER,
                        header::HeaderValue::from_static("3600"),
                    );
                }
                Ok::<_, hyper::Error>(response)
            }
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .await;
    });
    (requests, task)
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

pub fn assert_batch(request: &Request<Bytes>, path: &str, duration: Duration) -> TestResult {
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri().path(), path);
    assert_eq!(
        request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/x-protobuf")
    );
    // Hyper supplies Host and Content-Length at the wire boundary.
    assert!(
        request
            .headers()
            .keys()
            .all(|name| matches!(name.as_str(), "host" | "content-length" | "content-type"))
    );
    let batch = ExportMetricsServiceRequest::decode(request.body().clone())?;
    let [resource_metrics] = batch.resource_metrics.as_slice() else {
        return Err("expected one resource".into());
    };
    let resource = resource_metrics
        .resource
        .as_ref()
        .ok_or("resource missing")?;
    assert!(
        attributes(&resource.attributes) == [("service.name", "disk-archive")],
        "unexpected resource attributes"
    );
    let [scope_metrics] = resource_metrics.scope_metrics.as_slice() else {
        return Err("expected one scope".into());
    };
    let scope = scope_metrics.scope.as_ref().ok_or("scope missing")?;
    assert_eq!(scope.name, "disk-archive");
    assert_eq!(scope.attributes.len(), 0);
    let mut metrics: BTreeMap<_, _> = scope_metrics
        .metrics
        .iter()
        .map(|metric| (metric.name.as_str(), metric))
        .collect();
    assert_eq!(metrics.len(), scope_metrics.metrics.len());
    let archived = metrics
        .remove("disk_archive.files.archived")
        .ok_or("archived missing")?;
    let [archived] = sum(archived)?.data_points.as_slice() else {
        return Err("expected one archived point".into());
    };
    assert_eq!(archived.attributes.len(), 0);
    assert_eq!(archived.value, Some(number_data_point::Value::AsInt(1)));

    let retained = metrics
        .remove("disk_archive.files.retained")
        .ok_or("retained missing")?;
    let retained_points = &sum(retained)?.data_points;
    let retained: BTreeMap<_, _> = retained_points
        .iter()
        .map(|point| match attributes(&point.attributes).as_slice() {
            [("reason", reason)] => Ok((*reason, point.value)),
            _ => Err("expected only a reason attribute"),
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(retained.len(), retained_points.len());
    assert!(
        retained
            == BTreeMap::from([
                ("blocked", Some(number_data_point::Value::AsInt(1))),
                ("budget", Some(number_data_point::Value::AsInt(1))),
            ]),
        "unexpected retention series"
    );

    let elapsed = metrics
        .remove("disk_archive.run.duration")
        .ok_or("duration missing")?;
    assert!(metrics.is_empty());
    assert_eq!(elapsed.unit, "s");
    let Some(metric::Data::Histogram(histogram)) = &elapsed.data else {
        return Err("expected duration histogram".into());
    };
    assert_eq!(
        histogram.aggregation_temporality,
        AggregationTemporality::Delta as i32
    );
    let [observation] = histogram.data_points.as_slice() else {
        return Err("expected one duration point".into());
    };
    assert_eq!(observation.attributes.len(), 0);
    assert_eq!(observation.count, 1);
    assert_eq!(observation.sum, Some(duration.as_secs_f64()));
    assert_eq!(observation.exemplars.len(), 0);
    Ok(())
}

fn attributes(values: &[KeyValue]) -> Vec<(&str, &str)> {
    values
        .iter()
        .map(|pair| {
            let value = match pair.value.as_ref().and_then(|value| value.value.as_ref()) {
                Some(any_value::Value::StringValue(value)) => value.as_str(),
                _ => "",
            };
            (pair.key.as_str(), value)
        })
        .collect()
}

fn sum(metric: &Metric) -> Result<&Sum, &'static str> {
    let Some(metric::Data::Sum(sum)) = &metric.data else {
        return Err("expected count sum");
    };
    assert!(sum.is_monotonic);
    assert_eq!(
        sum.aggregation_temporality,
        AggregationTemporality::Delta as i32
    );
    assert!(
        sum.data_points
            .iter()
            .all(|point| point.exemplars.is_empty())
    );
    Ok(sum)
}
