mod observation;
pub use observation::{ConsoleObservation, observe_console};

use std::future::pending;
use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;

use super::ProfileError;
use tokio_stream::wrappers::TcpListenerStream;
use tracing::instrument::WithSubscriber as _;
use tracing_subscriber::{Layer as _, layer::SubscriberExt as _};

/// Loopback-only console server. Dropping the guard aborts both supervised futures.
pub struct ConsoleSession {
    task: Option<tokio::task::JoinHandle<Result<(), ProfileError>>>,
}

impl ConsoleSession {
    /// Stop serving and report a prior server or aggregator failure.
    ///
    /// # Errors
    /// Returns a static error if the server failed before shutdown.
    pub async fn finish(mut self) -> Result<(), ProfileError> {
        let task = self.task.take().ok_or(ProfileError::Output)?;
        if !task.is_finished() {
            task.abort();
        }
        match task.await {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Ok(()),
            Err(_) => Err(ProfileError::Output),
        }
    }
}

impl Drop for ConsoleSession {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Start explicitly from a blocking context inside a Tokio runtime with both I/O
/// and time enabled, after dry-run. Ignores environment filters and admits only
/// Tokio runtime telemetry.
///
/// # Panics
/// A Tokio runtime without an I/O driver panics during startup. Without a time
/// driver, the spawned server or aggregator can fail and `finish` reports it.
///
/// # Errors
/// Fails without `--cfg tokio_unstable`, an available loopback port or a runtime,
/// or when a subscriber is already installed.
pub fn console() -> Result<ConsoleSession, ProfileError> {
    if !cfg!(tokio_unstable) {
        return Err(ProfileError::TokioUnstableRequired);
    }
    let handle = tokio::runtime::Handle::try_current().map_err(|_| ProfileError::Output)?;
    // Bind the actual listener before declaring initialization successful. Keep it
    // open through serving so there is no probe/rebind race before destructive work.
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 6669)).map_err(|_| ProfileError::Output)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| ProfileError::Output)?;
    let listener = tokio::net::TcpListener::from_std(listener).map_err(|_| ProfileError::Output)?;
    let (layer, server) = console_subscriber::ConsoleLayer::builder()
        .event_buffer_capacity(4096)
        .client_buffer_capacity(256)
        .retention(Duration::from_secs(30))
        .build();
    let layer = layer.with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
        // Exact targets audited against pinned Tokio 1.54.1. No namespace prefix
        // subscription: unrelated SDK/app targets and future targets stay excluded.
        matches!(
            metadata.target(),
            "tokio::task"
                | "tokio::task::blocking"
                | "tokio::task::waker"
                | "tokio::util::trace"
                | "tokio::sync::batch_semaphore"
                | "tokio::sync::oneshot"
                | "tokio::sync::barrier"
                | "tokio::sync::mutex"
                | "tokio::sync::rwlock"
                | "tokio::time::sleep"
                | "tokio::time::interval"
                | "runtime::resource::state_update"
                | "runtime::resource::async_op::state_update"
                | "runtime::resource::poll_op"
        )
    }));
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer))
        .map_err(|_| ProfileError::AlreadyInitialized)?;
    let parts = server.into_parts();
    // Register a no-op dispatcher explicitly. The unregistered Dispatch::none()
    // can leave Tokio's shared spawn callsite disabled after the first quiet spawn.
    let quiet = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let supervisor = async move {
        // Own the listener and aggregator futures together. Server::serve would
        // spawn them internally and detach both when the wrapper is cancelled.
        let serve = tonic::transport::Server::builder()
            .max_connection_age(Duration::from_secs(30))
            .max_connection_age_grace(Duration::from_secs(1))
            .add_service(parts.instrument_server)
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), pending());
        tokio::select! {
            result = Box::pin(serve) => result.map_err(|_| ProfileError::Output),
            () = Box::pin(parts.aggregator.run()) => Err(ProfileError::Output),
        }
    };
    // Suppress the supervisor spawn and polls, as well as transport task spawns
    // performed inside those polls, without changing the application's dispatcher.
    let task = tracing::dispatcher::with_default(&quiet, || {
        handle.spawn(supervisor.with_subscriber(quiet.clone()))
    });
    Ok(ConsoleSession { task: Some(task) })
}
