//! Failed initialization must not interfere with a host's Chrome subscriber.
#![cfg(feature = "profiling")]

use disk_archive_profiling::{ProfileError, Session};
use tracing_subscriber::layer::SubscriberExt as _;

#[test]
fn preinstalled_chrome_subscriber_keeps_its_thread_sender() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let original = directory.path().join("existing.json");
    let (layer, guard) = tracing_chrome::ChromeLayerBuilder::new()
        .file(&original)
        .build();
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer))?;
    tracing::info_span!("before_rejected_session").in_scope(|| ());
    assert!(matches!(
        Session::trace(&directory.path().join("rejected.json")),
        Err(ProfileError::AlreadyInitialized)
    ));
    tracing::info_span!("after_rejected_session").in_scope(|| ());
    drop(guard);
    let trace = std::fs::read_to_string(original)?;
    assert!(trace.contains("before_rejected_session"));
    assert!(trace.contains("after_rejected_session"));
    Ok(())
}
