//! Console opt-in build gate and loopback lifecycle smoke test.
#![cfg(feature = "console")]

#[cfg(not(tokio_unstable))]
#[test]
fn console_without_unstable_fails_before_runtime_or_listener() {
    assert!(matches!(
        disk_archive_profiling::console(),
        Err(disk_archive_profiling::ProfileError::TokioUnstableRequired)
    ));
}

#[cfg(tokio_unstable)]
#[test]
fn console_serves_only_loopback_and_stops_explicitly() -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        disk_archive_profiling::console(),
        Err(disk_archive_profiling::ProfileError::Output)
    ));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let session = {
        let _entered = runtime.enter();
        disk_archive_profiling::console()?
    };
    runtime.block_on(async {
        let addr = (std::net::Ipv4Addr::LOCALHOST, 6669);
        // Successful initialization means the actual port is listening already.
        drop(tokio::net::TcpStream::connect(addr).await?);
        let task = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        });
        let observation = disk_archive_profiling::observe_console().await;
        task.await?;
        // Always finish the real server, including when numeric observation failed.
        let finished = session.finish().await;
        let observation = observation?;
        assert!(observation.tasks > 0);
        assert!(observation.polls > 0);
        finished?;
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
