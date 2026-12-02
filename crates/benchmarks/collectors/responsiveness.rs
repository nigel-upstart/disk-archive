//! Record-only issue #3 telemetry: exact per-poll runtime-worker poll duration and Tokio
//! schedule latency, plus byte peaks under a deliberately slow loopback S3 mock.
//!
//! Compiled only with the `responsiveness` feature AND `--cfg tokio_unstable`. The hooks
//! run synchronously on the worker thread around every task poll (Tokio 1.54.1
//! `multi_thread/worker.rs`), never for blocking-pool jobs, and write only fixed atomic
//! counters: there is no buffer, so no sample can be dropped silently. The synthetic
//! mock and proxy run on a separate runtime so their polls are not attributed to the
//! archiver. Values are numeric only; no task names, locations, paths or payloads.

use std::{
    cell::Cell,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::Serialize;

/// Inclusive upper bucket bounds in microseconds; the final bucket counts larger values.
/// Pre-registered thresholds in `bench/responsiveness.toml` are exact bucket bounds.
const BOUNDS_US: [u64; 14] = [
    10, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000,
];
const BUCKETS: usize = BOUNDS_US.len() + 1;

#[derive(Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS],
    max_ns: AtomicU64,
}

impl Histogram {
    fn record(&self, value: Duration, dropped: &AtomicU64) {
        let nanos = u64::try_from(value.as_nanos()).unwrap_or(u64::MAX);
        let index = BOUNDS_US
            .iter()
            .position(|bound| nanos <= bound.saturating_mul(1_000))
            .unwrap_or(BOUNDS_US.len());
        match self.buckets.get(index) {
            Some(bucket) => {
                bucket.fetch_add(1, Ordering::Relaxed);
                self.max_ns.fetch_max(nanos, Ordering::Relaxed);
            }
            None => {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> HistogramReceipt {
        HistogramReceipt {
            buckets: self
                .buckets
                .iter()
                .map(|b| b.load(Ordering::SeqCst))
                .collect(),
            max_us: Duration::from_nanos(self.max_ns.load(Ordering::SeqCst)).as_secs_f64() * 1e6,
        }
    }
}

thread_local! {
    // (poll start, whether the probe was armed when this poll began)
    static START: Cell<Option<(Instant, bool)>> = const { Cell::new(None) };
}

/// High bit of `Probe::window`: set while the measurement window is open.
const ARMED: u64 = 1 << 63;

#[derive(Default)]
struct Probe {
    /// `ARMED` flag plus the count of polls registered while armed. Observing the flag and
    /// registering a poll is one atomic step, so once `disarm` clears the flag the count
    /// is final and no callback can register an armed poll afterwards.
    window: AtomicU64,
    /// Published only after a sample's histogram updates, so it marks readable samples.
    completed: AtomicU64,
    all_polls: AtomicU64,
    unbalanced: AtomicU64,
    missing_schedule_latency: AtomicU64,
    dropped: AtomicU64,
    poll: Histogram,
    schedule: Histogram,
}

impl Probe {
    fn before(&self) {
        self.all_polls.fetch_add(1, Ordering::Relaxed);
        let armed = self
            .window
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
                (state & ARMED != 0).then(|| state + 1)
            })
            .is_ok();
        let start = Instant::now();
        let replaced = START.try_with(|slot| slot.replace(Some((start, armed))));
        match replaced {
            Ok(None) => {}
            Ok(Some(_)) => {
                self.unbalanced.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn after(&self, latency: Option<Duration>) {
        let end = Instant::now();
        match START.try_with(Cell::take) {
            Ok(Some((start, true))) => {
                self.poll
                    .record(end.saturating_duration_since(start), &self.dropped);
                match latency {
                    Some(latency) => self.schedule.record(latency, &self.dropped),
                    None => {
                        self.missing_schedule_latency
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                self.completed.fetch_add(1, Ordering::SeqCst);
            }
            Ok(Some((_, false))) => {}
            Ok(None) => {
                self.unbalanced.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Serialize)]
pub(crate) struct HistogramReceipt {
    buckets: Vec<u64>,
    max_us: f64,
}

#[derive(Serialize)]
pub(crate) struct Responsiveness {
    bounds_us: Vec<u64>,
    window_seconds: f64,
    /// Polls that began while armed and completed (the measured population).
    polls: u64,
    begun: u64,
    unbalanced: u64,
    missing_schedule_latency: u64,
    dropped: u64,
    /// Every hook-observed worker poll on this runtime, armed or not, at window close.
    hook_polls_total: u64,
    /// Tokio's own `worker_poll_count` sum at window close; flushed lazily, so it may lag
    /// but must never exceed the synchronous hook count.
    runtime_worker_poll_count: u64,
    poll_duration: HistogramReceipt,
    schedule_delay: HistogramReceipt,
}

#[derive(Serialize)]
pub(crate) struct Memory {
    spool_disk_budget_bytes: u64,
    peak_reserved_spool_bytes: u64,
    store_in_flight_budget_bytes: u64,
    peak_temp_bytes: u64,
    peak_live_items: usize,
    live_items_bound: usize,
    peak_active_stages: usize,
}

#[derive(Serialize)]
pub(crate) struct Receipt {
    mock_delay_ms: u64,
    runtime_worker_threads: usize,
    memory: Memory,
    responsiveness: Responsiveness,
}

/// Byte peaks observed by the collector after the pipeline drained.
pub(crate) struct Observed {
    pub(crate) spool_disk_budget_bytes: u64,
    pub(crate) peak_reserved_spool_bytes: u64,
    pub(crate) store_in_flight_budget_bytes: u64,
    pub(crate) peak_temp_bytes: u64,
    pub(crate) peak_live_items: usize,
    pub(crate) live_items_bound: usize,
    pub(crate) peak_active_stages: usize,
}

/// Owns the instrumented runtime's probe and the separate mock runtime.
pub(crate) struct Session {
    probe: Arc<Probe>,
    side: tokio::runtime::Runtime,
    delay: Duration,
    workers: usize,
    window: Mutex<(Option<Instant>, Duration)>,
}

impl Session {
    /// Install hooks on the measured runtime builder and create the mock runtime.
    pub(crate) fn new(
        builder: &mut tokio::runtime::Builder,
        delay: Duration,
        workers: usize,
    ) -> Result<Self, ()> {
        let probe = Arc::new(Probe::default());
        let before = probe.clone();
        let after = probe.clone();
        builder
            .track_task_schedule_latency()
            .on_before_task_poll(move |_| before.before())
            .on_after_task_poll(move |meta| after.after(meta.schedule_latency()));
        let side = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| ())?;
        Ok(Self {
            probe,
            side,
            delay,
            workers,
            window: Mutex::new((None, Duration::ZERO)),
        })
    }

    pub(crate) fn delay(&self) -> Duration {
        self.delay
    }

    /// Run synthetic mock/proxy work on the separate, uninstrumented runtime.
    pub(crate) async fn side<F>(&self, future: F) -> Result<F::Output, ()>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.side.spawn(future).await.map_err(|_| ())
    }

    pub(crate) fn arm(&self) -> Result<(), ()> {
        self.window.lock().map_err(|_| ())?.0 = Some(Instant::now());
        self.probe.window.fetch_or(ARMED, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn disarm(&self) -> Result<(), ()> {
        self.probe.window.fetch_and(!ARMED, Ordering::SeqCst);
        let mut window = self.window.lock().map_err(|_| ())?;
        let start = window.0.take().ok_or(())?;
        window.1 = start.elapsed();
        Ok(())
    }

    /// Close the window: armed polls still running finish before the runtime is dropped,
    /// so this waits (bounded) until every armed poll has a completion.
    pub(crate) async fn receipt(&self, observed: Observed) -> Result<Receipt, ()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let begun = self.probe.window.load(Ordering::SeqCst);
        if begun & ARMED != 0 {
            return Err(());
        }
        while self.probe.completed.load(Ordering::SeqCst) < begun {
            if Instant::now() > deadline {
                return Err(());
            }
            tokio::task::yield_now().await;
        }
        let metrics = tokio::runtime::Handle::current().metrics();
        let runtime_worker_poll_count = (0..metrics.num_workers())
            .map(|worker| metrics.worker_poll_count(worker))
            .try_fold(0_u64, u64::checked_add)
            .ok_or(())?;
        let probe = &self.probe;
        Ok(Receipt {
            mock_delay_ms: u64::try_from(self.delay.as_millis()).map_err(|_| ())?,
            runtime_worker_threads: self.workers,
            memory: Memory {
                spool_disk_budget_bytes: observed.spool_disk_budget_bytes,
                peak_reserved_spool_bytes: observed.peak_reserved_spool_bytes,
                store_in_flight_budget_bytes: observed.store_in_flight_budget_bytes,
                peak_temp_bytes: observed.peak_temp_bytes,
                peak_live_items: observed.peak_live_items,
                live_items_bound: observed.live_items_bound,
                peak_active_stages: observed.peak_active_stages,
            },
            responsiveness: Responsiveness {
                bounds_us: BOUNDS_US.to_vec(),
                window_seconds: self.window.lock().map_err(|_| ())?.1.as_secs_f64(),
                polls: probe.completed.load(Ordering::SeqCst),
                begun,
                unbalanced: probe.unbalanced.load(Ordering::SeqCst),
                missing_schedule_latency: probe.missing_schedule_latency.load(Ordering::SeqCst),
                dropped: probe.dropped.load(Ordering::SeqCst),
                hook_polls_total: probe.all_polls.load(Ordering::SeqCst),
                runtime_worker_poll_count,
                poll_duration: probe.poll.snapshot(),
                schedule_delay: probe.schedule.snapshot(),
            },
        })
    }
}
