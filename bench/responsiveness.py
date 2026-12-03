"""Issue #3 record-only check: byte budgets and runtime-worker stalls under a slow mock.

Builds perf-pipeline with the `responsiveness` feature and `--cfg tokio_unstable` into a
separate target directory (the perf-gate binary and its cache are untouched), runs the
seeded corpus against a deliberately slow loopback S3 mock, and evaluates the receipt
against the limits pre-registered in bench/responsiveness.toml. Never reads
bench/baseline, never writes a baseline and is not part of bench/gate.py.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import tomllib

from corpus import write as write_corpus
from observe import observe

ROOT = Path(__file__).resolve().parents[1]
LIMITS = ROOT / "bench/responsiveness.toml"
TARGET_DIR = ROOT / "target/responsiveness"


def over(histogram: dict, bounds: list[int], threshold_us: int) -> int:
    """Exact count of samples strictly greater than a pre-registered bucket bound."""
    if threshold_us not in bounds:
        raise ValueError("threshold must be an exact histogram bound")
    return sum(histogram["buckets"][bounds.index(threshold_us) + 1:])


def evaluate(receipt: dict, limits: dict) -> list[dict]:
    """Return every check; a run passes only when all are ok."""
    workload, memory, stall = limits["workload"], limits["memory"], limits["responsiveness"]
    telemetry = receipt["responsiveness"]
    bytes_, timing = telemetry["memory"], telemetry["responsiveness"]
    bounds = timing["bounds_us"]
    polls = timing["polls"]
    checks: list[dict] = []

    def check(name: str, observed: object, limit: object, ok: bool) -> None:
        checks.append({"name": name, "observed": observed, "limit": limit, "ok": bool(ok)})

    check("mock_delay_ms", telemetry["mock_delay_ms"], workload["mock_delay_ms"],
          telemetry["mock_delay_ms"] == workload["mock_delay_ms"])
    check("runtime_worker_threads", telemetry["runtime_worker_threads"], workload["runtime_worker_threads"],
          telemetry["runtime_worker_threads"] == workload["runtime_worker_threads"])
    check("spool_disk_budget_bytes", bytes_["spool_disk_budget_bytes"], memory["spool_disk_budget_bytes"],
          bytes_["spool_disk_budget_bytes"] == memory["spool_disk_budget_bytes"])
    check("store_in_flight_budget_bytes", bytes_["store_in_flight_budget_bytes"], memory["store_in_flight_bytes"],
          bytes_["store_in_flight_budget_bytes"] == memory["store_in_flight_bytes"])
    check("peak_reserved_spool_bytes", bytes_["peak_reserved_spool_bytes"], memory["spool_disk_budget_bytes"],
          0 < bytes_["peak_reserved_spool_bytes"] <= memory["spool_disk_budget_bytes"])
    check("peak_temp_bytes", bytes_["peak_temp_bytes"], memory["temp_bytes_budget"],
          0 < bytes_["peak_temp_bytes"] <= memory["temp_bytes_budget"])
    bound = 4 * (workload["pipeline_workers"] + workload["queue_capacity"]) + 1
    check("live_items_bound", bytes_["live_items_bound"], bound, bytes_["live_items_bound"] == bound)
    full = bytes_["peak_live_items"] == bound
    check("queues_full (peak_live_items)", bytes_["peak_live_items"], bound,
          full if memory["require_full_queues"] else bytes_["peak_live_items"] <= bound)

    for name in ("poll_duration", "schedule_delay"):
        check(f"{name}_histogram_complete", sum(timing[name]["buckets"]), polls,
              sum(timing[name]["buckets"]) == polls)
    check("telemetry_polls_balanced", timing["begun"], polls, polls > 0 and timing["begun"] == polls)
    dropped = timing["dropped"] + timing["unbalanced"] + timing["missing_schedule_latency"]
    check("telemetry_dropped", dropped, limits["telemetry"]["max_dropped"], dropped <= limits["telemetry"]["max_dropped"])
    check("hook_polls_cover_runtime_poll_count", timing["hook_polls_total"], timing["runtime_worker_poll_count"],
          timing["hook_polls_total"] >= timing["runtime_worker_poll_count"] > 0)

    max_poll_ms = timing["poll_duration"]["max_us"] / 1000
    check("max_poll_ms", round(max_poll_ms, 3), stall["max_poll_ms"], max_poll_ms <= stall["max_poll_ms"])
    fraction = over(timing["poll_duration"], bounds, 1_000) / polls if polls else 1.0
    check("poll_over_1ms_fraction", fraction, stall["poll_over_1ms_max_fraction"],
          fraction <= stall["poll_over_1ms_max_fraction"])
    max_delay_ms = timing["schedule_delay"]["max_us"] / 1000
    check("max_schedule_delay_ms", round(max_delay_ms, 3), stall["max_schedule_delay_ms"],
          max_delay_ms <= stall["max_schedule_delay_ms"])
    fraction = over(timing["schedule_delay"], bounds, 5_000) / polls if polls else 1.0
    check("schedule_delay_over_5ms_fraction", fraction, stall["schedule_delay_over_5ms_max_fraction"],
          fraction <= stall["schedule_delay_over_5ms_max_fraction"])
    return checks


def build() -> Path:
    environment = dict(os.environ)
    # Cargo ignores RUSTFLAGS when CARGO_ENCODED_RUSTFLAGS is set; extend whichever applies.
    if "CARGO_ENCODED_RUSTFLAGS" in environment:
        encoded = environment["CARGO_ENCODED_RUSTFLAGS"]
        environment["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([*(encoded.split("\x1f") if encoded else []), "--cfg", "tokio_unstable"])
    else:
        environment["RUSTFLAGS"] = (environment.get("RUSTFLAGS", "") + " --cfg tokio_unstable").strip()
    environment["CARGO_TARGET_DIR"] = str(TARGET_DIR)
    command = ["cargo", "build", "--release", "-p", "disk-archive-benchmarks", "--features", "responsiveness",
               "--bin", "perf-pipeline", "--locked", "--message-format=json-render-diagnostics"]
    result = subprocess.run(command, cwd=ROOT, env=environment, check=True, capture_output=True, text=True)
    paths = [message["executable"] for message in map(json.loads, result.stdout.splitlines())
             if message.get("reason") == "compiler-artifact" and message.get("executable")
             and message["target"]["name"] == "perf-pipeline"]
    if len(paths) != 1:
        raise ValueError("expected exactly one instrumented perf-pipeline executable")
    return Path(paths[0])


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def runner() -> dict:
    model = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                  if line.startswith("model name")), "unknown")
    return {"platform": platform.platform(), "cpus": os.cpu_count(), "cpu_model": model,
            "github_actions": os.environ.get("GITHUB_ACTIONS") == "true"}


def run(output: Path, samples: int) -> int:
    if sys.platform != "linux":
        raise ValueError("responsiveness collection requires Linux")
    if output.exists():
        raise ValueError("fresh output path required")
    limits = tomllib.loads(LIMITS.read_text())
    binary = build()
    delay = str(limits["workload"]["mock_delay_ms"])
    results = []
    with tempfile.TemporaryDirectory(prefix="disk-archive-responsiveness-") as owned:
        temporary = Path(owned)
        corpus = temporary / "corpus"
        write_corpus(corpus)
        for index in range(samples):
            receipt_path = temporary / f"receipt-{index:02}.json"
            command = [str(binary), "--corpus", str(corpus), "--output", str(receipt_path),
                       "--mock-delay-ms", delay]
            resources = observe(command, timeout=600)
            receipt = json.loads(receipt_path.read_text())
            checks = evaluate(receipt, limits)
            results.append({"sample": index, "checks": checks, "receipt": receipt["responsiveness"],
                            "process": {"wall_seconds": resources["wall"], "peak_rss_bytes": resources["peak_rss_bytes"],
                                        "cpu_total_seconds": resources["cpu_total"]},
                            "complete": receipt["complete"], "verified_archives": receipt["advisory"]["verified_archives"]})
    passed = all(check["ok"] for result in results for check in result["checks"])
    evidence = {
        "schema": 1,
        "record_only": True,
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
        "limits_commit": git("log", "-1", "--format=%H", "--", "bench/responsiveness.toml"),
        "limits": limits,
        "runner": runner(),
        "samples": results,
        "passed": passed,
    }
    with output.open("x") as handle:
        handle.write(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    for result in results:
        failed = [check["name"] for check in result["checks"] if not check["ok"]]
        print(f"sample {result['sample']}: {'pass' if not failed else 'FAIL ' + ', '.join(failed)}")
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=None)
    args = parser.parse_args()
    samples = args.samples if args.samples is not None else tomllib.loads(LIMITS.read_text())["workload"]["samples"]
    if not 1 <= samples <= 20:
        raise ValueError("sample count out of range")
    return run(args.output, samples)


if __name__ == "__main__":
    sys.exit(main())
