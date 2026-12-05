"""Synthetic receipt controls for the issue #3 evaluator; no measured evidence."""
import copy
from pathlib import Path
from unittest.mock import patch
import tomllib
import unittest

import responsiveness

LIMITS = tomllib.loads((Path(__file__).resolve().parent / "responsiveness.toml").read_text())
BOUNDS = [10, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000]


def histogram(counts: dict[int, int], max_us: float) -> dict:
    buckets = [0] * (len(BOUNDS) + 1)
    for index, count in counts.items():
        buckets[index] = count
    return {"buckets": buckets, "max_us": max_us}


def receipt() -> dict:
    return {"responsiveness": {
        "mock_delay_ms": 50,
        "runtime_worker_threads": 2,
        "memory": {
            "spool_disk_budget_bytes": 67_108_864, "peak_reserved_spool_bytes": 1_048_576,
            "store_in_flight_budget_bytes": 33_554_432, "peak_temp_bytes": 9_000_000,
            "peak_live_items": 17, "live_items_bound": 17, "peak_active_stages": 8,
        },
        "responsiveness": {
            "bounds_us": BOUNDS, "window_seconds": 3.0, "polls": 10_000, "begun": 10_000,
            "unbalanced": 0, "missing_schedule_latency": 0, "dropped": 0,
            "hook_polls_total": 10_500, "runtime_worker_poll_count": 10_400,
            "poll_duration": histogram({0: 9_995, 6: 5}, 2_000.0),
            "schedule_delay": histogram({0: 9_950, 8: 50}, 9_000.0),
        },
    }}


def failed(value: dict) -> set[str]:
    return {check["name"] for check in responsiveness.evaluate(value, LIMITS) if not check["ok"]}


class EvaluateTests(unittest.TestCase):
    def test_within_limits_passes(self):
        self.assertEqual(failed(receipt()), set())

    def test_each_limit_fails_closed(self):
        cases = {
            "max_poll_ms": lambda r: r["poll_duration"].update(max_us=25_001.0),
            "poll_over_1ms_fraction": lambda r: r["poll_duration"].update(buckets=histogram({0: 9_980, 6: 20}, 2_000.0)["buckets"]),
            "max_schedule_delay_ms": lambda r: r["schedule_delay"].update(max_us=100_001.0),
            "schedule_delay_over_5ms_fraction": lambda r: r["schedule_delay"].update(buckets=histogram({0: 9_800, 8: 200}, 9_000.0)["buckets"]),
            "telemetry_dropped": lambda r: r.update(dropped=1),
            "telemetry_polls_balanced": lambda r: r.update(begun=10_001),
            "hook_polls_cover_runtime_poll_count": lambda r: r.update(runtime_worker_poll_count=10_501),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name):
                value = copy.deepcopy(receipt())
                mutate(value["responsiveness"]["responsiveness"])
                self.assertIn(name, failed(value))

    def test_byte_peaks_and_full_queues_are_required(self):
        for field, amount, name in (
            ("peak_reserved_spool_bytes", 67_108_865, "peak_reserved_spool_bytes"),
            ("peak_temp_bytes", 100_663_297, "peak_temp_bytes"),
            ("peak_live_items", 16, "queues_full (peak_live_items)"),
        ):
            with self.subTest(field=field):
                value = copy.deepcopy(receipt())
                value["responsiveness"]["memory"][field] = amount
                self.assertIn(name, failed(value))

    def test_incomplete_histogram_is_rejected(self):
        value = copy.deepcopy(receipt())
        value["responsiveness"]["responsiveness"]["poll_duration"]["buckets"][0] -= 1
        self.assertIn("poll_duration_histogram_complete", failed(value))

    def test_thresholds_must_be_exact_bounds(self):
        with self.assertRaises(ValueError):
            responsiveness.over(histogram({}, 0.0), BOUNDS, 1_234)


class CliTests(unittest.TestCase):
    def test_explicit_zero_samples_is_rejected_before_collection(self):
        with patch.object(responsiveness.sys, "argv", ["responsiveness", "--output", "unused.json", "--samples", "0"]):
            with patch.object(responsiveness, "run") as collect:
                with self.assertRaisesRegex(ValueError, "sample count out of range"):
                    responsiveness.main()
                collect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
