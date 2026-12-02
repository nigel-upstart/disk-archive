"""Issue #52 controls: the production policy against the committed, inactive candidate.

The candidate is one sanitized hosted report (docs/perf-baseline-review.md). Each test
seeds a change into a copy and runs the production gate as a public, enforcing check.
These are threshold controls, not hosted noise evidence.
"""
import copy
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

import gate

BENCH = Path(__file__).resolve().parent
POLICY = BENCH / "policy.toml"
CANDIDATE = BENCH / "candidates" / "run-46541408370.json"
EVENTS = ("I1mr", "D1mr", "D1mw", "ILmr", "DLmr", "DLmw")
STABLE = ("redaction", "gzip_sha256")
GUARDRAILS = ("wall", "cpu_total", "peak_rss_bytes")


def scaled(values, factor):
    return [value * factor for value in values]


class CalibrationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.baseline_data = json.loads(CANDIDATE.read_text())
        self.policy = tomllib.loads(POLICY.read_text())
        self.advisory = {name for name, value in self.policy["metrics"].items() if value["kind"] == "advisory" or value.get("gate") == "advisory"}
        self.baseline = self.root / "baseline.json"
        self.baseline.write_text(json.dumps(self.baseline_data))
        self.count = 0

    def tearDown(self):
        self.temporary.cleanup()

    def current(self):
        return copy.deepcopy(self.baseline_data)

    def write(self, data):
        self.count += 1
        path = self.root / f"report-{self.count}.json"
        path.write_text(json.dumps(data))
        return path

    def evaluate(self, data, rerun=None, baseline=None):
        return gate.evaluate(self.write(data), POLICY, baseline=baseline or self.baseline, public=True,
                             rerun=self.write(rerun) if rerun is not None else None)

    def assertFails(self, data, metric, rerun=None):
        decision, status = self.evaluate(data, rerun)
        self.assertEqual(status, 1, metric)
        self.assertTrue(decision["fail"])
        self.assertEqual(decision["metrics"][metric]["status"], "fail", metric)
        self.assertTrue(decision["metrics"][metric]["gated"], metric)

    def assertPasses(self, data, rerun=None):
        decision, status = self.evaluate(data, rerun)
        self.assertEqual(status, 0)
        self.assertFalse(decision["fail"])
        return decision

    def counter(self, name):
        return self.baseline_data["samples"][name][0]

    def with_counter(self, name, value):
        data = self.current()
        data["samples"][name] = [value]
        return data

    def tolerance(self, name):
        return self.policy["metrics"][name]["tolerance"]

    def counter_limit(self, name):
        return math.floor(self.counter(name) * (1 + self.tolerance(name)))

    def test_unchanged_candidate_passes_and_baseline_is_never_written(self):
        original = self.baseline.read_bytes()
        decision = self.assertPasses(self.current())
        self.assertEqual(decision["mode"], "enforce")
        self.assertEqual(self.baseline.read_bytes(), original)

    def test_noisy_advisory_metrics_cannot_fail(self):
        data = self.current()
        self.assertTrue(self.advisory)
        for name in self.advisory:
            factor = 10 if name == "cpu_system" else 5 if "context" in name else 1.5
            data["samples"][name] = scaled(data["samples"][name], factor)
        decision = self.assertPasses(data)
        for name in self.advisory:
            self.assertEqual(decision["metrics"][name]["status"], "advisory-regressed", name)
            self.assertFalse(decision["metrics"][name]["gated"], name)

    def test_advisory_scanner_counters_never_request_a_refresh(self):
        data = self.current()
        data["fingerprint"]["rustc"] = "different"
        decision, status = self.evaluate(data)
        self.assertEqual(status, 1)
        self.assertIn("compiler-tools-cache-flags-or-profile-changed", decision["refresh_required"])
        for event in EVENTS:
            self.assertEqual(decision["metrics"][f"scanner.{event}"]["status"], "advisory-incompatible")
        self.assertEqual(decision["metrics"]["scanner.Ir"]["status"], "refresh-required-incompatible")

    def test_cross_cpu_time_and_memory_remain_advisory(self):
        data = self.current()
        data["fingerprint"]["cpu_model"] = "different CPU model"
        for name in GUARDRAILS:
            data["samples"][name] = scaled(data["samples"][name], 1 + 4 * self.tolerance(name))
        decision = self.assertPasses(data)
        for name in GUARDRAILS:
            self.assertEqual(decision["metrics"][name]["status"], "advisory-incompatible", name)
            self.assertFalse(decision["metrics"][name]["gated"], name)

    def test_same_cpu_guardrails_tolerate_noise_and_fail_confirmed_regressions(self):
        for name in GUARDRAILS:
            # Noise stays inside the policy tolerance; the regression is well beyond it.
            noise, regression = 1 + self.tolerance(name) / 2, 1 + 3 * self.tolerance(name)
            data = self.current()
            data["samples"][name] = scaled(data["samples"][name], noise)
            self.assertPasses(data)
            data["samples"][name] = scaled(self.baseline_data["samples"][name], regression)
            decision, status = self.evaluate(data)
            self.assertEqual((status, decision["rerun_metrics"]), (75, [name]))
            self.assertFails(data, name, rerun=data)
            self.assertPasses(data, rerun=self.current())

    def test_scanner_instruction_guardrail(self):
        limit = self.counter_limit("scanner.Ir")
        self.assertPasses(self.with_counter("scanner.Ir", limit))
        self.assertFails(self.with_counter("scanner.Ir", limit + 1), "scanner.Ir")

    def test_stable_kernel_counters_fail_just_above_threshold(self):
        for kernel in STABLE:
            for event in ("Ir",) + EVENTS:
                name = f"{kernel}.{event}"
                limit = self.counter_limit(name)
                self.assertPasses(self.with_counter(name, limit))
                self.assertFails(self.with_counter(name, limit + 1), name)

    def test_exact_invariant_mismatches_fail(self):
        data = self.current()
        data["exact"]["process_spawns"] = 1
        self.assertFails(data, "process_spawns")
        for delta in (1, -1):
            data = self.current()
            data["exact"]["bytes_uploaded"] += delta
            self.assertFails(data, "bytes_uploaded")
        self.assertEqual(sum(self.baseline_data["exact"]["requests"].values()), 184)
        for change in ("extra", "missing", "renamed"):
            data = self.current()
            requests = data["exact"]["requests"]
            slot = next(iter(requests))
            if change == "extra":
                requests[slot] += 1
            elif change == "missing":
                requests[slot] -= 1
            else:
                requests["single/archive-renamed"] = requests.pop(slot)
            self.assertFails(data, "requests")

    def test_peak_temp_envelope(self):
        recorded = self.baseline_data["exact"]["peak_temp_bytes"]
        ceiling = recorded + math.floor(recorded * self.policy["resources"]["peak_temp_bytes"]["tolerance"])
        data = self.current()
        data["exact"]["peak_temp_bytes"] = ceiling
        decision = self.assertPasses(data)
        self.assertEqual(decision["metrics"]["peak_temp_bytes"]["ceiling_source"], "recorded-peak-plus-policy-tolerance")
        data["exact"]["peak_temp_bytes"] = ceiling + 1
        self.assertFails(data, "peak_temp_bytes")

    def test_reviewed_ceiling_is_never_raised_by_policy(self):
        recorded = self.baseline_data["exact"]["peak_temp_bytes"]
        reviewed = copy.deepcopy(self.baseline_data)
        reviewed["resource_ceilings"] = {"peak_temp_bytes": recorded}
        self.baseline.write_text(json.dumps(reviewed))
        data = self.current()
        data["exact"]["peak_temp_bytes"] = recorded + 1
        self.assertFails(data, "peak_temp_bytes")

    def test_production_cli_exit_codes(self):
        regression = self.with_counter("gzip_sha256.Ir", self.counter_limit("gzip_sha256.Ir") + 1)
        noise = self.with_counter("scanner.D1mr", self.counter("scanner.D1mr") * 2)
        for data, expected in ((noise, 0), (regression, 1)):
            command = [sys.executable, "-B", str(BENCH / "gate.py"), "--public", "--current", str(self.write(data)), "--baseline", str(self.baseline), "--decision", str(self.root / f"decision-{expected}.json")]
            result = subprocess.run(command, capture_output=True, text=True, env={**os.environ, "GITHUB_ACTIONS": "false"})
            self.assertEqual(result.returncode, expected, result.stdout)


if __name__ == "__main__":
    unittest.main()
