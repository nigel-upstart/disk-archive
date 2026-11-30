"""Synthetic controls for artifact reuse and fresh-only coverage reports."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("coverage_gate", ROOT / "scripts/coverage.py")
coverage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coverage)


class CoverageTests(unittest.TestCase):
    def test_shared_dependencies_but_distinct_instrumented_workspace_objects(self):
        with tempfile.TemporaryDirectory() as owned:
            root = Path(owned)
            shutil.copy(ROOT / "rust-toolchain.toml", root)
            (root / "src").mkdir()
            (root / "dependency/src").mkdir(parents=True)
            (root / "Cargo.toml").write_text('[package]\nname="coverage-control"\nversion="0.1.0"\nedition="2024"\n'
                '[workspace]\nexclude=["dependency"]\n[dependencies]\ncoverage-dependency={path="dependency"}\n')
            (root / "dependency/Cargo.toml").write_text('[package]\nname="coverage-dependency"\nversion="0.1.0"\nedition="2024"\n')
            (root / "dependency/src/lib.rs").write_text('pub fn value() -> u64 { 42 }\n')
            (root / "src/lib.rs").write_text('pub fn value() -> u64 { coverage_dependency::value() }\n'
                '#[test]\nfn correct() { assert_eq!(value(), 42); }\n')
            env = {**os.environ, "CARGO_TARGET_DIR": str(root / "build"), "CARGO_BUILD_BUILD_DIR": str(root / "build")}
            for name in ("RUSTC_WORKSPACE_WRAPPER", "LLVM_PROFILE_FILE", "RUSTC_WRAPPER"):
                env.pop(name, None)
            subprocess.run(["cargo", "test", "--no-run", "--offline"], cwd=root, env=env, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            dependency, = (root / "build/debug/deps").glob("libcoverage_dependency-*.rlib")
            before = dependency.stat().st_mtime_ns
            ordinary = {path for path in (root / "build/debug/deps").glob("coverage_control-*")
                        if path.is_file() and os.access(path, os.X_OK)}
            self.assertTrue(ordinary)
            metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--offline", "--format-version", "1"], cwd=root, env=env))
            scratch = root / "report"
            scratch.mkdir()
            env.update(CARGO_TARGET_DIR=str(scratch), RUSTC_WORKSPACE_WRAPPER=str(coverage.workspace_wrapper(root / "build")),
                       LLVM_PROFILE_FILE=str(scratch / "test-%p-%m.profraw"))
            with patch.object(coverage, "ROOT", root):
                binaries = coverage.artifacts(["test", "--workspace", "--tests"], env, set(metadata["workspace_members"]))
            self.assertEqual(dependency.stat().st_mtime_ns, before)
            self.assertEqual(len(list((root / "build/debug/deps").glob("libcoverage_dependency-*.rlib"))), 1)
            self.assertTrue(binaries.isdisjoint(ordinary))
            coverage.stage_binaries(binaries, scratch)
            self.assertEqual(len(list((scratch / "debug/deps").iterdir())), len(binaries))
            # An old executable/profile must not contaminate the per-run report.
            (root / "build/stale.profraw").write_bytes(b"not a profile")
            report = scratch / "coverage.lcov"
            subprocess.run(["cargo", "llvm-cov", "report", "--fail-under-lines", "100", "--lcov", "--output-path", str(report)],
                           cwd=root, env={**env, "CARGO_LLVM_COV_TARGET_DIR": str(scratch), "CARGO_LLVM_COV_BUILD_DIR": str(scratch)},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            self.assertIn("SF:", report.read_text())
            self.assertTrue(list(scratch.glob("test-*.profraw")))
            # Test failure is still fatal, even if Cargo emitted valid artifacts.
            (root / "src/lib.rs").write_text('#[test]\nfn wrong() { assert!(false); }\n')
            with patch.object(coverage, "ROOT", root), self.assertRaises(subprocess.CalledProcessError):
                coverage.artifacts(["test", "--workspace", "--tests"], env, set(metadata["workspace_members"]))

    def test_empty_artifact_inventory_is_not_coverage(self):
        process = subprocess.Popen(["printf", '%s\n', '{"reason":"build-finished","success":true}'],
                                   stdout=subprocess.PIPE, text=True)
        with process, patch.object(coverage.subprocess, "Popen", return_value=process), self.assertRaises(ValueError):
            coverage.artifacts(["test"], {}, {"workspace"})

    def test_wrapper_content_changes_its_workspace_fingerprint(self):
        with tempfile.TemporaryDirectory() as owned:
            root = Path(owned)
            (root / "scripts").mkdir()
            script = root / "scripts/coverage-rustc.sh"
            script.write_text("#!/bin/sh\nexec true\n")
            with patch.object(coverage, "ROOT", root):
                first = coverage.workspace_wrapper(root / "build")
                self.assertEqual(first, coverage.workspace_wrapper(root / "build"))
                script.write_text("#!/bin/sh\nexec false\n")
                second = coverage.workspace_wrapper(root / "build")
                self.assertNotEqual(first, second)
                self.assertEqual(second.read_text(), script.read_text())
                second.write_text("unexpected tampering")
                with self.assertRaises(ValueError):
                    coverage.workspace_wrapper(root / "build")

    def test_no_fresh_profiles_cannot_reuse_a_stale_pass(self):
        with tempfile.TemporaryDirectory() as owned:
            root = Path(owned)
            scratch = root / "report"
            scratch.mkdir()
            (root / "old.profraw").write_bytes(b"stale")
            metadata = {"build_directory": str(root / "build"), "workspace_members": ["own"]}
            with patch.object(coverage, "artifacts", side_effect=[{root / "test"}, {root / "perf-pipeline"}]), \
                    patch.object(coverage.subprocess, "run") as run, self.assertRaisesRegex(ValueError, "fresh"):
                coverage.run(scratch, metadata, root / "coverage.lcov")
            self.assertEqual(run.call_count, 1)  # No report after missing fresh profiles.

    def test_staging_rejects_missing_binary(self):
        with tempfile.TemporaryDirectory() as owned:
            root = Path(owned)
            with self.assertRaises(FileNotFoundError):
                coverage.stage_binaries({root / "missing"}, root / "report")


if __name__ == "__main__":
    unittest.main()
