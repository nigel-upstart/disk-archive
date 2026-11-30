"""Run instrumented workspace tests and the real collector, sharing only build artifacts."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FLAGS = ["--all-features", "--locked"]


def artifacts(args: list[str], env: dict[str, str], members: set[str]) -> set[Path]:
    """Collect only current workspace executables from a successful Cargo invocation."""
    binaries = set()
    command = ["cargo", *args, *FLAGS, "--message-format=json-render-diagnostics"]
    with subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True) as child:
        for line in child.stdout:
            # Cargo emits JSON; libtest also writes its normal diagnostics to stdout.
            if not line.startswith('{"reason":'):
                print(line, end="", flush=True)
                continue
            message = json.loads(line)
            if (message["reason"] == "compiler-artifact" and message["package_id"] in members
                    and message["executable"] is not None):
                binaries.add(Path(message["executable"]))
        if status := child.wait():
            raise subprocess.CalledProcessError(status, command)
    if not binaries:
        raise ValueError("missing instrumented workspace executables")
    return binaries


def stage_binaries(binaries: set[Path], scratch: Path) -> None:
    # Cargo's shared build directory also holds uninstrumented and old builds.
    # Let llvm-cov discover objects only in the per-run report directory.
    directory = scratch / "debug/deps"
    directory.mkdir(parents=True, exist_ok=True)
    for binary in sorted(binaries):
        source = binary.resolve(strict=True)
        if not source.is_file():
            raise ValueError("invalid instrumented executable")
        if not binary.is_relative_to(scratch):
            (directory / binary.name).symlink_to(source)


def workspace_wrapper(build_directory: Path) -> Path:
    """Include the wrapper's bytes in the Cargo workspace fingerprint, not just its path."""
    source = (ROOT / "scripts/coverage-rustc.sh").read_bytes()
    wrapper = build_directory / "coverage-tools" / ("rustc-" + hashlib.sha256(source).hexdigest())
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    if wrapper.exists():
        if wrapper.read_bytes() != source:
            raise ValueError("coverage compiler wrapper changed unexpectedly")
    else:
        with tempfile.TemporaryDirectory(dir=wrapper.parent) as owned:
            staged = Path(owned) / "rustc"
            staged.write_bytes(source)
            staged.chmod(0o700)
            staged.replace(wrapper)
    return wrapper


def run(scratch: Path, metadata: dict, output: Path) -> None:
    env = {**os.environ,
           "CARGO_BUILD_BUILD_DIR": metadata["build_directory"],
           "CARGO_TARGET_DIR": str(scratch),
           "RUSTC_WORKSPACE_WRAPPER": str(workspace_wrapper(Path(metadata["build_directory"]))),
           "LLVM_PROFILE_FILE": str(scratch / "test-%p-%m.profraw")}
    members = set(metadata["workspace_members"])
    tests = artifacts(["test", "--workspace", "--tests"], env, members)
    built = artifacts(["build", "--workspace", "--bins"], env, members)
    collector, = (binary for binary in built if binary.name == "perf-pipeline")
    env["LLVM_PROFILE_FILE"] = str(scratch / "collector-%p-%m.profraw")
    subprocess.run([sys.executable, "-B", "bench/check.py", "--coverage-binary", str(collector)],
                   cwd=ROOT, env=env, check=True)
    if not any(scratch.glob("test-*.profraw")) or not any(scratch.glob("collector-*.profraw")):
        raise ValueError("fresh test and collector profiles required")
    stage_binaries(tests | built, scratch)
    env = {**os.environ, "CARGO_LLVM_COV_TARGET_DIR": str(scratch), "CARGO_LLVM_COV_BUILD_DIR": str(scratch)}
    report = scratch / "coverage.lcov"
    subprocess.run(["cargo", "llvm-cov", "report", "--fail-under-lines", "90",
                    "--ignore-filename-regex", "crates/archiver/src/main.rs", "--lcov", "--output-path", str(report)],
                   cwd=ROOT, env=env, check=True)
    collector_source = ("crates", "benchmarks", "collectors", "pipeline.rs")
    with report.open() as lines:
        if not any(Path(line[3:].rstrip()).parts[-4:] == collector_source
                   for line in lines if line.startswith("SF:")):
            raise ValueError("coverage report is missing the real collector")
    report.replace(output)


def main() -> None:
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"], cwd=ROOT))
    destination = ROOT / "target"
    destination.mkdir(exist_ok=True)
    (destination / "coverage.lcov").unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="coverage-", dir=destination) as owned:
        run(Path(owned), metadata, destination / "coverage.lcov")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"coverage failed: {error}")
