#!/usr/bin/env bash
# Cargo hashes RUSTC_WORKSPACE_WRAPPER into workspace artifact names. Keep
# instrumented code separate without rebuilding third-party Rust/native code.
set -euo pipefail
exec "$@" -C instrument-coverage --cfg=coverage
