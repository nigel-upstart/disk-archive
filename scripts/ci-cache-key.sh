#!/usr/bin/env bash
# Hash only public compiler/native inputs; never dump environment or credentials.
set -euo pipefail
mode=${1:?workspace, fuzz or perf required}
# Check shares native/dependency builds and omits dependency DWARF. Avoid the
# minute-long SDK deletion when enough disk is already free. Keep the older
# conservative policy for the separate nightly/ASan tree; failed probes reclaim.
# Only these fixed SDKs on hosted Linux may be reclaimed, not repo artifacts.
required_gib=16
[[ $mode != workspace ]] || required_gib=12
if [[ ${GITHUB_ACTIONS-} == true && ${RUNNER_ENVIRONMENT-} == github-hosted && ${RUNNER_OS-} == Linux ]]; then
	if [[ $mode == fuzz ]] || ! df -Pk . | awk -v minimum="$required_gib" 'NR == 2 && $4 >= minimum * 1024 * 1024 {ok = 1} END {exit !ok}'; then
		sudo -n rm -rf -- /usr/local/lib/android /usr/share/dotnet /usr/local/.ghcup
	fi
fi
case $mode in
workspace | perf)
	compiler=(rustc)
	lock=Cargo.lock
	;;
fuzz)
	compiler=(rustc +nightly-2026-10-20)
	lock=fuzz/Cargo.lock
	;;
*) exit 2 ;;
esac
portable=0
if [[ $mode == workspace ]] && python3 scripts/ci-cache-native.py --portable-workspace; then
	portable=1
fi
digest=$(
	{
		"${compiler[@]}" -vV
		cargo --version
		cc --version
		c++ --version
		cmake --version
		if ((portable)); then
			# Vectorscan 0.1.4's audited recipe disables CPU-native/SIMD specialization.
			# Cargo/Rust use the target baseline; keep perf and nightly host-specific.
			printf 'portable-workspace-v1\n'
		else
			LC_ALL=C lscpu | awk -F: '/^(Architecture|Vendor ID|Model name|Flags):/ {gsub(/[[:space:]]+/, " ", $2); print $1 ":" $2}'
		fi
		printf '%s\n' "${RUSTFLAGS-}" "${CARGO_ENCODED_RUSTFLAGS-}" "${CFLAGS-}" "${CXXFLAGS-}" "${VECTORSCAN_OFFLINE-}"
		printf '%s\n' "${CARGO_INCREMENTAL-}" "${CARGO_PROFILE_DEV_DEBUG-}" "${CARGO_PROFILE_TEST_DEBUG-}" "${CARGO_PROFILE_DEV_STRIP-}"
		printf '%s\n' "${CC-}" "${CXX-}" "${CMAKE_TOOLCHAIN_FILE-}" "${HYPERSCAN_ROOT-}" "${VECTORSCAN_BUILD_FROM_SOURCE-}"
	} | sha256sum | cut -d ' ' -f 1
)
printf 'digest=%s\n' "$digest" >>"${GITHUB_OUTPUT:?GitHub output file required}"
native=$(python3 scripts/ci-cache-native.py "$lock")
printf 'native=%s\n' "$native" >>"$GITHUB_OUTPUT"
