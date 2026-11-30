#!/usr/bin/env bash
set -euo pipefail
case ${1:?gate required} in
fmt)
	# The virtual root defaults to all own workspace members, excluding audited vendor.
	cargo fmt --check
	cargo fmt --manifest-path fuzz/Cargo.toml --check
	taplo fmt --check
	shfmt -d scripts/*.sh
	;;
lint)
	cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
	ast-grep scan
	ast-grep test
	python3 scripts/policy.py workspace
	typos
	shellcheck scripts/*.sh
	actionlint
	zizmor --offline --no-progress .github/workflows
	;;
test)
	cargo nextest run --workspace --all-features --locked
	cargo test --workspace --doc --all-features --locked
	python3 -B -m unittest discover -s scripts/tests -v
	python3 -B crates/archiver/tests/run.py
	python3 -B crates/archiver/tests/run.py --profiling
	python3 scripts/profile-default.py
	python3 -B -m unittest discover -s bench -v
	python3 -B bench/check.py
	;;
coverage)
	cargo llvm-cov --workspace --all-features --locked --no-report
	# Exercise the actual collector under instrumentation rather than excluding it.
	python3 -B bench/check.py --coverage
	cargo llvm-cov report --fail-under-lines 90 --ignore-filename-regex 'crates/archiver/src/main.rs' --lcov --output-path target/coverage.lcov
	;;
supply-chain)
	python3 scripts/policy.py workspace
	python3 scripts/policy.py exceptions
	cargo deny check
	cargo deny --manifest-path fuzz/Cargo.toml check
	# Audit every own workspace package, not unchanged externally audited vendor internals.
	cargo machete crates
	;;
secrets)
	# Restore a partial commit's index ONLY for this repository's staged guards.
	# Never export it to tests, advisory fetches, dependency builds or SBOM tools.
	if [[ -n ${_DISK_ARCHIVE_HOOK_INDEX_FILE-} ]]; then
		export GIT_INDEX_FILE=$_DISK_ARCHIVE_HOOK_INDEX_FILE
	fi
	python3 scripts/policy.py staged
	gitleaks git --staged --redact --no-banner
	;;
ci-secrets)
	python3 scripts/policy.py tracked
	gitleaks git --log-opts=HEAD --redact --no-banner
	;;
parity)
	bash scripts/golden-parity.sh
	;;
*)
	printf 'unknown gate: %s\n' "$1" >&2
	exit 2
	;;
esac
