"""Fingerprint locked native compiler/build dependencies, not unrelated Rust graph churn."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib


def fingerprint(lock: dict) -> str:
    """Hash the complete locked Vectorscan closure; ambiguous/missing identities fail closed."""
    packages = lock["package"]
    roots = [p for p in packages if p["name"] in ("kingfisher-vectorscan", "kingfisher-vectorscan-sys")]
    if {p["name"] for p in roots} != {"kingfisher-vectorscan", "kingfisher-vectorscan-sys"}:
        raise ValueError("missing native roots")
    visited = {}
    pending = list(roots)
    while pending:
        package = pending.pop()
        identity = (package["name"], package["version"], package.get("source", ""))
        if identity in visited:
            continue
        resolved = []
        visited[identity] = {**package, "dependencies": resolved}
        for dependency in package.get("dependencies", []):
            name, *rest = dependency.split(" ")
            matches = [p for p in packages if p["name"] == name
                       and (not rest or p["version"] == rest[0])
                       and (len(rest) < 2 or p.get("source", "") == rest[1][1:-1])]
            if len(matches) != 1:
                raise ValueError("ambiguous native dependency")
            target = matches[0]
            resolved.append((target["name"], target["version"], target.get("source", "")))
            pending.extend(matches)
        resolved.sort()
    # Canonical identities ignore Cargo's optional dependency-name disambiguation
    # syntax, but retain actual versions/checksums/git sources and graph edges.
    payload = json.dumps([visited[key] for key in sorted(visited)], sort_keys=True).encode()
    return hashlib.sha256(payload).hexdigest()


def portable_workspace(metadata: dict, environment: dict) -> bool:
    """Only the audited generic SSE4.2/NEON source recipe can omit the host CPU."""
    overrides = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CFLAGS", "CXXFLAGS", "CC", "CXX",
                 "CMAKE_TOOLCHAIN_FILE", "HYPERSCAN_ROOT", "VECTORSCAN_BUILD_FROM_SOURCE")
    if any(environment.get(name) for name in overrides):
        return False
    packages = {package["id"]: package for package in metadata["packages"]}
    native = [node for node in metadata["resolve"]["nodes"]
              if packages[node["id"]]["name"] in {"kingfisher-vectorscan", "kingfisher-vectorscan-sys"}]
    return len(native) == 2 and all(packages[node["id"]]["version"] == "0.1.4"
                                   and set(node["features"]) == {"build-from-source"} for node in native)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--portable-workspace"]:
            graph = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--all-features", "--locked"]))
            sys.exit(0 if portable_workspace(graph, os.environ) else 1)
        print(fingerprint(tomllib.loads(Path(sys.argv[1]).read_text())))
    except (KeyError, ValueError, OSError, IndexError, subprocess.CalledProcessError):
        sys.exit("native dependency fingerprint failed")
