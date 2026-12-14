#!/usr/bin/env python3
"""Release check: where the workspace's dependencies come from.

Run from anywhere: `python tools/release_check.py [--no-fetch]`. It fails (exit 1) when

1. two manifests of the workspace name one crate from different sources (a git
   revision or tag, a branch, a version requirement, a registry): every member
   states a shared crate through `workspace = true` or the same source;
2. Cargo.lock holds one git-sourced crate at two revisions, so a build would
   carry two copies of a library that is meant to be one; or
3. the lock does not resolve from an empty cargo home: `cargo fetch --locked`
   with a new CARGO_HOME fetches every registry and git source, which shows a
   revision that was never pushed or a source that is no longer reachable.
   `--no-fetch` skips this step, the only one that uses the network.

It publishes and tags nothing.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def manifests() -> list[Path]:
    """Every Cargo.toml the workspace owns, found by cargo, so `target/` never counts."""
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    paths = {Path(p["manifest_path"]) for p in json.loads(out)["packages"]}
    paths.add(ROOT / "Cargo.toml")
    return sorted(paths)


def source_of(spec: object) -> str | None:
    """The source a dependency entry names, or None when it names none to compare
    (a path, or `workspace = true`, which takes the root table's)."""
    if isinstance(spec, str):
        return f"version {spec}"
    if not isinstance(spec, dict) or spec.get("workspace") is True:
        return None
    if "git" in spec:
        pin = next((f"{k} {spec[k]}" for k in ("rev", "tag", "branch") if k in spec), "default branch")
        return f"git {spec['git']} {pin}"
    if "path" in spec and "version" not in spec:
        return None
    if "registry" in spec:
        return f"registry {spec['registry']} version {spec.get('version', '*')}"
    return f"version {spec['version']}" if "version" in spec else None


def tables(manifest: dict) -> list[dict]:
    found = [manifest.get(name, {}) for name in DEP_TABLES]
    found.append(manifest.get("workspace", {}).get("dependencies", {}))
    for target in manifest.get("target", {}).values():
        found.extend(target.get(name, {}) for name in DEP_TABLES)
    return found


def check_alignment(paths: list[Path]) -> list[str]:
    sources: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for path in paths:
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        for table in tables(manifest):
            for key, spec in table.items():
                name = spec.get("package", key) if isinstance(spec, dict) else key
                source = source_of(spec)
                if source is not None:
                    sources[name][source].add(path.relative_to(ROOT).as_posix())
    problems = []
    for name, by_source in sorted(sources.items()):
        if len(by_source) > 1:
            lines = "; ".join(f"{source} in {', '.join(sorted(files))}" for source, files in sorted(by_source.items()))
            problems.append(f"{name} has {len(by_source)} sources: {lines}")
    return problems


def check_lock() -> list[str]:
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    by_name: dict[str, set[str]] = defaultdict(set)
    for package in lock.get("package", []):
        source = package.get("source", "")
        if source.startswith("git+"):
            by_name[package["name"]].add(source)
    return [
        f"{name} is locked at {len(found)} git sources: {', '.join(sorted(found))}"
        for name, found in sorted(by_name.items())
        if len(found) > 1
    ]


def check_clean_fetch() -> list[str]:
    home = tempfile.mkdtemp(prefix="release-check-cargo-home-")
    try:
        env = {**os.environ, "CARGO_HOME": home}
        run = subprocess.run(
            ["cargo", "fetch", "--locked"], cwd=ROOT, env=env, capture_output=True, text=True
        )
        if run.returncode != 0:
            return [f"cargo fetch --locked from an empty cargo home failed:\n{run.stderr.strip()}"]
        return []
    finally:
        shutil.rmtree(home, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--no-fetch", action="store_true", help="skip the fetch from an empty cargo home")
    args = parser.parse_args()

    steps = [("workspace members agree on sources", lambda: check_alignment(manifests())), ("lock has one revision per git crate", check_lock)]
    if not args.no_fetch:
        steps.append(("lock resolves from an empty cargo home", check_clean_fetch))
    failed = False
    for label, step in steps:
        problems = step()
        print(("FAIL " if problems else "ok   ") + label)
        for problem in problems:
            print("     " + problem)
        failed = failed or bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
