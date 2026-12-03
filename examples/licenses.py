"""Include license files with the CI sample images and symbol bundles."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


EXAMPLES = Path(__file__).resolve().parent


def orbit_dependencies():
    output = subprocess.check_output(
        ["moon", "tree", "--package", "--target", "native", "--json"],
        cwd=EXAMPLES / "orbit",
        encoding="utf-8",
    )
    graph = json.loads(output)
    if graph["status"] != "success":
        raise RuntimeError(f"Could not resolve Orbit sample dependencies: {graph['error']}")
    imports = [[] for _ in graph["nodes"]]
    for edge in graph["edges"]:
        if "source" in edge["kinds"]:
            imports[edge["from"]].append(edge["to"])

    dependencies = set()
    visited = set()
    pending = list(graph["root"])
    while pending:
        package = pending.pop()
        if package in visited:
            continue
        visited.add(package)
        pending.extend(imports[package])
        node = graph["nodes"][package]
        if node["source"]["kind"] == "registry":
            dependencies.add((node["module"], node["version"]))
    return sorted(dependencies)


def copy_file(source, destination):
    if not source.is_file() or source.stat().st_size == 0:
        raise FileNotFoundError(f"Missing distribution text: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("symbols", type=Path, help="symbol artifact directory")
    parser.add_argument("fixtures", type=Path, help="fixture artifact directory")
    parser.add_argument("--orbit", action="store_true", help="the artifacts include the Orbit sample")
    args = parser.parse_args()

    moon_home = Path(os.environ.get("MOON_HOME", Path.home() / ".moon"))
    core = moon_home / "lib" / "core"
    licenses = args.symbols / "licenses"
    licenses.mkdir()
    copy_file(EXAMPLES.parent / "LICENSE", args.symbols / "LICENSE")
    for name in ("LICENSE", "NOTICE"):
        copy_file(core / name, licenses / "moonbitlang" / "core" / name)
    copy_file(moon_home / "CREDITS.md", licenses / "moonbit-toolchain" / "CREDITS.md")
    if sys.platform == "linux":
        copy_file(EXAMPLES / "libbacktrace-LICENSE", licenses / "libbacktrace" / "LICENSE")

    if args.orbit:
        for module, version in orbit_dependencies():
            source = EXAMPLES / ".mooncakes" / module
            destination = licenses / module / version
            copy_file(source / "LICENSE", destination / "LICENSE")
            if (source / "NOTICE").exists():
                copy_file(source / "NOTICE", destination / "NOTICE")

    copy_file(args.symbols / "LICENSE", args.fixtures / "LICENSE")
    shutil.copytree(licenses, args.fixtures / "licenses")


if __name__ == "__main__":
    main()
