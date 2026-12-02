"""Build a sample and save its executable, matching symbols, and real dump."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


EXAMPLES = Path(__file__).resolve().parent
WINDOWS = sys.platform == "win32"


def build(module, *, workspace=True):
    env = os.environ.copy()
    if not workspace:
        env["MOON_WORK"] = "off"
    if WINDOWS:
        # MSVC compiles debug objects with /Z7. LINK adds the full PDB at link time.
        env["_LINK_"] = (env.get("_LINK_", "") + " /DEBUG:FULL").strip()
        env["MOONBIT_NEW_NATIVE"] = "0"
    else:
        env.setdefault("MOON_CC", "gcc")
    output = subprocess.check_output(
        ["moon", "build", "app", "--target", "native", "--debug", "--no-strip", "--output-json"],
        cwd=module,
        env=env,
        text=True,
        encoding="utf-8",
    )
    artifacts = [
        Path(event["path"])
        for event in map(json.loads, output.splitlines())
        if event.get("$message_type") == "artifact" and event["package"].endswith("/app")
    ]
    if len(artifacts) != 1:
        raise RuntimeError(f"Expected a single executable artifact, got {artifacts}")
    return artifacts[0]


def archive(image, destination):
    published = destination / "app.exe"
    shutil.copyfile(image, published)
    if WINDOWS:
        shutil.copyfile(image.with_suffix(".pdb"), destination / "app.pdb")
    else:
        published.chmod(0o755)
        subprocess.run(
            ["objcopy", "--only-keep-debug", published, destination / "app.debug"], check=True
        )
        subprocess.run(["strip", "--strip-debug", published], check=True)
    return published


def capture(image):
    env = {**os.environ, "NATIVE_CRASH_FIXTURE": "1"}
    if WINDOWS:
        dump = image.with_name("crash.dmp")
        env["NATIVE_CRASH_FIXTURE_DUMP"] = str(dump)
        status = subprocess.run([image], cwd=image.parent, env=env, timeout=120).returncode
        if status != 1 or not dump.is_file():
            raise RuntimeError(f"The fixture exited with {status} without saving its minidump")
    else:
        dump = image.with_name("crash.core")
        subprocess.run(
            [
                "gdb", "-q", "-nx", "-batch",
                "-ex", "set debuginfod enabled off",
                "-ex", "set disable-randomization off",
                "-ex", "set use-coredump-filter off",
                "-ex", "set print thread-events off",
                "-ex", "handle SIGILL stop nopass",
                "-ex", "run",
                "-ex", f"generate-core-file {dump.name}",
                "-ex", "bt 8",
                "--args", image,
            ],
            cwd=image.parent,
            env={**env, "LC_ALL": "C"},
            check=True,
            timeout=120,
        )
        if not dump.is_file():
            raise RuntimeError("GDB did not save a core")
    return dump


def write_alternate(destination):
    destination.mkdir()
    example = EXAMPLES / "standalone"
    with TemporaryDirectory(prefix="native-crash-alternate-") as scratch:
        module = Path(scratch)
        shutil.copyfile(example / "moon.mod", module / "moon.mod")
        for package in ("app", "trigger"):
            shutil.copytree(example / package, module / package)
        source = module / "app" / "main.mbt"
        original = source.read_text(encoding="utf-8")
        point = "crash_when_enabled(1)"
        if original.count(point) != 1:
            raise RuntimeError("Could not distinguish the alternate fixture build")
        source.write_text(original.replace(point, "crash_when_enabled(2)"), encoding="utf-8")
        archive(build(module, workspace=False), destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new output directory")
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--orbit", action="store_true", help="use the Orbit desktop sample")
    choice.add_argument("--image", type=Path, help="use a prebuilt sample")
    parser.add_argument("--alternate", action="store_true", help="also build standalone with a different identity")
    args = parser.parse_args()
    if args.alternate and (args.orbit or args.image):
        parser.error("--alternate requires the standalone sample build")
    if (not WINDOWS and sys.platform != "linux") or platform.machine().lower() not in {"x86_64", "amd64"}:
        parser.error("run on Windows x64 or Linux x64")
    destination = args.destination.resolve()
    destination.mkdir(parents=True)
    example = EXAMPLES / ("orbit" if args.orbit else "standalone")
    image = args.image or build(example, workspace=args.orbit)
    dump = capture(archive(image, destination))
    if args.alternate:
        write_alternate(destination / "alternate")
    print(dump)


if __name__ == "__main__":
    main()
