"""Run the offline CLI against a sample made on either platform."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parent.parent


def diagnostics(*args, check=True):
    result = subprocess.run(
        ["moon", "run", "cmd", "--target", "native", "--", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"{args[0]} failed with status {result.returncode}: {result.stderr}")
    return result


def source_line(relative, marker):
    lines = (ROOT / relative).read_text(encoding="utf-8").splitlines()
    return next(number for number, line in enumerate(lines, 1) if marker in line)


def frame_file(frame):
    return (frame.get("file") or "").replace("\\", "/")


def analyze(bundle, dump, target, expected_status):
    result = diagnostics("analyze", bundle, dump)
    report = json.loads(result.stdout)
    assert report["platform"] == target, report
    assert report["architecture"] == "x64", report
    assert int(report["thread_id"], 16) > 0, report
    signal = "SIGILL" if target == "linux" else "EXCEPTION_ILLEGAL_INSTRUCTION"
    assert report["exception"] == signal, report
    fault = report["frames"][0]
    module = (fault["module"] or "").replace("\\", "/")
    assert module.endswith("/app.exe") or module == "app.exe", fault
    assert int(fault["address"], 16) > 0, fault
    assert int(fault["module_offset"], 16) > 0, fault
    assert fault["build_id"], fault
    assert fault["status"] == expected_status, fault
    return report


def check_locations(report, target):
    fault = report["frames"][0]
    c_file = "examples/standalone/trigger/crash_fixture.c"
    assert "moonbit_native_crash_fixture_fault" in (fault["function"] or ""), fault
    assert frame_file(fault).endswith("crash_fixture.c"), fault
    line = source_line(c_file, "__builtin_trap();")
    if target == "linux":
        assert fault["line"] == line, fault
        trigger = "examples/standalone/trigger/trigger.mbt"
        trigger_line = source_line(trigger, "1 => fixture_fault(build)")
        assert any(
            frame_file(frame).endswith(trigger) and frame["line"] == trigger_line
            for frame in report["frames"]
        ), report
        applications = ["examples/standalone/app/main.mbt", "examples/orbit/app/main.mbt"]
        app_lines = [(app, source_line(app, "@trigger.crash_when_enabled")) for app in applications]
        assert any(
            frame_file(frame).endswith(app) and frame["line"] == number
            for frame in report["frames"]
            for app, number in app_lines
        ), report
    else:
        # MSVC and LLVM can attach the trap address to different rows in the function.
        function_start = source_line(c_file, "void moonbit_native_crash_fixture_fault")
        source = (ROOT / c_file).read_text(encoding="utf-8").splitlines()
        function_end = source.index("}", function_start) + 1
        assert function_start <= fault["line"] <= function_end, fault


def check_fixture(directory):
    windows = (directory / "crash.dmp").is_file()
    target, dump_name, symbol_name = (
        ("windows", "crash.dmp", "app.pdb") if windows else ("linux", "crash.core", "app.debug")
    )
    image = directory / "app.exe"
    symbols = directory / symbol_name
    dump = directory / dump_name
    alternate = directory / "alternate" / symbol_name

    with TemporaryDirectory(prefix="native-crash-check-") as scratch:
        bundle = Path(scratch) / "bundle"
        diagnostics("pack", bundle, image, symbols)
        diagnostics("verify", bundle)
        report = analyze(bundle, dump, target, "resolved")
        check_locations(report, target)
        fault = report["frames"][0]
        moonbit_lines = [
            f"{frame['file']}:{frame['line']}"
            for frame in report["frames"]
            if (frame.get("file") or "").endswith(".mbt") and frame.get("line")
        ]
        print(f"{directory.name}: {fault['function']} at {fault['file']}:{fault['line']}")
        if moonbit_lines:
            print("MoonBit call sites " + ", ".join(moonbit_lines))
        if alternate.is_file():
            rejected = diagnostics("pack", Path(scratch) / "mismatched", image, alternate, check=False)
            assert rejected.returncode != 0, rejected
            manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
            packaged = bundle / manifest["entries"][0]["symbols"]
            shutil.copyfile(alternate, packaged)
            analyze(bundle, dump, target, "identity_mismatch")
            assert diagnostics("verify", bundle, check=False).returncode != 0
            packaged.unlink()
            analyze(bundle, dump, target, "missing_symbols")
            assert diagnostics("verify", bundle, check=False).returncode != 0
            print("Rejected the other build and reported missing symbols with module and address.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", nargs="+", type=Path)
    for fixture in parser.parse_args().fixtures:
        check_fixture(fixture.resolve())


if __name__ == "__main__":
    main()
