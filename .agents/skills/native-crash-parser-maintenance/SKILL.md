---
name: native-crash-parser-maintenance
description: Change or validate moonbit-native-crash parser and symbol matching behavior. Use when fixing ELF core or DWARF parsing, PE or PDB compatibility, Minidump interpretation, or a regression found by the native fixture matrix or a deterministic property test.
---

# Maintain native dump analysis

Start with the failing artifact or the narrowest deterministic test. Identify the capture platform, analyzer platform, image identity and symbol identity. Use [the report contract](../../../README.md#bundle-and-report-formats) to separate a valid unresolved frame from a parser failure.

## Locate the change

| Area | Code and evidence to inspect |
| --- | --- |
| Linux core mapping or large file reads | [`input.mbt`](../../../internal/linux/input.mbt), [`core.mbt`](../../../internal/linux/core.mbt), and [`mappings.mbt`](../../../internal/linux/mappings.mbt). Preserve 64-bit file positions and use positioned reads for the needed records. A saved module header and Build ID belong to their own load, including when one file has multiple mappings. |
| Linux source lines | [`symbols.mbt`](../../../internal/linux/symbols.mbt) and the DWARF line reader. Check both the row address and the end of its sequence. Frame-pointer unwinding depends on the captured records. |
| Windows identity and unwinding | [`pe.mbt`](../../../internal/windows/pe.mbt), [`minidump.mbt`](../../../internal/windows/minidump.mbt), and [`pdb.mbt`](../../../internal/windows/pdb.mbt). Compare the canonical RSDS GUID and Age before supplying an image for unwinding. For a PDB that differs between linker toolchains, check the bounded DBI normalization in [`dbi.mbt`](../../../internal/windows/dbi.mbt). |
| Bundle and report behavior | [`manifest.mbt`](../../../manifest.mbt), [`bundle.mbt`](../../../bundle.mbt), [`analysis.mbt`](../../../analysis.mbt), and [`report.mbt`](../../../report.mbt). Keep build identity, artifact integrity and frame resolution as separate results. Preserve raw and lookup addresses. |

## Reproduce and validate

1. Keep the smallest input that produces the same result or typed rejection. For a property failure, rerun the test by its exact name or glob and preserve its seed, case budget and minimized value. Build expected frame addresses, byte ranges or identity strings from the fixture's declared values or a separate reader.
2. Run the focused Native test before running the full suite. For example, this selects an existing ELF bounds regression.

   ```sh
   moon test internal/linux --target native --deny-warn --filter '*truncated program headers*'
   ```

3. Run `moon check --target native --deny-warn`, `moon test --target native --deny-warn`, and `moon fmt --check`. Use `moon info --target native` to inspect generated interfaces when the package API changes.
4. For a change to real capture or symbolication behavior, run [`examples/check.py`](../../../examples/check.py) against the relevant fixture directories. Follow the [capture instructions](../../../README.md#reproduce-a-capture) to generate fixtures when needed. The [CI workflow](../../../.github/workflows/native-crash.yml) captures and analyzes the standalone sample on Windows and Ubuntu, and the Orbit sample on Ubuntu. It keeps sample binaries, symbols and real dumps in each capture runner's temporary directory.

When reporting validation, name the platform on which the dump was captured and the platform on which it was analyzed. For the Windows fixture, verify the C fault line. Treat the Windows `.mbt` line mapping as dependent on the compiler configuration and version.
