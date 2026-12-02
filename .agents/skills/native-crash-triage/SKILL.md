---
name: native-crash-triage
description: Diagnose a supplied Windows x64 Minidump or Linux x64 ELF core offline with moonbit-native-crash. Use when asked to match a dump to a release, verify a symbol bundle, or explain an unresolved frame from the CLI report.
---

# Triage a native crash

Run these commands from the checkout with the MoonBit Native toolchain. Use the supplied dump and symbol paths. Build or cache the CLI before disconnecting if the host still needs MoonBit dependencies. Keep raw dump contents within the access boundary of the captured process.

## Select the inputs

- With an existing bundle, verify it before analysis. Verification checks every archived image and symbol file against the manifest. Analysis checks the entries it uses against the identity recorded in the dump.
- With a release image and its debug file, pack them into a new directory. Use the full PDB for a PE image and the separate ELF debug file for an ELF image. Add more image and symbol pairs in the same command for additional modules.
- With only the dump, analyze it directly to obtain the faulting thread, exception, module paths and addresses. The CLI detects the dump format from its bytes, so either supported format can be read from either host.

Replace these example paths with the supplied paths and run only the relevant commands.

```sh
moon run cmd --target native -- pack "local-symbols" "release/app.exe" "release/app.pdb"
moon run cmd --target native -- verify "local-symbols"
moon run cmd --target native -- analyze "local-symbols" "captures/crash.dmp"
moon run cmd --target native -- analyze "captures/crash.dmp"
```

## Read the evidence

Start at `frames[0]`, the fault frame. Record the reported exception, `thread_id`, module, `build_id`, `address`, `module_offset` and status. Use `lookup_address` when comparing a caller frame against another symbolizer. Its return address may have been adjusted to the call site. Preserve the hexadecimal strings when moving addresses between JSON tools.

| Frame status | What to check |
| --- | --- |
| `resolved` | Report the function or the available file and line. Read `kind` when explaining how a later frame was recovered. |
| `missing_symbols` | Locate the archived artifacts for the reported build ID. |
| `identity_mismatch` | Compare the dump's identity with the release using GUID and Age on Windows or the GNU Build ID on Linux. A matching basename is only a candidate hint. |
| `integrity_mismatch` | Restore the original artifacts or recreate the bundle from the trusted release inputs. |
| `identity_unavailable` | Check whether the dump captured the module's identity. An ELF core needs the saved module header and its Build ID note. |
| `no_module` | Check the lookup address against the captured module ranges and the completeness of the mappings. |
| `unresolved` | Inspect `detail` for a read or parse failure. If the matched symbols are readable, check whether they contain a location for the offset. |

An exit status of zero from `analyze` indicates that it produced a report. Use the individual frame statuses to judge symbolication. The fault location may be partial even when a frame is resolved. For platform and source-line limits, see the [bundle and report documentation](../../../README.md#bundle-and-report-formats).
