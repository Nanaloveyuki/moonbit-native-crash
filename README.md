# MoonBit Native crash diagnostics

Archive debug symbols with a Native release and use them later to resolve a crash dump offline. The same CLI and MoonBit API read Windows x64 Minidumps and Linux x64 ELF cores on either host.

## Archive a build

Keep one image and its debug file for each executable or shared library you publish. On Windows, link with a full PDB and keep it with the matching `.exe` or `.dll`. On Linux, link with a GNU Build ID. To create a separate debug file while retaining the Build ID in the shipped image, run the following on the original unstripped executable. [Microsoft SymStore](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/symstore) · [GDB separate debug files](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Separate-Debug-Files.html)

```sh
objcopy --only-keep-debug app app.debug
strip --strip-debug app
```

From the diagnostics checkout, archive the image and symbols into a new directory. Pass any additional image and symbol pairs in the same command. The directory can hold Windows and Linux entries together.

```sh
moon run cmd --target native -- pack symbols-linux app app.debug libplugin.so libplugin.so.debug
moon run cmd --target native -- verify symbols-linux
moon run cmd --target native -- analyze symbols-linux crash.core
```

```powershell
moon run cmd --target native -- pack symbols-windows app.exe app.pdb plugin.dll plugin.pdb
moon run cmd --target native -- verify symbols-windows
moon run cmd --target native -- analyze symbols-windows crash.dmp
```

Include the license texts and applicable attribution notices for the code in your images before distributing a symbol bundle. Store the whole directory as a release or CI artifact.

When the symbol bundle is unavailable, `moon run cmd --target native -- analyze crash.core` still reports the faulting thread, exception, loaded modules and addresses. Both formats are detected from the file contents.

## MoonBit API

Add `"Nanaloveyuki/moonbit-native-crash@0.1.0"` to the imports in your `moon.mod` and `"Nanaloveyuki/moonbit-native-crash" @crash` to the imports in `moon.pkg`. To use a local checkout, list your application and the checkout as members of the same `moon.work`. The API runs on the Native target. `analyze` accepts dump bytes when the caller already holds a capture in memory.

```moonbit
async fn diagnose(bundle_dir : String, dump_file : String) -> @crash.Report {
  let bundle = @crash.Bundle::open(bundle_dir)
  @crash.analyze_file(dump_file, bundle~)
}
```

Use `@crash.pack` with `SymbolPair` values to create a bundle and `Bundle::verify` to check the full archive. `Bundle::open` validates the manifest. Analysis verifies each image and symbol file it uses. `@json.to_json(report)` produces the same JSON as the CLI.

## Bundle and report formats

`manifest.json` has the schema `moonbit-native-crash/symbol-bundle/v1` and an `entries` array. Every entry contains `platform`, `architecture`, `module_name`, `build_id`, `image`, `symbols`, `image_sha256` and `symbols_sha256`. `image` and `symbols` are relative names of the form `<platform>-<build_id>.image` and `<platform>-<build_id>.symbols`. The Build ID is lowercase hexadecimal on Linux and a lowercase CodeView GUID followed by a hyphen and decimal Age on Windows. SHA-256 values are lowercase hexadecimal. Matching uses the identity recorded in the dump. Linux cores need to retain the mapped ELF headers and Build ID notes for the affected module.

The `moonbit-native-crash/report/v1` report gives the faulting thread and exception, the loaded modules with half-open address ranges, and frames in fault-first order. Addresses and thread IDs use `0x`-prefixed strings in JSON, preserving all 64 bits. A return address may be adjusted by one byte for lookup. The frame’s `kind` identifies the recovery method. Missing locations are `null`.

Windows uses unwind metadata from matching PE images and can fall back to frame pointers. Linux walks the saved x64 frame-pointer chain. Builds that omit frame pointers can have shorter Linux stacks. Linux source lookup reads uncompressed DWARF 2–5 line tables.

When reading an ELF core from a file, the analyzer seeks directly to the program headers, notes, mapped image headers and stack records it needs. This keeps memory use tied to the diagnostic data even for multi-gigabyte cores.

| Frame status | Meaning |
| --- | --- |
| `resolved` | At least a function or a source file and line was found. |
| `missing_symbols` | The bundle or a needed artifact is absent. |
| `identity_mismatch` | The bundle contains a differently built module of the same name, or a file has a different Build ID or GUID and Age. |
| `integrity_mismatch` | The identity matches and the SHA-256 differs. |
| `identity_unavailable` | The dump has no usable build identity for the module. |
| `no_module` | The instruction is outside the recorded module ranges. |
| `unresolved` | The instruction matches multiple modules, the matching symbols give no location, or a required artifact cannot be read or parsed. |

`pack` and `verify` return a nonzero exit status on errors. `analyze` returns a report for readable dumps even when individual frames are unresolved. A dump error or invalid manifest makes the command fail.

## Reproduce a capture

The standalone sample deliberately traps when the capture script enables it. The Orbit sample uses the same trigger inside an Orbit desktop launch. The examples require MoonBit Native and Python 3. Linux capture additionally uses GCC, GDB and GNU binutils. Orbit needs a graphical session and the dependencies of its WebView backend. The CI workflow generates the same inputs, archives the symbols, and analyzes dumps from both platforms. [Standalone sample](examples/standalone) · [Orbit sample](examples/orbit) · [CI workflow](.github/workflows/native-crash.yml)

The CI fixture and symbol artifacts include the project `LICENSE` and a `licenses/` directory with third-party license texts and notices. The Linux artifacts include `licenses/moonbitlang/async/0.22.9/LICENSE` from the Orbit sample's dependency and the license for libbacktrace linked into the images by the MoonBit toolchain. [Mooncakes async 0.22.9](https://mooncakes.io/docs/moonbitlang/async@0.22.9) · [libbacktrace license](https://github.com/ianlancetaylor/libbacktrace/blob/0b9b49cf4a2c9229fc052d6716e1528b2f23e91a/LICENSE)

```sh
python3 examples/capture.py artifacts/linux --alternate
python3 examples/capture.py artifacts/orbit --orbit
python3 examples/check.py artifacts/linux artifacts/orbit
```

On Windows, run the capture in an x64 Visual Studio developer shell. The capture script uses `MOONBIT_NEW_NATIVE=0` so the C backend carries `.mbt` positions into CodeView. With MoonBit CLI `0.1.20261126` and `moonc 1.0.0-rc1+3c0520448`, the default Windows object backend omits MoonBit CodeView line records. The C backend reports `.mbt` paths, and its generated line mappings can drift from the original source. The Windows sample verifies the C fault line. The Linux sample and Orbit build resolve MoonBit call sites against the original `.mbt` sources.

```powershell
python examples/capture.py artifacts/windows --alternate
python examples/check.py artifacts/windows
```

Minidumps can include stack and process memory. The example scripts write captures to a local directory, and CI captures only the self-contained demonstration apps. Keep application captures in the same access boundary as the process data they contain.
