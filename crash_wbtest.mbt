///|
fn test_entry(id : String) -> ManifestEntry {
  let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  {
    platform: "windows",
    architecture: "x64",
    build_id: id,
    module_name: "APP.exe",
    image: "windows-\{id}.image",
    image_sha256: hash,
    symbols: "windows-\{id}.symbols",
    symbols_sha256: hash,
  }
}

///|
test "manifest rejects paths outside the bundle and duplicate identities" {
  let entry = test_entry("00112233-4455-6677-8899-aabbccddeeff-1")
  let traversal = { ..entry, symbols: "../elsewhere.pdb", }
  for invalid in [[traversal], [entry, entry]] {
    let manifest : Manifest = {
      schema: MANIFEST_SCHEMA,
      entries: ReadOnlyArray::from_array(invalid),
    }
    let rejected = try {
      ignore(index_manifest(manifest))
      false
    } catch {
      error => error is InvalidManifest(_)
    }
    assert_true(rejected)
  }
}

///|
test "a same-name release cannot override an exact build match" {
  let old = test_entry("00112233-4455-6677-8899-aabbccddeeff-1")
  let current_id = "00112233-4455-6677-8899-aabbccddeeff-2"
  let current = test_entry(current_id)
  let manifest : Manifest = {
    schema: MANIFEST_SCHEMA,
    entries: [old, current],
  }
  let bundle : Bundle = {
    directory: "",
    manifest,
    entries: index_manifest(manifest),
  }
  assert_eq(
    bundle.find_entry(Windows, "C:\\release\\app.exe", current_id).unwrap().build_id,
    current_id,
  )
  let unknown_id = "00112233-4455-6677-8899-aabbccddeeff-3"
  assert_true(
    bundle.find_entry(Windows, "C:\\release\\app.exe", unknown_id)
    is Err({ status: IdentityMismatch, .. }),
  )
  assert_true(
    bundle.find_entry(Windows, "C:\\release\\other.exe", unknown_id)
    is Err({ status: MissingSymbols, .. }),
  )
}

///|
test "frame JSON preserves large addresses and null locations" {
  let frame : FrameReport = {
    address: 0xffffffffffffffffUL,
    lookup_address: 0xfffffffffffffffeUL,
    kind: "return",
    module_path: Some("app"),
    module_offset: Some(1UL),
    build_id: None,
    status: IdentityUnavailable,
    function: None,
    file: None,
    line: None,
    detail: Some("build identity is absent from the dump"),
  }
  assert_true(
    @json.to_json(frame)
    is {
      "address": "0xffffffffffffffff",
      "lookup_address": "0xfffffffffffffffe",
      "module": "app",
      "module_offset": "0x1",
      "build_id": Null,
      "line": Null,
      ..
    },
  )
}
