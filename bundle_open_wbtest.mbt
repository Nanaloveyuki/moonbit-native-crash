///|
async fn rejects_manifest(directory : String) -> Bool {
  try {
    ignore(Bundle::open(directory))
    false
  } catch {
    error => error is InvalidManifest(_)
  }
}

///|
async test "bundle open classifies file, encoding, and JSON failures as invalid manifests" {
  let directory = @fs.tmpdir(prefix="native-crash-open-")
  defer (@fs.rmdir(directory, recursive=true) catch { _ => () })
  let manifest = "\{directory}/manifest.json"
  assert_true(rejects_manifest(directory))
  @fs.mkdir(manifest)
  assert_true(rejects_manifest(directory))
  @fs.rmdir(manifest)
  @fs.write_file(manifest, b"\xff")
  assert_true(rejects_manifest(directory))
  let entry = test_entry("00112233-4455-6677-8899-aabbccddeeff-1")
  let valid : Manifest = { schema: MANIFEST_SCHEMA, entries: [entry], }
  let json = @json.to_json(valid).stringify()
  @fs.write_file(manifest, json)
  assert_eq(
    Bundle::open(directory).manifest.entries[0].build_id,
    entry.build_id,
  )
  @fs.write_file(manifest, "{\"schema\":\"\{MANIFEST_SCHEMA}\",\{json[1:]}")
  assert_true(rejects_manifest(directory))
}
