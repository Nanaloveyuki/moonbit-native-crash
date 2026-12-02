///|
fn generated_manifest_entry(
  platform : Platform,
  id : UInt32,
  name : String,
) -> ManifestEntry {
  let key = match platform {
    Windows => "6712a180-38ad-4083-a4dd-553004b1a188-\{id}"
    Linux =>
      // Set a leading nonzero nibble for an eight-digit hexadecimal identifier.
      (id | 0x1000_0000U).to_string(radix=16)
  }
  let entry = test_entry(key)
  let target = platform.name()
  {
    ..entry,
    platform: target,
    module_name: name,
    image: "\{target}-\{key}.image",
    symbols: "\{target}-\{key}.symbols",
  }
}

///|
fn matching_bundle(entries : ArrayView[ManifestEntry]) -> Bundle raise {
  let manifest : Manifest = {
    schema: MANIFEST_SCHEMA,
    entries: ReadOnlyArray::from_array(entries),
  }
  { directory: "", manifest, entries: index_manifest(manifest), }
}

///|
test "generated matching keeps exact identities ahead of names and entry order" {
  @qc.check(
    (test_input : (UInt32, Bool, Bool)) => {
      let (number, windows, reverse_order) = test_input
      let platform = if windows { Windows } else { Linux }
      let other_platform = if windows { Linux } else { Windows }
      let path = if windows {
        "C:/release\\app.exe"
      } else {
        "/release/app.exe"
      }
      for id in [number, 0U, 0xffff_ffffU] {
        let exact = generated_manifest_entry(platform, id, "renamed.exe")
        let old = generated_manifest_entry(platform, id ^ 1U, "app.exe")
        let other = generated_manifest_entry(other_platform, id, "app.exe")
        let available = if reverse_order {
          matching_bundle([old, other, exact])
        } else {
          matching_bundle([exact, other, old])
        }
        guard available.find_entry(platform, path, exact.build_id) is Ok(found) &&
          found.module_name == "renamed.exe" &&
          found.build_id == exact.build_id else {
          return false
        }
        let replaced = matching_bundle([other, old])
        guard replaced.find_entry(platform, path, exact.build_id)
          is Err({ status: IdentityMismatch, .. }) else {
          return false
        }
        let absent = matching_bundle([other])
        guard absent.find_entry(platform, path, exact.build_id)
          is Err({ status: MissingSymbols, .. }) else {
          return false
        }
      }
      true
    },
    seed=0x1de0_1d01UL,
    count=192U,
    max_shrinks=64U,
  )
}

///|
test "generated Windows module names fold ASCII case while Linux names remain case-sensitive" {
  @qc.check(
    (test_input : (UInt32, Byte)) => {
      let (number, masks) = test_input
      let name = StringBuilder()
      for index, letter in ['a', 'p', 'p', '.', 'e', 'x', 'e'] {
        name.write_char(
          if letter == '.' || ((masks.to_int() >> index) & 1) == 0 {
            letter
          } else {
            (letter.to_int() - 32).unsafe_to_char()
          },
        )
      }
      let name = name.to_string()
      for platform in [Linux, Windows] {
        let entry = generated_manifest_entry(platform, number, name)
        let other_id = generated_manifest_entry(
            platform,
            number ^ 1U,
            "app.exe",
          ).build_id
        let bundle = matching_bundle([entry])
        let expected : FrameStatus = if platform == Windows || name == "app.exe" {
          IdentityMismatch
        } else {
          MissingSymbols
        }
        guard bundle.find_entry(platform, "app.exe", other_id) is Err(failure) &&
          failure.status == expected else {
          return false
        }
      }
      true
    },
    seed=0x1de0_1d02UL,
    count=192U,
    max_shrinks=64U,
  )
}
