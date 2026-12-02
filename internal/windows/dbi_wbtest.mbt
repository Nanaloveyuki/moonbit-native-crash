///|
fn dbi_with_file_info(table : Bytes) -> Bytes {
  Bytes::makei(64 + table.length(), offset => {
    if offset == 36 {
      table.length().to_byte()
    } else if offset >= 64 {
      table[offset - 64]
    } else {
      0
    }
  })
}

///|
test "MSVC file info stores cumulative offsets including duplicate zero-file offsets" {
  let table = b"\x03\x00\x07\x00\x00\x00\x06\x00\x06\x00\x06\x00\x00\x00\x01\x00"
  let ordinals = b"\x03\x00\x07\x00\x00\x00\x01\x00\x02\x00\x06\x00\x00\x00\x01\x00"
  assert_eq(
    normalize_msvc_file_indices(dbi_with_file_info(table)),
    Some(dbi_with_file_info(ordinals)),
  )
  assert_true(normalize_msvc_file_indices(dbi_with_file_info(ordinals)) is None)
  assert_true(
    normalize_msvc_file_indices(dbi_with_file_info(table)[:72].to_owned())
    is None,
  )
}

///|
test "MSVC module stream stores the byte size of global references" {
  let byte_size = b"\x04\x00\x00\x00\x08\x00\x00\x00\x12\x00\x00\x00\x34\x00\x00\x00"
  let count = b"\x04\x00\x00\x00\x02\x00\x00\x00\x12\x00\x00\x00\x34\x00\x00\x00"
  assert_eq(normalize_msvc_global_refs(byte_size, 4UL), count)
  assert_eq(normalize_msvc_global_refs(count, 4UL), count)
  let truncated = byte_size[:15].to_owned()
  assert_eq(normalize_msvc_global_refs(truncated, 4UL), truncated)
}
