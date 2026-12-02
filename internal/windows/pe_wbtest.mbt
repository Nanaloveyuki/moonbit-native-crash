///|
fn rsds_pe(
  machine : Bytes,
  record_size : Byte,
  directory_in_headers~ : Bool = false,
  payload_in_headers~ : Bool = false,
  header_size~ : UInt32 = 0x200U,
) -> Bytes {
  let data : FixedArray[Byte] = FixedArray::make(0x400, 0)
  let directory_offset = if directory_in_headers { 0x138 } else { 0x200 }
  let directory_rva = if directory_in_headers { 0x138U } else { 0x1000U }
  let payload_offset = if payload_in_headers { 0x160 } else { 0x220 }
  let payload_rva = if payload_in_headers { 0x160U } else { 0x1020U }
  for
    (start, field) in [
      (0, b"MZ"),
      (0x3c, b"\x40"),
      (0x40, b"PE"),
      (0x44, machine),
      (0x46, b"\x01"),
      (0x54, b"\xa8"),
      (0x58, b"\x0b\x02"),
      (0xc4, b"\x07"),
      (0xfc, b"\x1c"),
      (0x100, b".rdata"),
      (0x108, b"\x00\x02\x00\x00\x00\x10\x00\x00\x00\x02\x00\x00\x00\x02"),
      (directory_offset + 12, b"\x02"),
      (
        payload_offset, b"RSDS\x33\x22\x11\x00\x55\x44\x77\x66\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x83",
      ),
    ] {
    for index, value in field {
      data[start + index] = value
    }
  }
  data.unsafe_write_uint32_le(0x94, header_size)
  data.unsafe_write_uint32_le(0xf8, directory_rva)
  data[directory_offset + 16] = record_size
  data.unsafe_write_uint32_le(directory_offset + 20, payload_rva)
  Bytes::from_array(data)
}

///|
test "CodeView directory and payload may use mapped image headers" {
  for
    (directory_in_headers, payload_in_headers) in [
      (true, false),
      (false, true),
      (true, true),
    ] {
    assert_eq(
      image_identity(
        rsds_pe(b"\x64\x86", 24, directory_in_headers~, payload_in_headers~),
      ),
      "00112233-4455-6677-8899-aabbccddeeff-131",
    )
  }
}

///|
test "an RVA payload must fit inside the declared mapped headers" {
  let image = rsds_pe(
    b"\x64\x86",
    24,
    payload_in_headers=true,
    header_size=0x177U,
  )
  let found = Some(image_identity(image)) catch { _ => None }
  assert_true(found is None)
}

///|
test "CodeView GUID order and age from an RVA payload" {
  assert_eq(
    image_identity(rsds_pe(b"\x64\x86", 24)),
    "00112233-4455-6677-8899-aabbccddeeff-131",
  )
}

///|
test "rejects an x86 image and a short RSDS record" {
  for image in [rsds_pe(b"\x4c\x01", 24), rsds_pe(b"\x64\x86", 23)] {
    let found = Some(image_identity(image)) catch { _ => None }
    assert_true(found is None)
  }
}
