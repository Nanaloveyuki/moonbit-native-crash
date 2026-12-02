///|
fn rsds_pe(machine : Bytes, record_size : Byte) -> Bytes {
  let data : FixedArray[Byte] = FixedArray::make(0x400, 0)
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
      (0xf8, b"\x00\x10\x00\x00\x1c"),
      (0x100, b".rdata"),
      (0x108, b"\x00\x02\x00\x00\x00\x10\x00\x00\x00\x02\x00\x00\x00\x02"),
      (0x20c, b"\x02"),
      (0x214, b"\x20\x10"),
      (
        0x220, b"RSDS\x33\x22\x11\x00\x55\x44\x77\x66\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x83",
      ),
    ] {
    for index, value in field {
      data[start + index] = value
    }
  }
  data[0x210] = record_size
  Bytes::from_array(data)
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
