///|
fn identity_guid_bytes(
  first : UInt32,
  second : UInt16,
  third : UInt16,
  tail : UInt64,
) -> Bytes {
  let guid : FixedArray[Byte] = FixedArray::make(16, 0)
  guid.unsafe_write_uint32_le(0, first)
  guid.unsafe_write_uint16_le(4, second)
  guid.unsafe_write_uint16_le(6, third)
  guid.unsafe_write_uint64_be(8, tail)
  Bytes::from_array(guid)
}

///|
fn image_with_identity(
  guid : Bytes,
  age : UInt32,
  use_file_pointer~ : Bool,
) -> Bytes {
  let template = rsds_pe(b"\x64\x86", 24)
  let data : FixedArray[Byte] = FixedArray::make(template.length(), 0)
  data.blit_from_bytes(0, template, 0, template.length())
  if use_file_pointer {
    data.unsafe_write_uint32_le(0x214, 0U)
    data.unsafe_write_uint32_le(0x218, 0x220U)
  }
  data.blit_from_bytes(0x224, guid, 0, 16)
  data.unsafe_write_uint32_le(0x234, age)
  Bytes::from_array(data)
}

///|
fn pdb_with_identity(guid : Bytes, age : UInt32) -> Bytes {
  let block = 512
  let data : FixedArray[Byte] = FixedArray::make(6 * block, 0)
  let magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
  data.blit_from_bytes(0, magic, 0, magic.length())
  data.unsafe_write_uint32_le(32, 512U)
  data.unsafe_write_uint32_le(36, 1U)
  data.unsafe_write_uint32_le(40, 6U)
  data.unsafe_write_uint32_le(44, 16U)
  data.unsafe_write_uint32_le(52, 3U)
  data.unsafe_write_uint32_le(3 * block, 4U)
  let directory = 4 * block
  data.unsafe_write_uint32_le(directory, 2U)
  data.unsafe_write_uint32_le(directory + 8, 48U)
  data.unsafe_write_uint32_le(directory + 12, 5U)
  let info = 5 * block
  data.unsafe_write_uint32_le(info, 20000404U)
  data.unsafe_write_uint32_le(info + 8, age)
  data.blit_from_bytes(info + 12, guid, 0, 16)
  Bytes::from_array(data)
}

///|
test "PE and PDB produce one canonical identity for every GUID and unsigned age" {
  @qc.check(
    (input : (UInt32, UInt16, UInt16, UInt64, UInt32)) => {
      let (first, second, third, tail, age) = input
      let a = first.to_string(radix=16).pad_start(8, '0')
      let b = second.to_string(radix=16).pad_start(4, '0')
      let c = third.to_string(radix=16).pad_start(4, '0')
      let d = (tail >> 48).to_string(radix=16).pad_start(4, '0')
      let e = (tail & 0xffff_ffff_ffffUL).to_string(radix=16).pad_start(12, '0')
      let expected = "\{a}-\{b}-\{c}-\{d}-\{e}-\{age}"
      let guid = identity_guid_bytes(first, second, third, tail)
      image_identity(image_with_identity(guid, age, use_file_pointer=false)) ==
      expected &&
      image_identity(image_with_identity(guid, age, use_file_pointer=true)) ==
      expected &&
      symbol_identity(pdb_with_identity(guid, age)) == expected &&
      symbol_identity(pdb_with_identity(guid, age ^ 0x8000_0000U)) != expected
    },
    observe=case => {
      [@qc.classify(case.4 >= 0x8000_0000U, "age above signed maximum")]
    },
    count=192,
    max_shrinks=50,
    seed=0x525344535f504442UL,
  )
}
