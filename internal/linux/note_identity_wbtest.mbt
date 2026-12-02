///|
fn elf_with_build_id_notes(
  segment_ids : Array[Bytes],
  section_id? : Bytes,
) -> Bytes {
  let notes = segment_ids.map(id => build_note(b"GNU\x00", 3, id))
  let image = @reader.BinaryWriter::new()
  let count = 2 + notes.length()
  elf_header(image, 3, count.reinterpret_as_uint())
  elf_segment(image, 1, 4, 0, 0, 4096, 4096)
  elf_segment(image, 1, 5, 4096, 4096, 4096, 4096)
  let mut offset = (64 + count * 56).to_uint64()
  for note in notes {
    let size = note.length().to_uint64()
    elf_segment(image, 4, 4, offset, offset, size, size)
    offset += size
  }
  for note in notes {
    elf_write(image, note)
  }
  if section_id is Some(id) {
    let note = build_note(b"GNU\x00", 3, id)
    elf_write(image, note)
    ignore(image.patch_u32(40, image.length().reinterpret_as_uint()))
    ignore(image.patch_u32(58, 0x0002_0040))
    for _ in 0..<64 {
      image.write_u8(b'\x00')
    }
    image.write_u32(0)
    image.write_u32(7)
    for value in [0UL, 0UL, offset, note.length().to_uint64()] {
      image.write_u64(value)
    }
    image.write_u32(0)
    image.write_u32(0)
    image.write_u64(4)
    image.write_u64(0)
  }
  image.to_bytes()
}

///|
test "ELF identity accepts repeated copies but rejects conflicting note tables" {
  let agreeing = elf_with_build_id_notes([b"\x12", b"\x12"], section_id=b"\x12")
  assert_eq(image_identity(agreeing), "12")
  assert_eq(symbol_identity(agreeing), "12")
  let conflicting = elf_with_build_id_notes([b"\x12"], section_id=b"\x34")
  for identify in [image_identity, symbol_identity] {
    let result = Ok(identify(conflicting)) catch { error => Err(error) }
    assert_true(result is Err(InvalidElf("conflicting GNU Build IDs")))
  }
}

///|
async test "Linux core keeps mapped ranges when saved GNU Build IDs disagree" {
  let conflicting = elf_with_build_id_notes([b"\x12", b"\x34"])
  let dump = read_dump(core_fixture(conflicting))
  assert_eq(dump.modules[0].build_id, Some("01"))
  assert_eq(dump.modules[1].build_id, None)
  assert_eq(dump.modules[1].ranges[1].start, 0x7000UL)
}
