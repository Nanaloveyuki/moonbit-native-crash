///|
fn extended_core_header(section_offset : UInt32) -> Bytes {
  let header = @reader.BinaryWriter::new()
  elf_header(header, 4, 0xffff)
  ignore(header.patch_u32(40, section_offset))
  ignore(header.patch_u32(58, 0x0001_0040))
  header.to_bytes()
}

///|
fn program_count_section(count : UInt32) -> Bytes {
  let section = @reader.BinaryWriter::new()
  for _ in 0..<44 {
    section.write_u8(b'\x00')
  }
  section.write_u32(count)
  section.write_u64(0)
  section.write_u64(0)
  section.to_bytes()
}

///|
async test "Linux core reads the last program header with extended numbering" {
  let status = thread_status(b'\x17', 0x401000)
  for count in [65535, 65536] {
    let note_offset = 64 + count * 56
    let section_offset = note_offset + status.length()
    let note_header = @reader.BinaryWriter::new()
    elf_segment(
      note_header,
      4,
      0,
      note_offset.to_uint64(),
      0,
      status.length().to_uint64(),
      0,
    )
    let program_headers = Bytes::make((count - 1) * 56, b'\x00') +
      note_header.to_bytes()
    let core = extended_core_header(section_offset.reinterpret_as_uint()) +
      program_headers +
      status +
      program_count_section(count.reinterpret_as_uint())
    let dump = read_dump(core)
    assert_eq(dump.thread_id, 23UL)
    assert_eq(dump.frames[0].address, 0x401000UL)
  }
}

///|
async test "Linux core rejects invalid counts in the section-zero extension" {
  let header = extended_core_header(64)
  for count in [65534U, 0xffff_ffffU] {
    let result = Ok(read_dump(header + program_count_section(count))) catch {
      error => Err(error)
    }
    assert_true(
      result is Err(InvalidCore("invalid extended program-header count")),
    )
  }
  let missing = Ok(read_dump(extended_core_header(0))) catch {
    error => Err(error)
  }
  assert_true(
    missing
    is Err(
      InvalidCore("missing section zero for extended program-header count"),
    ),
  )
}
