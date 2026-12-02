///|
fn elf_header(
  writer : @reader.BinaryWriter,
  kind : UInt32,
  program_count : UInt32,
) -> Unit {
  elf_write(writer, b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
  writer.write_u16(kind)
  writer.write_u16(62)
  writer.write_u32(1)
  writer.write_u64(0)
  writer.write_u64(64)
  writer.write_u64(0)
  writer.write_u32(0)
  for value in [64U, 56U, program_count, 0U, 0U, 0U] {
    writer.write_u16(value)
  }
}

///|
fn elf_write(writer : @reader.BinaryWriter, bytes : Bytes) -> Unit {
  for byte in bytes {
    writer.write_u8(byte)
  }
}

///|
fn elf_segment(
  writer : @reader.BinaryWriter,
  kind : UInt32,
  flags : UInt32,
  offset : UInt64,
  address : UInt64,
  size : UInt64,
  mapped : UInt64,
) -> Unit {
  writer.write_u32(kind)
  writer.write_u32(flags)
  for value in [offset, address, 0UL, size, mapped, 4096UL] {
    writer.write_u64(value)
  }
}

///|
fn build_note(owner : Bytes, kind : UInt32, data : Bytes) -> Bytes {
  let note = @reader.BinaryWriter::new()
  note.write_u32(owner.length().reinterpret_as_uint())
  note.write_u32(data.length().reinterpret_as_uint())
  note.write_u32(kind)
  for bytes in [owner, data] {
    elf_write(note, bytes)
    for _ in 0..<((4 - bytes.length() % 4) % 4) {
      note.write_u8(b'\x00')
    }
  }
  note.to_bytes()
}

///|
fn test_image(id : Bytes) -> Bytes {
  let note = build_note(b"GNU\x00", 3, id)
  let image = @reader.BinaryWriter::new()
  elf_header(image, 3, 3)
  elf_segment(image, 1, 4, 0, 0, 4096, 4096)
  elf_segment(image, 1, 5, 4096, 4096, 4096, 4096)
  elf_segment(
    image,
    4,
    4,
    232,
    232,
    note.length().to_uint64(),
    note.length().to_uint64(),
  )
  elf_write(image, note)
  image.to_bytes()
}

///|
fn thread_status(tid : Byte, pc : UInt64) -> Bytes {
  let status = @reader.BinaryWriter::new()
  for i in 0..<240 {
    status.write_u8(
      if i == 32 {
        tid
      } else if i == 12 {
        b'\x0b'
      } else {
        b'\x00'
      },
    )
  }
  status.write_u64(pc)
  for _ in 248..<336 {
    status.write_u8(b'\x00')
  }
  build_note(b"CORE\x00", 1, status.to_bytes())
}

///|
fn core_fixture(second_header : Bytes) -> Bytes {
  let first_header = test_image(b"\x01")
  let notes = @reader.BinaryWriter::new()
  elf_write(notes, thread_status(b'\x03', 0x7020))
  elf_write(notes, thread_status(b'\x02', 0x4021))
  let files = @reader.BinaryWriter::new()
  files.write_u64(4)
  files.write_u64(1)
  for start in [0x3000UL, 0x4000UL, 0x6000UL, 0x7000UL] {
    files.write_u64(start)
    files.write_u64(start + 4096)
    files.write_u64(if start == 0x3000 || start == 0x6000 { 0 } else { 4096 })
  }
  for _ in 0..<4 {
    files.write_cstring("/same-name.so")
  }
  elf_write(notes, build_note(b"CORE\x00", 0x46494c45, files.to_bytes()))
  let all_notes = notes.to_bytes()
  let core = @reader.BinaryWriter::new()
  let start = 232UL + all_notes.length().to_uint64()
  elf_header(core, 4, 3)
  elf_segment(core, 4, 4, 232, 0, all_notes.length().to_uint64(), 0)
  elf_segment(
    core,
    1,
    4,
    start,
    0x3000,
    first_header.length().to_uint64(),
    4096,
  )
  elf_segment(
    core,
    1,
    4,
    start + first_header.length().to_uint64(),
    0x6000,
    second_header.length().to_uint64(),
    4096,
  )
  for bytes in [all_notes, first_header, second_header] {
    elf_write(core, bytes)
  }
  core.to_bytes()
}

///|
async test "core takes the faulting thread and keeps separate loads of the same path" {
  let dump = read_dump(core_fixture(test_image(b"\x02")))
  assert_eq(dump.thread_id, 3UL)
  assert_eq(dump.exception, "SIGSEGV")
  assert_eq(dump.frames[0].address, 0x7020UL)
  assert_eq(dump.modules.length(), 2)
  assert_eq(dump.modules[0].build_id, Some("01"))
  assert_eq(dump.modules[1].build_id, Some("02"))
  assert_eq(dump.modules[1].ranges[1].start, 0x7000UL)
}

///|
async test "core does not borrow an identity from a same-path load when the header is missing" {
  let dump = read_dump(core_fixture(b""))
  assert_eq(dump.modules[0].build_id, Some("01"))
  assert_eq(dump.modules[1].build_id, None)
  assert_eq(dump.modules[1].ranges[1].start, 0x7000UL)
}

///|
test "truncated program headers and note payloads raise parser errors" {
  let image = test_image(b"\x01\x02")
  let truncated_table = Ok(image_identity(image[:231].to_owned())) catch {
    error => Err(error)
  }
  let truncated_note = Ok(image_identity(image[:image.length() - 1].to_owned())) catch {
    error => Err(error)
  }
  assert_true(truncated_table is Err(InvalidElf(_)))
  assert_true(truncated_note is Err(InvalidElf(_)))
}

///|
test "DWARF32 line units preserve 64-bit addresses and stop at end_sequence" {
  let prologue = b"\x01\x01\x01\xfb\x0e\x0d\x00\x01\x01\x01\x01\x00\x00\x00\x01\x00\x00\x01\x00example.mbt\x00\x00\x00\x00\x00"
  let program = @reader.BinaryWriter::new()
  elf_write(program, b"\x00\x09\x02")
  program.write_u64(0x1_0000_0010)
  elf_write(program, b"\x01\x02\x05\x00\x01\x01")
  let line = @reader.BinaryWriter::new()
  line.write_u32(
    (6 + prologue.length() + program.length()).reinterpret_as_uint(),
  )
  line.write_u16(4)
  line.write_u32(prologue.length().reinterpret_as_uint())
  elf_write(line, prologue)
  elf_write(line, program.to_bytes())
  let data = { ".debug_line": line.to_bytes()[:] }
  assert_eq(find_source_line(data, 0x1_0000_0012), Some(("example.mbt", 1)))
  assert_eq(find_source_line(data, 0x1_0000_0015), None)
  assert_eq(find_source_line(data, 0x12), None)
}
