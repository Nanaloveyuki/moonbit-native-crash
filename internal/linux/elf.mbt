///|
#derive(Debug)
pub suberror LinuxError {
  InvalidElf(String)
  InvalidCore(String)
  UnsupportedDwarf(String)
}

///|
const MaxU64 : UInt64 = 0xffff_ffff_ffff_ffffUL

///|
const ExtendedProgramCount : Int32 = 0xffff

///|
priv struct ElfHeader {
  kind : UInt16
  program_offset : UInt64
  program_count : Int32
  section_offset : UInt64
  section_entry_size : Int32
  section_count : Int32
  section_names : Int32
}

///|
priv struct Segment {
  kind : UInt32
  flags : UInt32
  offset : UInt64
  address : UInt64
  file_size : UInt64
  memory_size : UInt64
}

///|
priv struct Section {
  name_offset : UInt32
  kind : UInt32
  offset : UInt64
  size : UInt64
  link : UInt32
  entry_size : UInt64
}

///|
fn region(
  data : BytesView,
  offset : UInt64,
  size : UInt64,
) -> BytesView raise LinuxError {
  let capacity = data.length().to_uint64()
  guard offset <= capacity && size <= capacity - offset else {
    raise InvalidElf("truncated file range")
  }
  data[offset.to_int():(offset + size).to_int()]
}

///|
fn read_header(data : BytesView) -> ElfHeader raise LinuxError {
  let header = region(data, 0, 64)
  guard header.has_prefix(b"\x7fELF\x02\x01\x01") &&
    header.unsafe_read_uint16_le(18) == 62 &&
    header.unsafe_read_uint32_le(20) == 1 &&
    header.unsafe_read_uint16_le(52) == 64 else {
    raise InvalidElf("expected little-endian ELF64 for x86-64")
  }
  let program_count = header.unsafe_read_uint16_le(56).to_int()
  let section_entry_size = header.unsafe_read_uint16_le(58).to_int()
  let section_count = header.unsafe_read_uint16_le(60).to_int()
  guard (program_count == 0 || header.unsafe_read_uint16_le(54) == 56) &&
    (section_count == 0 || section_entry_size == 64) else {
    raise InvalidElf("invalid ELF table entry size")
  }
  {
    kind: header.unsafe_read_uint16_le(16),
    program_offset: header.unsafe_read_uint64_le(32),
    program_count,
    section_offset: header.unsafe_read_uint64_le(40),
    section_entry_size,
    section_count,
    section_names: header.unsafe_read_uint16_le(62).to_int(),
  }
}

///|
fn read_image_header(data : BytesView) -> ElfHeader raise LinuxError {
  let header = read_header(data)
  guard header.kind == 2 || header.kind == 3 else {
    raise InvalidElf("expected ELF executable or shared object")
  }
  guard header.program_count != ExtendedProgramCount else {
    raise InvalidElf("extended image program-header counts are unsupported")
  }
  header
}

///|
fn read_segments(
  data : BytesView,
  header : ElfHeader,
) -> Array[Segment] raise LinuxError {
  let table = region(
    data,
    header.program_offset,
    header.program_count.to_uint64() * 56,
  )
  decode_segments(table, header.program_count)
}

///|
fn decode_segments(table : BytesView, count : Int32) -> Array[Segment] {
  Array::makei(count, i => {
    let offset = i * 56
    {
      kind: table.unsafe_read_uint32_le(offset),
      flags: table.unsafe_read_uint32_le(offset + 4),
      offset: table.unsafe_read_uint64_le(offset + 8),
      address: table.unsafe_read_uint64_le(offset + 16),
      file_size: table.unsafe_read_uint64_le(offset + 32),
      memory_size: table.unsafe_read_uint64_le(offset + 40),
    }
  })
}

///|
fn read_sections(
  data : BytesView,
  header : ElfHeader,
) -> Array[Section] raise LinuxError {
  let table = region(
    data,
    header.section_offset,
    header.section_count.to_uint64() * 64,
  )
  Array::makei(header.section_count, i => {
    let offset = i * 64
    {
      name_offset: table.unsafe_read_uint32_le(offset),
      kind: table.unsafe_read_uint32_le(offset + 4),
      offset: table.unsafe_read_uint64_le(offset + 24),
      size: table.unsafe_read_uint64_le(offset + 32),
      link: table.unsafe_read_uint32_le(offset + 40),
      entry_size: table.unsafe_read_uint64_le(offset + 56),
    }
  })
}

///|
fn image_header_address(segments : Array[Segment]) -> UInt64 raise LinuxError {
  for segment in segments {
    if segment.kind == 1 && segment.offset == 0 && segment.file_size >= 64 {
      return segment.address
    }
  }
  raise InvalidElf("no loadable image header")
}
