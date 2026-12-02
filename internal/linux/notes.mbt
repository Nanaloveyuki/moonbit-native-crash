///|
priv struct ElfNote {
  name : BytesView
  kind : UInt32
  desc : BytesView
}

///|
fn read_notes(data : BytesView) -> Array[ElfNote] raise LinuxError {
  let notes = []
  let limit = data.length().to_uint64()
  for offset = 0UL; offset + 12 <= limit; {
    let name_size = data.unsafe_read_uint32_le(offset.to_int()).to_uint64()
    let desc_size = data.unsafe_read_uint32_le(offset.to_int() + 4).to_uint64()
    let kind = data.unsafe_read_uint32_le(offset.to_int() + 8)
    let name_start = offset + 12
    let desc_start = name_start + (name_size + 3) / 4 * 4
    let next = desc_start + (desc_size + 3) / 4 * 4
    guard next <= limit else { raise InvalidElf("truncated ELF note") }
    notes.push({
      name: region(data, name_start, name_size),
      kind,
      desc: region(data, desc_start, desc_size),
    })
    continue next
  }
  notes
}

///|
fn merge_build_id(
  notes : Array[ElfNote],
  previous : String?,
) -> String? raise LinuxError {
  let mut build_id = previous
  for note in notes {
    if note.kind == 3 &&
      note.name.equal_to_bytes(b"GNU\x00") &&
      note.desc.length() > 0 &&
      note.desc.length() <= 64 {
      let candidate = @elf.format_build_id(note.desc.to_owned())
      if build_id is Some(id) && id != candidate {
        raise InvalidElf("conflicting GNU Build IDs")
      }
      build_id = Some(candidate)
    }
  }
  build_id
}

///|
fn read_file_build_id(
  data : BytesView,
  header : ElfHeader,
) -> String raise LinuxError {
  let mut build_id = None
  for section in read_sections(data, header) {
    if section.kind == 7 && section.size > 0 {
      let bytes = region(data, section.offset, section.size)
      build_id = merge_build_id(read_notes(bytes), build_id)
    }
  }
  for segment in read_segments(data, header) {
    if segment.kind == 4 && segment.file_size > 0 {
      let bytes = region(data, segment.offset, segment.file_size)
      build_id = merge_build_id(read_notes(bytes), build_id)
    }
  }
  if build_id is Some(id) {
    return id
  }
  raise InvalidElf("GNU Build ID is missing")
}

///|
pub fn image_identity(data : Bytes) -> String raise LinuxError {
  let header = read_image_header(data[:])
  let _ = image_header_address(read_segments(data[:], header))
  read_file_build_id(data[:], header)
}

///|
pub fn symbol_identity(data : Bytes) -> String raise LinuxError {
  read_file_build_id(data[:], read_image_header(data[:]))
}
