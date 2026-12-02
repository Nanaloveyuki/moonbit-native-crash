///|
fn c_string(data : BytesView, offset : UInt64) -> String raise LinuxError {
  guard offset < data.length().to_uint64() else {
    raise InvalidElf("invalid string offset")
  }
  let tail = data[offset.to_int():]
  guard tail.find(b"\x00") is Some(length) else {
    raise InvalidElf("unterminated ELF string")
  }
  @utf8.decode_lossy(tail[:length], ignore_bom=false)
}

///|
fn named_debug_sections(
  data : BytesView,
  names : BytesView,
  sections : Array[Section],
) -> Map[String, BytesView] raise LinuxError {
  let result = Map([])
  for section in sections {
    if section.kind == 1 && section.size > 0 {
      let name = c_string(names, section.name_offset.to_uint64())
      if name == ".debug_line" ||
        name == ".debug_line_str" ||
        name == ".debug_str" ||
        name == ".debug_info" ||
        name == ".debug_abbrev" {
        result[name] = region(data, section.offset, section.size)
      }
    }
  }
  result
}

///|
fn function_in_section(
  data : BytesView,
  sections : Array[Section],
  section : Section,
  address : UInt64,
) -> String? raise LinuxError {
  guard section.entry_size == 24 &&
    section.size % 24 == 0 &&
    sections.get(section.link.reinterpret_as_int()) is Some(strings) &&
    strings.kind == 3 else {
    raise InvalidElf("invalid ELF symbol table")
  }
  let entries = region(data, section.offset, section.size)
  let names = region(data, strings.offset, strings.size)
  let mut best = None
  let mut best_start = 0UL
  let mut best_size = MaxU64
  for at = 0; at < entries.length(); at = at + 24 {
    let kind = entries[at + 4].to_uint() & 15
    let section_index = entries.unsafe_read_uint16_le(at + 6)
    if (kind != 2 && kind != 10) || section_index == 0 {
      continue
    }
    let start = entries.unsafe_read_uint64_le(at + 8)
    let size = entries.unsafe_read_uint64_le(at + 16)
    guard address >= start && (address == start || address - start < size) else {
      continue
    }
    if best is None ||
      start > best_start ||
      (start == best_start && size < best_size) {
      let name_offset = entries.unsafe_read_uint32_le(at).to_uint64()
      if name_offset > 0 {
        let name = c_string(names, name_offset)
        if name.length() > 0 {
          best = Some(name)
          best_start = start
          best_size = size
        }
      }
    }
  }
  best
}

///|
fn elf_function(
  data : BytesView,
  sections : Array[Section],
  address : UInt64,
) -> String? raise LinuxError {
  for kind in [2U, 11U] {
    for section in sections {
      if section.kind == kind &&
        section.size > 0 &&
        function_in_section(data, sections, section, address) is Some(name) {
        return Some(name)
      }
    }
  }
  None
}

///|
pub fn symbolize(
  image : Bytes,
  symbols : Bytes,
  module_offset : UInt64,
) -> @model.Location raise LinuxError {
  let image_header = read_image_header(image[:])
  let link_base = image_header_address(read_segments(image[:], image_header))
  // ET_EXEC generally has a nonzero link-time base. PIE and DSOs generally start at zero.
  guard module_offset <= MaxU64 - link_base else {
    raise InvalidElf("module address overflow")
  }
  let address = link_base + module_offset
  let header = read_image_header(symbols[:])
  let sections = read_sections(symbols[:], header)
  let function = match elf_function(symbols[:], sections, address) {
    Some(name) => Some(name)
    None =>
      elf_function(image[:], read_sections(image[:], image_header), address)
  }
  guard sections.get(header.section_names) is Some(section) && section.kind == 3 else {
    return { function, file: None, line: None, }
  }
  let names = region(symbols[:], section.offset, section.size)
  let debug = named_debug_sections(symbols[:], names, sections)
  let location = find_source_line(debug, address)
  let function = if function is Some(_) {
    function
  } else {
    find_dwarf_function(debug, address)
  }
  {
    function,
    file: location.map(pair => pair.0),
    line: location.map(pair => pair.1),
  }
}
