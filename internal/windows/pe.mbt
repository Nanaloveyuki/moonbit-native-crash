///|
priv suberror WindowsError {
  InvalidImage(String)
  InvalidDump(String)
}

///|
fn rsds_identity(guid : String, age : UInt32) -> String {
  "\{guid}-\{age}"
}

///|
fn parse_x64_image(data : Bytes) -> @pdb.PeImage raise {
  let pe = @pdb.parse_pe_image(data, @pdb.PeLimits::default())
  guard pe.machine() == 0x8664 && pe.optional_magic() == 0x20b else {
    raise InvalidImage("expected a Windows x64 PE32+ image")
  }
  pe
}

///|
fn pe_file_range(
  data : Bytes,
  pe : @pdb.PeImage,
  headers_size : UInt32,
  rva : UInt32,
  size : UInt32,
) -> Int32? {
  guard rva != 0U else { return None }
  let mut headers_end = headers_size
  for index in 0..<pe.section_count().to_int() {
    guard pe.section_at(index) is Some(section) else { continue }
    let base = section.virtual_address()
    if base < headers_end {
      headers_end = base
    }
    let raw_size = section.raw_size()
    if rva >= base && size <= raw_size && rva - base <= raw_size - size {
      let raw = section.raw_pointer().to_uint64() + (rva - base).to_uint64()
      if raw + size.to_uint64() <= data.length().to_uint64() {
        return Some(raw.to_int())
      }
    }
  }
  // The mapped headers use the same offsets in memory and on disk.
  let end = rva.to_uint64() + size.to_uint64()
  if end <= headers_end.to_uint64() && end <= data.length().to_uint64() {
    Some(rva.reinterpret_as_int())
  } else {
    None
  }
}

///|
fn codeview_id(data : Bytes, start : Int32) -> String {
  // A GUID stores its first three fields in little-endian order.
  let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15]
  let guid = StringBuilder()
  for index, offset in order {
    if index == 4 || index == 6 || index == 8 || index == 10 {
      guid.write_char('-')
    }
    guid.write_string(data[start + 4 + offset].to_hex())
  }
  rsds_identity(guid.to_string(), data.unsafe_read_uint32_le(start + 20))
}

///|
/// Returns the CodeView RSDS GUID in lowercase Windows display order, then
/// a hyphen and the unsigned decimal age.
pub fn image_identity(data : Bytes) -> String raise {
  let pe = parse_x64_image(data)
  // parse_x64_image bounds the COFF and optional headers.
  let coff = data.unsafe_read_uint32_le(0x3c).to_uint64().to_int() + 4
  let optional_size = data.unsafe_read_uint16_le(coff + 16).to_int()
  let optional = coff + 20
  let debug_directory = optional + 112 + 6 * 8
  guard optional_size >= 168 && data.unsafe_read_uint32_le(optional + 108) > 6U else {
    raise InvalidImage("missing PE debug directory")
  }
  let headers_size = data.unsafe_read_uint32_le(optional + 60)
  let rva = data.unsafe_read_uint32_le(debug_directory)
  let size = data.unsafe_read_uint32_le(debug_directory + 4)
  guard size != 0U &&
    size % 28U == 0U &&
    pe_file_range(data, pe, headers_size, rva, size) is Some(directory) else {
    raise InvalidImage("invalid or absent PE debug directory")
  }
  let mut identity = None
  for index in 0..<(size.to_uint64().to_int() / 28) {
    let entry = directory + index * 28
    if data.unsafe_read_uint32_le(entry + 12) != 2U {
      continue
    }
    let length = data.unsafe_read_uint32_le(entry + 16)
    let pointer = data.unsafe_read_uint32_le(entry + 24).to_uint64()
    let raw = if pointer == 0UL {
      let payload_rva = data.unsafe_read_uint32_le(entry + 20)
      pe_file_range(data, pe, headers_size, payload_rva, length)
    } else if pointer + length.to_uint64() <= data.length().to_uint64() {
      Some(pointer.to_int())
    } else {
      None
    }
    guard length >= 24U &&
      raw is Some(start) &&
      data.unsafe_read_uint32_le(start) == 0x53445352U else {
      continue
    }
    let id = codeview_id(data, start)
    if identity is Some(other) && other != id {
      raise InvalidImage("conflicting PE CodeView identities")
    }
    identity = Some(id)
  }
  guard identity is Some(id) else {
    raise InvalidImage("missing PE CodeView RSDS record")
  }
  id
}

///|
fn code_segment(pe : @pdb.PeImage, rva : UInt64) -> (UInt16, UInt32)? {
  for index in 0..<pe.section_count().to_int() {
    guard pe.section_at(index) is Some(section) else { continue }
    let base = section.virtual_address().to_uint64()
    if (section.characteristics() & 0x20000000U) != 0U &&
      rva >= base &&
      rva - base < section.virtual_span().to_uint64() {
      return Some(((index + 1).to_uint16(), (rva - base).to_uint()))
    }
  }
  None
}
