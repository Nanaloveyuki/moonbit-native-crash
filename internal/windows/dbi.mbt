///|
fn parse_symbol_dbi(msf : @pdb.MsfFile) -> @pdb.DbiFile raise {
  let limits = @pdb.DbiLimits::default()
  let data = msf.stream(3)
  @pdb.parse_dbi(data, limits) catch {
    @pdb.InvalidFileInfo(_) as error => {
      guard normalize_msvc_file_indices(data) is Some(normalized) else {
        raise error
      }
      @pdb.parse_dbi(normalized, limits)
    }
    error => raise error
  }
}

///|
fn normalize_msvc_file_indices(data : Bytes) -> Bytes? {
  guard data.length() >= 64 else { return None }
  let start = 64UL +
    data.unsafe_read_uint32_le(24).to_uint64() +
    data.unsafe_read_uint32_le(28).to_uint64() +
    data.unsafe_read_uint32_le(32).to_uint64()
  let size = data.unsafe_read_uint32_le(36).to_uint64()
  guard size >= 4UL && start + size <= data.length().to_uint64() else {
    return None
  }
  let module_count = data.unsafe_read_uint16_le(start.to_int()).to_int()
  guard 4UL + module_count.to_uint64() * 4UL <= size else { return None }
  let indices = start.to_int() + 4
  let counts = indices + module_count * 2
  let mut next_file = 0
  for index in 0..<module_count {
    let first_file = data.unsafe_read_uint16_le(indices + index * 2).to_int()
    // MSVC writes cumulative file offsets. MoonPDB 0.3.2 expects ordinals.
    guard first_file == next_file else { return None }
    let count = data.unsafe_read_uint16_le(counts + index * 2).to_int()
    next_file = (next_file + count) & 0xffff
  }
  Some(
    Bytes::makei(data.length(), offset => {
      if offset >= indices && offset < counts {
        let relative = offset - indices
        let ordinal = relative / 2
        let shift = relative % 2 * 8
        ((ordinal >> shift) & 0xff).to_byte()
      } else {
        data[offset]
      }
    }),
  )
}

///|
fn read_module_debug(
  msf : @pdb.MsfFile,
  dbi : @pdb.DbiFile,
  index : Int32,
) -> @pdb.ModuleDebugStream raise {
  let limits = @pdb.SymbolLimits::default()
  guard dbi.module_at(index) is Some(entry) &&
    entry.module_stream_index() != 0xffff else {
    return msf.module_debug_stream(dbi, index, limits)
  }
  let data = msf.stream(entry.module_stream_index().to_int())
  let symbols = entry.symbol_debug_bytes()
  let c11 = entry.c11_line_bytes()
  let c13 = entry.c13_line_bytes()
  let content_end = symbols.to_uint64() + c11.to_uint64() + c13.to_uint64()
  let normalized = normalize_msvc_global_refs(data, content_end)
  @pdb.parse_module_debug_stream(normalized, symbols, c11, c13, limits)
}

///|
fn normalize_msvc_global_refs(data : Bytes, content_end : UInt64) -> Bytes {
  let length = data.length().to_uint64()
  guard length >= 4UL && content_end <= length - 4UL else { return data }
  let ref_bytes = length - content_end - 4UL
  let offset = content_end.to_int()
  // MSVC stores the reference payload size in bytes. MoonPDB expects a count.
  guard ref_bytes != 0UL &&
    ref_bytes % 4UL == 0UL &&
    data.unsafe_read_uint32_le(offset).to_uint64() == ref_bytes else {
    return data
  }
  let count = (ref_bytes / 4UL).to_uint()
  Bytes::makei(data.length(), index => {
    if index >= offset && index < offset + 4 {
      ((count >> ((index - offset) * 8)) & 0xffU).to_byte()
    } else {
      data[index]
    }
  })
}
