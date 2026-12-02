///|
fn advance_address(
  state : @dwarf.LineStateMachine,
  header : LineHeader,
  operations : UInt64,
) -> Unit raise LinuxError {
  guard operations <= MaxU64 - state.op_index.to_uint64() else {
    raise UnsupportedDwarf("DWARF operation index overflow")
  }
  let next = state.op_index.to_uint64() + operations
  let instructions = next / header.max_operations
  guard instructions <= (MaxU64 - state.address) / header.min_instruction else {
    raise UnsupportedDwarf("DWARF line address overflow")
  }
  state.address += instructions * header.min_instruction
  state.op_index = (next % header.max_operations).to_uint()
}

///|
fn advance_line(
  state : @dwarf.LineStateMachine,
  delta : Int64,
) -> Unit raise LinuxError {
  let line = state.line.to_int64()
  guard delta >= -2147483648L - line && delta <= 2147483647L - line else {
    raise UnsupportedDwarf("DWARF line number overflow")
  }
  state.line = (line + delta).to_int()
}

///|
fn read_extended_opcode(
  stream : @reader.BinaryReader,
  header : LineHeader,
  state : @dwarf.LineStateMachine,
) -> Bool raise {
  let length = stream.read_uleb128()
  guard length > 0 && length <= stream.remaining().to_uint64() else {
    raise UnsupportedDwarf("invalid DWARF extended opcode length")
  }
  let begin = stream.get_offset()
  let end = begin + length.to_int()
  let code = stream.read_u8()
  let emit = match @dwarf.parse_extended_opcode(code) {
    EndSequence => {
      state.end_sequence = true
      true
    }
    SetAddress => {
      guard length == 1 + header.address_size.to_uint64() else {
        raise UnsupportedDwarf("invalid DW_LNE_set_address size")
      }
      state.address = if header.address_size == 8 {
        stream.read_u64()
      } else {
        stream.read_u32().to_uint64()
      }
      state.op_index = 0
      false
    }
    DefineFile if header.version < 5 => {
      let payload = @reader.BinaryReader::new(
        stream.bytes[begin + 1:end].to_owned(),
      )
      let name = read_stream_string(payload)
      header.files.push(read_line_file(payload, name))
      false
    }
    _ => false
  }
  stream.set_offset(end)
  emit
}

///|
fn execute_line_opcode(
  stream : @reader.BinaryReader,
  header : LineHeader,
  state : @dwarf.LineStateMachine,
) -> Bool raise {
  let code = stream.read_u8()
  if code == b'\x00' {
    return read_extended_opcode(stream, header, state)
  }
  let opcode = code.to_int()
  if opcode >= header.opcode_base {
    let adjusted = opcode - header.opcode_base
    advance_address(state, header, (adjusted / header.line_range).to_uint64())
    advance_line(
      state,
      (header.line_base + adjusted % header.line_range).to_int64(),
    )
    return true
  }
  match @dwarf.parse_standard_opcode(code) {
    Copy => return true
    AdvancePc => advance_address(state, header, stream.read_uleb128())
    AdvanceLine => advance_line(state, stream.read_sleb128())
    SetFile => {
      let file = stream.read_uleb128()
      guard file <= 0xffff_ffffUL else {
        raise UnsupportedDwarf("invalid file index")
      }
      state.file = file.to_uint()
    }
    ConstAddPc =>
      advance_address(
        state,
        header,
        ((255 - header.opcode_base) / header.line_range).to_uint64(),
      )
    FixedAdvancePc => {
      let shift = stream.read_u16().to_uint64()
      guard shift <= MaxU64 - state.address else {
        raise UnsupportedDwarf("DWARF line address overflow")
      }
      state.address += shift
      state.op_index = 0
    }
    _ =>
      for _ in 0..<header.operands[opcode] {
        let _ = stream.read_uleb128()
      }
  }
  false
}

///|
fn row_location(header : LineHeader, row : @dwarf.LineRow) -> (String, Int32)? {
  guard row.line > 0 &&
    header.files.get(row.file.reinterpret_as_int()) is Some(file) &&
    file.name.length() > 0 else {
    return None
  }
  if file.directory < header.directories.length().to_uint64() &&
    !file.name.has_prefix("/") {
    let directory = header.directories[file.directory.to_int()]
    if directory.length() > 0 {
      return Some(("\{directory}/\{file.name}", row.line))
    }
  }
  Some((file.name, row.line))
}

///|
fn search_line_unit(
  data : BytesView,
  address : UInt64,
  wide : Bool,
  debug : Map[String, BytesView],
) -> (String, Int32)? raise {
  let stream = @reader.BinaryReader::new(data.to_owned())
  let header = read_line_header(stream, wide, debug)
  let state = @dwarf.LineStateMachine::new(false)
  let mut previous : @dwarf.LineRow? = None
  while stream.remaining() > 0 {
    if execute_line_opcode(stream, header, state) {
      if previous is Some(row) &&
        row.address <= address &&
        address < state.address {
        return row_location(header, row)
      }
      if state.end_sequence {
        previous = None
        state.reset_sequence()
      } else {
        previous = Some(state.to_row())
      }
    }
  }
  None
}

///|
fn dwarf_unit(data : BytesView, offset : Int32) -> (BytesView, Int32, Bool)? {
  guard data.length() - offset >= 4 else { return None }
  let initial_length = data.unsafe_read_uint32_le(offset)
  let wide = initial_length == 0xffffffff
  let size_bytes = if wide { 12 } else { 4 }
  guard size_bytes <= data.length() - offset &&
    (wide || initial_length < 0xfffffff0) else {
    return None
  }
  let body_size = if wide {
    data.unsafe_read_uint64_le(offset + 4)
  } else {
    initial_length.to_uint64()
  }
  let begin = offset + size_bytes
  guard body_size <= (data.length() - begin).to_uint64() else { return None }
  let end = begin + body_size.to_int()
  Some((data[begin:end], end, wide))
}

///|
fn find_source_line(
  debug : Map[String, BytesView],
  address : UInt64,
) -> (String, Int32)? {
  guard debug.get(".debug_line") is Some(data) else { return None }
  for offset = 0; dwarf_unit(data, offset) is Some((body, end, wide)); {
    let location = search_line_unit(body, address, wide, debug) catch {
      _ => None
    }
    if location is Some(_) {
      return location
    }
    continue end
  }
  None
}
