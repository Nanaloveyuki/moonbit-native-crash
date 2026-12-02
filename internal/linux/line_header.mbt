///|
priv struct LineFile {
  name : String
  directory : UInt64
}

///|
priv struct LineHeader {
  version : UInt32
  address_size : Int32
  min_instruction : UInt64
  max_operations : UInt64
  line_base : Int32
  line_range : Int32
  opcode_base : Int32
  operands : Array[Int32]
  directories : Array[String]
  files : Array[LineFile]
}

///|
fn read_stream_string(stream : @reader.BinaryReader) -> String raise {
  let at = stream.get_offset()
  let tail = stream.bytes[at:]
  guard tail.find(b"\x00") is Some(length) else {
    raise UnsupportedDwarf("unterminated DWARF string")
  }
  stream.set_offset(at + length + 1)
  @utf8.decode_lossy(tail[:length], ignore_bom=false)
}

///|
fn read_format_value(
  stream : @reader.BinaryReader,
  form : UInt32,
  wide : Bool,
  debug : Map[String, BytesView],
) -> (String, UInt64) raise {
  match form {
    0x08 => (read_stream_string(stream), 0)
    0x0e | 0x1f => {
      let offset = if wide {
        stream.read_u64()
      } else {
        stream.read_u32().to_uint64()
      }
      let name = if form == 0x1f { ".debug_line_str" } else { ".debug_str" }
      guard debug.get(name) is Some(values) else {
        raise UnsupportedDwarf("missing \{name} section")
      }
      (c_string(values, offset), 0)
    }
    0x0b => ("", stream.read_u8().to_uint64())
    0x05 => ("", stream.read_u16().to_uint64())
    0x06 => ("", stream.read_u32().to_uint64())
    0x07 => ("", stream.read_u64())
    0x0f => ("", stream.read_uleb128())
    0x0d => ("", stream.read_sleb128().reinterpret_as_uint64())
    0x1e => {
      stream.ensure(16)
      stream.set_offset(stream.get_offset() + 16)
      ("", 0)
    }
    _ => raise UnsupportedDwarf("unsupported DWARF line table form \{form}")
  }
}

///|
fn read_v5_files(
  stream : @reader.BinaryReader,
  wide : Bool,
  debug : Map[String, BytesView],
) -> Array[LineFile] raise {
  let formats = @dwarf.parse_format_descriptors(stream)
  let count = stream.read_uleb128()
  guard formats.length() > 0 || count == 0 else {
    raise UnsupportedDwarf("missing DWARF line header table formats")
  }
  guard count <= stream.remaining().to_uint64() else {
    raise UnsupportedDwarf("truncated DWARF line header table")
  }
  let paths = []
  for _ in 0..<count.to_int() {
    let mut name = ""
    let mut directory = 0UL
    for format in formats {
      let (string, value) = read_format_value(
        stream,
        format.form_code,
        wide,
        debug,
      )
      match format.type_code {
        Path => name = string
        DirectoryIndex => directory = value
        _ => ()
      }
    }
    paths.push({ name, directory, })
  }
  paths
}

///|
fn read_line_file(
  stream : @reader.BinaryReader,
  name : String,
) -> LineFile raise {
  let directory = stream.read_uleb128()
  let _ = stream.read_uleb128() // Modification time.
  let _ = stream.read_uleb128() // File size.
  { name, directory, }
}

///|
fn read_legacy_files(
  stream : @reader.BinaryReader,
) -> (Array[String], Array[LineFile]) raise {
  let directories = [""]
  for ;; {
    let name = read_stream_string(stream)
    if name.length() == 0 {
      break
    }
    directories.push(name)
  }
  let files = [{ name: "", directory: 0, }]
  for ;; {
    let name = read_stream_string(stream)
    if name.length() == 0 {
      break
    }
    files.push(read_line_file(stream, name))
  }
  (directories, files)
}

///|
fn read_line_header(
  stream : @reader.BinaryReader,
  wide : Bool,
  debug : Map[String, BytesView],
) -> LineHeader raise {
  let version = stream.read_u16()
  guard version >= 2 && version <= 5 else {
    raise UnsupportedDwarf("unsupported DWARF line table version \{version}")
  }
  let address_size = if version == 5 {
    let width = stream.read_u8().to_int()
    guard stream.read_u8() == b'\x00' else {
      raise UnsupportedDwarf("segmented DWARF line addresses are unsupported")
    }
    width
  } else {
    8
  }
  guard address_size == 4 || address_size == 8 else {
    raise UnsupportedDwarf("unsupported DWARF line address width")
  }
  let size = if wide {
    stream.read_u64()
  } else {
    stream.read_u32().to_uint64()
  }
  guard size <= stream.remaining().to_uint64() else {
    raise UnsupportedDwarf("truncated DWARF line header")
  }
  let start = stream.get_offset()
  let end = start + size.to_int()
  let prologue = @reader.BinaryReader::new(stream.bytes[start:end].to_owned())
  let min_instruction = prologue.read_u8().to_uint64()
  let max_operations = if version >= 4 {
    prologue.read_u8().to_uint64()
  } else {
    1
  }
  let _ = prologue.read_u8() // Default is_stmt does not affect address ranges.
  let line_base = prologue.read_i8()
  let line_range = prologue.read_u8().to_int()
  let opcode_base = prologue.read_u8().to_int()
  guard min_instruction > 0 &&
    max_operations > 0 &&
    line_range > 0 &&
    opcode_base > 0 else {
    raise UnsupportedDwarf("invalid DWARF line prologue")
  }
  let operands = [0]
  for _ in 1..<opcode_base {
    operands.push(prologue.read_u8().to_int())
  }
  let (directories, files) = if version == 5 {
    let directories = read_v5_files(prologue, wide, debug).map(dir => dir.name)
    (directories, read_v5_files(prologue, wide, debug))
  } else {
    read_legacy_files(prologue)
  }
  stream.set_offset(end)
  {
    version,
    address_size,
    min_instruction,
    max_operations,
    line_base,
    line_range,
    opcode_base,
    operands,
    directories,
    files,
  }
}
