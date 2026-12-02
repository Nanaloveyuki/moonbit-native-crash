///|
priv struct DieEncoding {
  version : UInt32
  wide : Bool
  address_size : Int32
  strings : BytesView?
}

///|
fn read_offset(stream : @reader.BinaryReader, wide : Bool) -> UInt64 raise {
  if wide {
    stream.read_u64()
  } else {
    stream.read_u32().to_uint64()
  }
}

///|
fn skip_bytes(stream : @reader.BinaryReader, length : UInt64) -> Unit raise {
  guard length <= stream.remaining().to_uint64() else {
    raise UnsupportedDwarf("truncated DWARF attribute")
  }
  stream.set_offset(stream.get_offset() + length.to_int())
}

///|
fn read_die_attribute(
  stream : @reader.BinaryReader,
  form : @die.AttributeForm,
  encoding : DieEncoding,
) -> @die.AttributeValue raise {
  let read_address = () => {
    if encoding.address_size == 8 {
      stream.read_u64()
    } else {
      stream.read_u32().to_uint64()
    }
  }
  match form {
    FormAddr => AddrVal(read_address())
    FormCharData1 | FormFlag | FormRef1 =>
      UDataVal(stream.read_u8().to_uint64())
    FormCharData2 | FormRef2 => UDataVal(stream.read_u16().to_uint64())
    FormCharData4 | FormRef4 => UDataVal(stream.read_u32().to_uint64())
    FormCharData8 | FormRef8 => UDataVal(stream.read_u64())
    FormUData | FormRefUData => UDataVal(stream.read_uleb128())
    FormSData => SDataVal(stream.read_sleb128())
    FormString => StringVal(read_stream_string(stream))
    FormStrp => {
      let offset = read_offset(stream, encoding.wide)
      match encoding.strings {
        Some(strings) => StringVal(c_string(strings, offset))
        None => StringVal("")
      }
    }
    FormRefAddr =>
      RefVal(
        if encoding.version == 2 {
          read_address()
        } else {
          read_offset(stream, encoding.wide)
        },
      )
    FormSecOffset => UDataVal(read_offset(stream, encoding.wide))
    FormFlagPresent => FlagVal(true)
    FormBlock1 | FormBlock2 | FormBlock4 | FormBlock | FormExprLoc => {
      let length = match form {
        FormBlock1 => stream.read_u8().to_uint64()
        FormBlock2 => stream.read_u16().to_uint64()
        FormBlock4 => stream.read_u32().to_uint64()
        _ => stream.read_uleb128()
      }
      skip_bytes(stream, length)
      UDataVal(0)
    }
    Unknown(code) =>
      raise UnsupportedDwarf("unsupported DWARF attribute form \{code}")
  }
}

///|
fn function_high_pc(low : UInt64, value : @die.AttributeValue) -> UInt64? {
  match value {
    AddrVal(end) => Some(end)
    UDataVal(length) if length <= MaxU64 - low => Some(low + length)
    SDataVal(length) if length >= 0 &&
      length.reinterpret_as_uint64() <= MaxU64 - low =>
      Some(low + length.reinterpret_as_uint64())
    _ => None
  }
}

///|
fn search_die_unit(
  body : BytesView,
  wide : Bool,
  abbreviation_data : Bytes,
  strings : BytesView?,
  address : UInt64,
) -> String? raise {
  let stream = @reader.BinaryReader::new(body.to_owned())
  let version = stream.read_u16()
  // Exact bounds for native MoonBit's zero-sized ELF function symbols come from its DWARF4 DIEs.
  guard version >= 2 && version <= 4 else { return None }
  let abbrev_offset = read_offset(stream, wide)
  let address_size = stream.read_u8().to_int()
  guard abbrev_offset < abbreviation_data.length().to_uint64() &&
    (address_size == 4 || address_size == 8) else {
    return None
  }
  let encoding = { version, wide, address_size, strings, }
  let table = @die.parse_abbrev_table(abbreviation_data, abbrev_offset.to_int())
  while stream.remaining() > 0 {
    let code = stream.read_uleb128()
    if code == 0 {
      continue
    }
    guard code <= 0xffff_ffffUL &&
      table.find_declaration(code.to_uint()) is Some(declaration) else {
      return None
    }
    let mut name = None
    let mut low = None
    let mut high = None
    for attribute in declaration.attributes {
      let value = read_die_attribute(stream, attribute.form, encoding)
      if declaration.tag == Subprogram {
        match (attribute.name, value) {
          (Name, StringVal(text)) if text.length() > 0 => name = Some(text)
          (LowPc, AddrVal(start)) => low = Some(start)
          (HighPc, _) => high = Some(value)
          _ => ()
        }
      }
    }
    if low is Some(start) &&
      high is Some(value) &&
      function_high_pc(start, value) is Some(end) &&
      start <= address &&
      address < end &&
      name is Some(_) {
      return name
    }
  }
  None
}

///|
fn find_dwarf_function(
  debug : Map[String, BytesView],
  address : UInt64,
) -> String? {
  guard debug.get(".debug_info") is Some(info) &&
    debug.get(".debug_abbrev") is Some(abbrev) else {
    return None
  }
  let abbreviations = abbrev.to_owned()
  let strings = debug.get(".debug_str")
  for offset = 0; dwarf_unit(info, offset) is Some((body, end, wide)); {
    let name = search_die_unit(body, wide, abbreviations, strings, address) catch {
      _ => None
    }
    if name is Some(_) {
      return name
    }
    continue end
  }
  None
}
