///|
/// Returns a PDB's GUID and age in the same format as the PE CodeView identity.
pub fn symbol_identity(symbols : Bytes) -> String raise {
  let msf = @pdb.parse_msf(symbols, @pdb.MsfLimits::default())
  let info = msf.pdb_info(@pdb.PdbInfoLimits::default())
  rsds_identity(info.guid_string(), info.age())
}

///|
fn contribution_contains(
  contribution : @pdb.SectionContribution,
  segment : UInt16,
  offset : UInt32,
) -> Bool {
  let start = contribution.offset()
  let size = contribution.size()
  contribution.section_index() == segment &&
  start >= 0 &&
  size > 0 &&
  offset.to_uint64() >= start.to_uint64() &&
  offset.to_uint64() - start.to_uint64() < size.to_uint64()
}

///|
fn lookup_modules(
  dbi : @pdb.DbiFile,
  segment : UInt16,
  offset : UInt32,
) -> Map[Int32, Unit] {
  let owners : Map[Int32, Unit] = Map([])
  for index in 0..<dbi.section_contribution_count() {
    guard dbi.section_contribution(index) is Some(contribution) else {
      continue
    }
    if contribution_contains(contribution, segment, offset) {
      owners[contribution.module_index().to_int()] = ()
    }
  }
  for index in 0..<dbi.module_count() {
    guard dbi.module_at(index) is Some(entry) else { continue }
    if contribution_contains(entry.section_contribution(), segment, offset) {
      owners[index] = ()
    }
  }
  owners
}

///|
fn find_procedure(
  symbols : @pdb.SymbolTable,
  segment : UInt16,
  offset : UInt32,
) -> String? {
  for record in symbols.records() {
    if record.details() is Procedure(procedure) &&
      procedure.segment() == segment &&
      offset >= procedure.code_offset() &&
      offset - procedure.code_offset() < procedure.code_size() {
      return Some(procedure.name())
    }
  }
  None
}

///|
fn public_function(
  image : Bytes,
  msf : @pdb.MsfFile,
  dbi : @pdb.DbiFile,
  segment : UInt16,
  offset : UInt32,
  rva : UInt32,
) -> String? {
  let publics = msf.publics_stream(dbi, @pdb.SymbolLimits::default()) catch {
    _ => return None
  }
  guard publics.find_public_nearest(segment, offset) is Some(symbol) &&
    (symbol.flags() & 2U) != 0U else {
    return None
  }
  if symbol.offset() == offset {
    return Some(symbol.name())
  }
  // A nearest public symbol has no size. Use the PE's function range before
  // attributing a different address to that symbol.
  guard @dump.binary_x64_image(image) is Some(binary) &&
    binary.runtime_function(rva) is Some((start, _, _)) &&
    offset - symbol.offset() <= rva &&
    rva - (offset - symbol.offset()) == start else {
    return None
  }
  Some(symbol.name())
}

///|
/// Resolves an RVA against the verified PE and PDB.
pub fn symbolize(
  image : Bytes,
  symbols : Bytes,
  module_offset : UInt64,
) -> @model.Location raise {
  let pe = parse_x64_image(image)
  guard code_segment(pe, module_offset) is Some((segment, offset)) &&
    module_offset <= 0xffffffffUL else {
    return { function: None, file: None, line: None, }
  }
  let msf = @pdb.parse_msf(symbols, @pdb.MsfLimits::default())
  let dbi = msf.dbi(@pdb.DbiLimits::default())
  guard dbi.header().machine_type() == 0x8664 else {
    return { function: None, file: None, line: None, }
  }
  let names = try {
    let info = msf.pdb_info(@pdb.PdbInfoLimits::default())
    Some(
      msf
      .pdb_string_table(info, "/names", @pdb.PdbStringTableLimits::default())
      .strings(),
    )
  } catch {
    _ => None
  }
  let owners = lookup_modules(dbi, segment, offset)
  let mut function = None
  let mut source = None
  for index, _ in owners {
    let debug = msf.module_debug_stream(
      dbi,
      index,
      @pdb.SymbolLimits::default(),
    ) catch {
      _ => continue
    }
    if function is None {
      function = find_procedure(debug.symbols(), segment, offset)
    }
    if source is None && !debug.c13_lines().is_empty() {
      let lines = debug.c13_info_with_fallback(names, @pdb.C13Limits::default()) catch {
        _ => continue
      }
      source = lines.find_line(segment, offset)
    }
    if function is Some(_) && source is Some(_) {
      break
    }
  }
  if function is None {
    function = public_function(
      image,
      msf,
      dbi,
      segment,
      offset,
      module_offset.to_uint(),
    )
  }
  match source {
    Some(location) =>
      {
        function,
        file: Some(location.file_path()),
        line: Some(location.line_start().to_uint64().to_int()),
      }
    None => { function, file: None, line: None, }
  }
}
