///|
fn module_from_dump(entry : @dump.Module) -> @model.Module {
  let build_id = match entry.code_view {
    Rsds(record) => Some(rsds_identity(record.debug_id.to_lower(), record.age))
    _ => None
  }
  let base = entry.base_of_image
  let size = entry.size_of_image.to_uint64()
  let ranges : Array[@model.Range] = if size != 0UL &&
    base <= 0xffffffffffffffffUL - size {
    [{ start: base, end: base + size, }]
  } else {
    []
  }
  { path: entry.name, base, ranges, build_id, }
}

///|
fn unwind_exception(
  dump : @dump.Dump,
  entries : Array[@dump.StreamEntry],
  modules : Array[@dump.Module],
  exception : @dump.Exception,
  context : @dump.Context,
  images : Array[Bytes],
) -> Array[@model.Frame] raise {
  guard dump.threads(entries) is Some(threads) &&
    @dump.find_thread_by_id(threads, exception.thread_id) is Some((_, thread)) &&
    dump.memory_map(entries) is Some(memory) else {
    return []
  }
  let store = @dump.symbol_store_new()
  for image in images {
    ignore(@dump.symbol_store_add_image(store, image))
  }
  let walk = dump.walk_thread_stack_with_symbols(
    memory,
    modules,
    None,
    thread,
    context,
    { max_frames: 64, max_scan_bytes: 0L, scan: false, },
    Some(store),
  )
  let frames : Array[@model.Frame] = []
  for index in 1..<walk.frames.length() {
    let frame = walk.frames[index]
    frames.push({
      address: frame.address,
      lookup_address: frame.lookup_address.unwrap_or(frame.address),
      kind: frame.kind,
    })
  }
  frames
}

///|
/// Decodes the exception thread and its frames in a Windows x64 Minidump.
/// The unwinder checks the image identity again against each dump module.
pub fn read_dump(
  data : Bytes,
  unwind_images~ : Array[Bytes] = [],
) -> @model.Dump raise {
  let dump = @dump.open_dump(data)
  let entries = dump.stream_directory()
  guard dump.system_info(entries) is Some(system) &&
    system.processor_architecture == 9 &&
    system.platform_id == 2U else {
    raise InvalidDump("expected a Windows x64 Minidump")
  }
  guard dump.exception(entries) is Some(exception) else {
    raise InvalidDump("missing Minidump exception stream")
  }
  let modules = match dump.modules(entries) {
    Some(list) => list.modules
    None => []
  }
  let context = dump.read_context(
    system.processor_architecture,
    exception.thread_context,
  ) catch {
    _ => None
  }
  let address = if exception.address != 0UL {
    exception.address
  } else if context is Some(Amd64(registers)) && registers.rip != 0UL {
    registers.rip
  } else {
    raise InvalidDump("missing Minidump exception address")
  }
  let frames : Array[@model.Frame] = [
    { address, lookup_address: address, kind: "fault", },
  ]
  if context is Some(Amd64(_) as registers) {
    // Optional stack streams can be truncated while the fault frame is intact.
    let callers = unwind_exception(
      dump, entries, modules, exception, registers, unwind_images,
    ) catch {
      _ => []
    }
    for frame in callers {
      frames.push(frame)
    }
  }
  {
    thread_id: exception.thread_id.to_uint64(),
    exception: @dump.exception_code_label(system.platform_id, exception.code),
    modules: modules.map(module_from_dump),
    frames,
  }
}
