///|
priv struct Mapping {
  path : BytesView
  range : @model.Range
  offset : UInt64
}

///|
priv struct MappedImage {
  base : UInt64
  link_base : UInt64
  segments : Array[Segment]
  build_id : String?
}

///|
priv struct ModuleGroup {
  entry : @model.Module
  image : MappedImage?
}

///|
fn read_mappings(note : BytesView) -> Array[Mapping] raise LinuxError {
  guard note.length() >= 16 else { raise InvalidCore("truncated NT_FILE") }
  let count = note.unsafe_read_uint64_le(0)
  let unit = note.unsafe_read_uint64_le(8)
  guard unit > 0 && count <= ((note.length() - 16) / 24).to_uint64() else {
    raise InvalidCore("invalid NT_FILE table")
  }
  let mappings = []
  let mut names = note[16 + count.to_int() * 24:]
  for i in 0..<count.to_int() {
    let at = 16 + i * 24
    let start = note.unsafe_read_uint64_le(at)
    let end = note.unsafe_read_uint64_le(at + 8)
    let offset = note.unsafe_read_uint64_le(at + 16)
    guard start < end &&
      offset <= MaxU64 / unit &&
      names.find(b"\x00") is Some(name_end) &&
      name_end > 0 else {
      raise InvalidCore("invalid NT_FILE mapping")
    }
    mappings.push({
      path: names[:name_end],
      range: { start, end, },
      offset: offset * unit,
    })
    names = names[name_end + 1:]
  }
  mappings.sort_by((a, b) => a.range.start.compare(b.range.start))
  mappings
}

///|
fn page_start(address : UInt64) -> UInt64 {
  address / 4096 * 4096
}

///|
async fn read_mapped_image(
  input : CoreInput,
  core_segments : Array[Segment],
  mapping : Mapping,
) -> MappedImage {
  let base = mapping.range.start
  guard memory_segment(core_segments, base) is Some(load) else {
    raise InvalidCore("missing image headers")
  }
  let header = read_image_header(memory_bytes(input, load, base, 64UL))
  guard header.program_offset <= MaxU64 - base else {
    raise InvalidCore("invalid mapped image program headers")
  }
  let table = memory_bytes(
    input,
    load,
    base + header.program_offset,
    header.program_count.to_uint64() * 56UL,
  )
  let segments = decode_segments(table, header.program_count)
  let link_base = image_header_address(segments)
  let mut build_id = None
  for segment in segments {
    if segment.kind != 4 || segment.address < link_base {
      continue
    }
    let shift = segment.address - link_base
    // A Build ID must come from this image's saved header mapping.
    guard shift <= mapping.range.end - base &&
      segment.file_size <= mapping.range.end - base - shift else {
      continue
    }
    let notes = read_notes(
      memory_bytes(input, load, base + shift, segment.file_size),
    ) catch {
      _ => continue
    }
    build_id = merge_build_id(notes, build_id) catch {
      _ => return { base, link_base, segments, build_id: None, }
    }
  }
  { base, link_base, segments, build_id, }
}

///|
fn mapping_matches(image : MappedImage, mapping : Mapping) -> Bool {
  for segment in image.segments {
    if segment.kind != 1 || segment.file_size == 0 {
      continue
    }
    let virtual_page = page_start(segment.address)
    let file_page = page_start(segment.offset)
    let link_page = page_start(image.link_base)
    guard virtual_page >= link_page &&
      mapping.range.start >= image.base &&
      mapping.offset >= file_page else {
      continue
    }
    let map_relative = mapping.range.start - image.base
    let image_relative = virtual_page - link_page
    let file_relative = mapping.offset - file_page
    guard image_relative <= map_relative &&
      map_relative - image_relative == file_relative &&
      segment.file_size <= MaxU64 - segment.offset else {
      continue
    }
    let end = segment.offset + segment.file_size
    let last_page = page_start(end - 1)
    if mapping.offset <= last_page &&
      mapping.range.end - mapping.range.start - 1 <=
      last_page - mapping.offset + 4095 {
      return true
    }
  }
  false
}

///|
fn new_group(mapping : Mapping, image : MappedImage?) -> ModuleGroup {
  {
    entry: {
      path: @utf8.decode_lossy(mapping.path, ignore_bom=false),
      base: mapping.range.start,
      ranges: [mapping.range],
      build_id: image.bind(image => image.build_id),
    },
    image,
  }
}

///|
async fn read_modules(
  input : CoreInput,
  segments : Array[Segment],
  note : BytesView,
) -> Array[@model.Module] {
  let active : Map[BytesView, ModuleGroup] = Map([])
  let modules = []
  for mapping in read_mappings(note) {
    if mapping.offset == 0 {
      let image = Some(read_mapped_image(input, segments, mapping)) catch {
        _ => None
      }
      let group = new_group(mapping, image)
      active[mapping.path] = group
      modules.push(group.entry)
      continue
    }
    match active.get(mapping.path) {
      Some(group) =>
        match group.image {
          Some(image) if !mapping_matches(image, mapping) =>
            modules.push(new_group(mapping, None).entry)
          _ => group.entry.ranges.push(mapping.range)
        }
      None => {
        let group = new_group(mapping, None)
        active[mapping.path] = group
        modules.push(group.entry)
      }
    }
  }
  modules
}
