///|
priv struct Registers {
  tid : UInt64
  signal : UInt16
  rip : UInt64
  rsp : UInt64
  rbp : UInt64
}

///|
fn read_registers(status : BytesView) -> Registers raise LinuxError {
  guard status.length() >= 328 else {
    raise InvalidCore("truncated x86-64 NT_PRSTATUS")
  }
  // The x86-64 general register set starts at byte 112 of elf_prstatus.
  {
    tid: status.unsafe_read_uint32_le(32).to_uint64(),
    signal: status.unsafe_read_uint16_le(12),
    rip: status.unsafe_read_uint64_le(112 + 16 * 8),
    rsp: status.unsafe_read_uint64_le(112 + 19 * 8),
    rbp: status.unsafe_read_uint64_le(112 + 4 * 8),
  }
}

///|
fn signal_name(signal : UInt32) -> String {
  match signal {
    0 => "unknown signal"
    3 => "SIGQUIT"
    4 => "SIGILL"
    5 => "SIGTRAP"
    6 => "SIGABRT"
    7 => "SIGBUS"
    8 => "SIGFPE"
    11 => "SIGSEGV"
    24 => "SIGXCPU"
    25 => "SIGXFSZ"
    31 => "SIGSYS"
    _ => "signal \{signal}"
  }
}

///|
fn includes(segment : Segment, address : UInt64) -> Bool {
  address >= segment.address && address - segment.address < segment.memory_size
}

///|
async fn memory_bytes(
  input : CoreInput,
  segment : Segment,
  address : UInt64,
  size : UInt64,
) -> BytesView {
  guard includes(segment, address) else {
    raise InvalidCore("unmapped address")
  }
  let shift = address - segment.address
  guard shift <= segment.file_size &&
    size <= segment.file_size - shift &&
    segment.offset <= MaxU64 - shift else {
    raise InvalidCore("memory page was omitted from core")
  }
  input.read(segment.offset + shift, size)
}

///|
fn memory_segment(segments : Array[Segment], address : UInt64) -> Segment? {
  for lo = 0, hi = segments.length(); lo < hi; {
    let mid = lo + (hi - lo) / 2
    if segments[mid].address <= address {
      continue mid + 1, hi
    }
    continue lo, mid
  } nobreak {
    match segments.get(lo - 1) {
      Some(segment) if includes(segment, address) => Some(segment)
      _ => None
    }
  }
}

///|
async fn stack_frames(
  input : CoreInput,
  segments : Array[Segment],
  registers : Registers,
) -> Array[@model.Frame] {
  let frames : Array[@model.Frame] = [
    { address: registers.rip, lookup_address: registers.rip, kind: "fault", },
  ]
  guard memory_segment(segments, registers.rsp) is Some(stack) &&
    (stack.flags & 2) != 0 else {
    return frames
  }
  // Walk only saved frame records in the faulting thread's stack segment.
  for fp = registers.rbp; fp >= registers.rsp &&
     (fp & 7) == 0 &&
     frames.length() < 64; {
    let bytes = memory_bytes(input, stack, fp, 16UL) catch { _ => break }
    let next = bytes.unsafe_read_uint64_le(0)
    let address = bytes.unsafe_read_uint64_le(8)
    guard address > 0 &&
      memory_segment(segments, address - 1) is Some(segment) &&
      (segment.flags & 1) != 0 else {
      break
    }
    frames.push({ address, lookup_address: address - 1, kind: "frame-pointer", })
    guard next > fp && next - fp >= 16 else { break }
    continue next
  }
  frames
}

///|
async fn read_core(input : CoreInput) -> @model.Dump {
  let header = read_header(input.read(0UL, 64UL))
  guard header.kind == 4 else { raise InvalidCore("expected an ELF core") }
  let program_count = if header.program_count == ExtendedProgramCount {
    guard header.section_offset >= 64UL && header.section_entry_size == 64 else {
      raise InvalidCore(
        "missing section zero for extended program-header count",
      )
    }
    // Linux stores the actual count in section zero's sh_info when e_phnum is PN_XNUM.
    let section = input.read(header.section_offset, 64UL)
    let count = section.unsafe_read_uint32_le(44)
    guard section.unsafe_read_uint32_le(4) == 0U &&
      count >= 0xffffU &&
      count <= 0x7fff_ffffU / 56U else {
      raise InvalidCore("invalid extended program-header count")
    }
    count.reinterpret_as_int()
  } else {
    header.program_count
  }
  let records = input.read(
    header.program_offset,
    program_count.to_uint64() * 56UL,
  )
  let segments = []
  let mut registers = None
  let mut signal = None
  let mut files = None
  for segment in decode_segments(records, program_count) {
    if segment.kind == 1 && segment.memory_size > 0 {
      guard segment.file_size <= segment.memory_size &&
        segment.memory_size <= MaxU64 - segment.address else {
        raise InvalidCore("invalid PT_LOAD address range")
      }
      segments.push(segment)
    } else if segment.kind == 4 {
      for note in read_notes(input.read(segment.offset, segment.file_size)) {
        if note.name.equal_to_bytes(b"CORE\x00") {
          match note.kind {
            1 if registers is None =>
              registers = Some(read_registers(note.desc))
            0x53494749 if signal is None && note.desc.length() >= 4 =>
              signal = Some(note.desc.unsafe_read_uint32_le(0))
            0x46494c45 if files is None => files = Some(note.desc)
            _ => ()
          }
        }
      }
    }
  }
  guard registers is Some(registers) else {
    raise InvalidCore("missing NT_PRSTATUS for faulting thread")
  }
  segments.sort_by((a, b) => a.address.compare(b.address))
  for i in 1..<segments.length() {
    let previous = segments[i - 1]
    guard segments[i].address >= previous.address + previous.memory_size else {
      raise InvalidCore("overlapping PT_LOAD ranges")
    }
  }
  let modules = match files {
    Some(note) => read_modules(input, segments, note)
    None => []
  }
  let exception = signal_name(signal.unwrap_or(registers.signal.to_uint()))
  {
    thread_id: registers.tid,
    exception,
    modules,
    frames: stack_frames(input, segments, registers),
  }
}
