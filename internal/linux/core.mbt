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
fn memory_bytes(
  data : BytesView,
  segment : Segment,
  address : UInt64,
) -> BytesView raise LinuxError {
  guard includes(segment, address) else {
    raise InvalidCore("unmapped address")
  }
  let shift = address - segment.address
  guard shift < segment.file_size && segment.offset <= MaxU64 - shift else {
    raise InvalidCore("memory page was omitted from core")
  }
  region(data, segment.offset + shift, segment.file_size - shift)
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
fn stack_frames(
  data : BytesView,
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
    let bytes = memory_bytes(data, stack, fp) catch { _ => break }
    guard bytes.length() >= 16 else { break }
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
pub fn read_dump(input : Bytes) -> @model.Dump raise LinuxError {
  let data = input[:]
  let header = read_header(data)
  guard header.kind == 4 else { raise InvalidCore("expected an ELF core") }
  let segments = []
  let mut registers = None
  let mut signal = None
  let mut files = None
  for segment in read_segments(data, header) {
    if segment.kind == 1 && segment.memory_size > 0 {
      guard segment.file_size <= segment.memory_size &&
        segment.memory_size <= MaxU64 - segment.address else {
        raise InvalidCore("invalid PT_LOAD address range")
      }
      segments.push(segment)
    } else if segment.kind == 4 {
      for note in read_notes(region(data, segment.offset, segment.file_size)) {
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
    Some(note) => read_modules(data, segments, note)
    None => []
  }
  let exception = signal_name(signal.unwrap_or(registers.signal.to_uint()))
  {
    thread_id: registers.tid,
    exception,
    modules,
    frames: stack_frames(data, segments, registers),
  }
}
