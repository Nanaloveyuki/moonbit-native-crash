///|
test "QuickCheck ELF notes decode to the original ordered records" {
  @qc.check(
    (records : Array[(Bytes, UInt32, Bytes)]) => {
      let writer = @reader.BinaryWriter::new()
      for record in records {
        let (name, kind, description) = record
        elf_write(writer, build_note(name, kind, description))
      }
      let decoded = read_notes(writer.to_bytes()[:])
      if decoded.length() != records.length() {
        return false
      }
      for i, (name, kind, description) in records {
        let note = decoded[i]
        if !note.name.equal_to_bytes(name) ||
          note.kind != kind ||
          !note.desc.equal_to_bytes(description) {
          return false
        }
      }
      true
    },
    seed=0x454c_4600_0000_0001UL,
    count=192,
    max_size=24,
    max_shrinks=64,
    observe=records => {
      [
        @qc.classify(records.is_empty(), "empty note list"),
        @qc.classify(records.length() > 1, "multiple notes"),
        @qc.classify(
          records.any(record => record.0.length() % 4 != 0),
          "padded owner",
        ),
        @qc.classify(
          records.any(record => record.2.length() % 4 != 0),
          "padded description",
        ),
      ]
    },
  )
}

///|
test "QuickCheck ELF notes reject an incomplete body after a complete header" {
  @qc.check(
    (sample : (Bytes, UInt32, Bytes, UInt32)) => {
      let (name, kind, description, selector) = sample
      let prefix = build_note(b"TRACE\x00", 1, b"\x01")
      let tail = build_note(name, kind, description + b"\x00")
      let cut = 12 +
        (selector % (tail.length() - 12).reinterpret_as_uint()).reinterpret_as_int()
      let incomplete = prefix + tail[:cut].to_owned()
      let result = Ok(read_notes(incomplete[:])) catch { error => Err(error) }
      result is Err(InvalidElf("truncated ELF note"))
    },
    seed=0x454c_4600_0000_0002UL,
    count=192,
    max_size=24,
    max_shrinks=64,
  )
}
