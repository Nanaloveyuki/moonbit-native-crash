///|
priv enum CoreInput {
  Memory(Bytes)
  Disk(@fs.File, UInt64)
}

///|
async fn CoreInput::read(
  self : CoreInput,
  offset : UInt64,
  size : UInt64,
) -> BytesView {
  match self {
    Memory(data) => region(data[:], offset, size)
    Disk(file, length) => {
      guard offset <= length && size <= length - offset && size <= 0x7fff_ffffUL else {
        raise InvalidCore("invalid core file range")
      }
      let bytes = file.read_exactly_at(
        size.to_int(),
        position=offset.reinterpret_as_int64(),
      )
      bytes[:]
    }
  }
}

///|
pub async fn read_dump(input : Bytes) -> @model.Dump {
  read_core(Memory(input))
}

///|
pub async fn read_dump_file(file : @fs.File) -> @model.Dump {
  let length = file.size()
  guard length >= 0L else { raise InvalidCore("invalid core length") }
  read_core(Disk(file, length.reinterpret_as_uint64()))
}
