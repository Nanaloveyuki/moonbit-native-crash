///|
fn file_index(counts : ArrayView[UInt16]) -> UInt16 {
  let files = counts
    .iter()
    .fold(init=0UL, (total, count) => total + count.to_int().to_uint64())
  (files % 65536UL).to_uint16()
}

///|
fn dbi_index_record(
  counts : ArrayView[UInt16],
  prefix_size : Byte,
  suffix : Bytes,
  index_for : (Int32) -> UInt16,
) -> Bytes {
  let start = 64 + prefix_size.to_int()
  let table_size = 4 + 4 * counts.length()
  let data : FixedArray[Byte] = FixedArray::make(
    start + table_size + suffix.length(),
    0x5a,
  )
  data.unsafe_write_uint32_le(24, prefix_size.to_uint())
  data.unsafe_write_uint32_le(28, 0)
  data.unsafe_write_uint32_le(32, 0)
  data.unsafe_write_uint32_le(
    36,
    (table_size + suffix.length()).reinterpret_as_uint(),
  )
  data.unsafe_write_uint16_le(start, counts.length().to_uint16())
  data.unsafe_write_uint16_le(start + 2, file_index(counts))
  for index, count in counts {
    data.unsafe_write_uint16_le(start + 4 + 2 * index, index_for(index))
    data.unsafe_write_uint16_le(
      start + 4 + 2 * (counts.length() + index),
      count,
    )
  }
  data.blit_from_bytes(start + table_size, suffix, 0, suffix.length())
  Bytes::from_array(data)
}

///|
test "DBI normalization changes only source indices across 16-bit wrap" {
  @qc.check(
    (input : (Array[UInt16], Byte, Bytes, Bool)) => {
      let (sample, prefix, suffix, wide) = input
      let counts : Array[UInt16] = [0, 65535, 2]
      if wide {
        counts.append(Array::make(257, 0))
      }
      counts.append(sample)
      let input = dbi_index_record(counts, prefix, suffix, index => {
        file_index(counts[:index])
      })
      let expected = dbi_index_record(counts, prefix, suffix, index => {
        index.to_uint16()
      })
      normalize_msvc_file_indices(input) == Some(expected)
    },
    observe=case => [@qc.classify(case.3, "16-bit ordinal above 255")],
    count=128,
    max_size=25,
    max_shrinks=50,
    seed=0x4442495f494e4458UL,
  )
}

///|
test "DBI rejects incorrect cumulative indices and truncated declared source info" {
  @qc.check(
    (input : (Array[UInt16], Byte, Bytes, Byte)) => {
      let (sample, prefix, suffix, ordinal) = input
      let counts : Array[UInt16] = [65535, 2]
      counts.append(sample)
      let incorrect = ordinal.to_int() % counts.length()
      let input = dbi_index_record(counts, prefix, suffix, index => {
        let expected = file_index(counts[:index])
        if index == incorrect {
          expected + 1
        } else {
          expected
        }
      })
      let full_record = dbi_index_record(counts, prefix, suffix, index => {
        file_index(counts[:index])
      })
      let short_record = full_record[:full_record.length() - 1].to_owned()
      normalize_msvc_file_indices(input) is None &&
      normalize_msvc_file_indices(short_record) is None
    },
    count=128,
    max_size=25,
    max_shrinks=50,
    seed=0x4442495f424f554eUL,
  )
}

///|
fn global_refs_record(
  prefix : Bytes,
  refs : Array[UInt32],
  declared : UInt32,
) -> Bytes {
  let data : FixedArray[Byte] = FixedArray::make(
    prefix.length() + 4 + 4 * refs.length(),
    0,
  )
  data.blit_from_bytes(0, prefix, 0, prefix.length())
  data.unsafe_write_uint32_le(prefix.length(), declared)
  for index, value in refs {
    data.unsafe_write_uint32_le(prefix.length() + 4 + 4 * index, value)
  }
  Bytes::from_array(data)
}

///|
test "global-reference normalization is exact and idempotent for whole words" {
  @qc.check(
    (input : (Bytes, Array[UInt32], UInt32)) => {
      let (prefix, refs_sample, first) = input
      let refs = [first]
      refs.append(refs_sample)
      let count = refs.length().reinterpret_as_uint()
      let input = global_refs_record(prefix, refs, count * 4U)
      let expected = global_refs_record(prefix, refs, count)
      let wrong_size = global_refs_record(prefix, refs, count * 4U + 1U)
      let partial_word = input[:input.length() - 1].to_owned()
      let content_end = prefix.length().to_uint64()
      normalize_msvc_global_refs(input, content_end) == expected &&
      normalize_msvc_global_refs(expected, content_end) == expected &&
      normalize_msvc_global_refs(wrong_size, content_end) == wrong_size &&
      normalize_msvc_global_refs(partial_word, content_end) == partial_word &&
      normalize_msvc_global_refs(input, 0xffff_ffff_ffff_ffffUL) == input
    },
    count=128,
    max_size=40,
    max_shrinks=50,
    seed=0x4442495f52454653UL,
  )
}
