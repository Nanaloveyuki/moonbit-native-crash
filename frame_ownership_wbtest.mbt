///|
fn mapped_module(path : String, start : UInt64, end : UInt64) -> @model.Module {
  { path, base: start, ranges: [{ start, end, }], build_id: Some("01"), }
}

///|
async test "overlapping modules preserve the address without attributing it to either build" {
  let left = mapped_module("left", 0x100UL, 0x140UL)
  let right = mapped_module("right", 0x120UL, 0x150UL)
  let frame : @model.Frame = {
    address: 0x140UL,
    lookup_address: 0x13fUL,
    kind: "return",
  }
  let cache : LoadedArtifacts = { images: Map([]), symbols: Map([]), }
  for modules in [[left, right], [right, left]] {
    let report = analyze_frame(None, cache, Linux, modules, frame)
    assert_eq(report.status, Unresolved)
    assert_eq(report.address, frame.address)
    assert_eq(report.lookup_address, frame.lookup_address)
    assert_eq(report.module_path, None)
    assert_eq(report.build_id, None)
    assert_eq(report.module_offset, None)
  }
  let at_end = { ..frame, lookup_address: 0x140UL, }
  let report = analyze_frame(None, cache, Linux, [left, right], at_end)
  assert_eq(report.status, MissingSymbols)
  assert_eq(report.module_path, Some("right"))
  assert_eq(report.module_offset, Some(0x20UL))
}
