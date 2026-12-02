///|
pub(all) struct Range {
  start : UInt64
  end : UInt64
}

///|
pub(all) struct Module {
  path : String
  base : UInt64
  ranges : Array[Range]
  build_id : String?
}

///|
pub(all) struct Frame {
  address : UInt64
  lookup_address : UInt64
  kind : String
}

///|
pub(all) struct Dump {
  thread_id : UInt64
  exception : String
  modules : Array[Module]
  frames : Array[Frame]
}

///|
pub(all) struct Location {
  function : String?
  file : String?
  line : Int32?
}
