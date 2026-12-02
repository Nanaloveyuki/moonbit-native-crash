///|
extern "c" fn fixture_prepare() -> Int32 = "moonbit_native_crash_fixture_prepare"

///|
extern "c" fn fixture_fault(build : Int32) = "moonbit_native_crash_fixture_fault"

///|
#inline(never)
pub fn crash_when_enabled(build : Int32) -> Unit {
  match fixture_prepare() {
    0 => ()
    1 => fixture_fault(build)
    _ => abort("Could not prepare the Windows crash fixture")
  }
}
