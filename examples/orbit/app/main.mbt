///|
fn main raise {
  let runtime = @runtime.RuntimeOptions::new(
    label="main",
    bounds=@runtime.RuntimeBounds::new(width=560, height=320),
    initial_content=Html("<h1>Orbit native crash diagnostics</h1>"),
  )
  let window = @orbit.DesktopWindowOptions::new("Orbit crash example", runtime)
  let options = @orbit.DesktopOptions::new(windows=[window])
  @orbit.run_async(@moonview.MoonViewRuntimeFactory::new(), options, async fn() {
    @trigger.crash_when_enabled(1)
    @async.pause()
  })
}
