///|
let usage : String =
  #|Usage: moon run cmd --target native -- <command>
  #|
  #|  pack <new-bundle-dir> <image> <symbols> [<image> <symbols> ...]
  #|  verify <bundle-dir>
  #|  analyze [<bundle-dir>] <dump-file>

///|
async fn run(args : ArrayView[String]) -> Unit {
  match args {
    ["pack", directory, .. files] if files.length() >= 2 &&
      files.length() % 2 == 0 => {
      let pairs : Array[@crash.SymbolPair] = []
      for i in 0..<(files.length() / 2) {
        pairs.push({ image: files[2 * i], symbols: files[2 * i + 1], })
      }
      let bundle = @crash.pack(directory, pairs)
      println(@json.to_json(bundle.manifest).stringify(indent=2))
    }
    ["verify", directory] => {
      let bundle = @crash.Bundle::open(directory)
      bundle.verify()
      println("Verified \{bundle.manifest.entries.length()} module(s).")
    }
    ["analyze", directory, dump] => {
      let bundle = @crash.Bundle::open(directory)
      let report = @crash.analyze_file(dump, bundle~)
      println(@json.to_json(report).stringify(indent=2))
    }
    ["analyze", dump] => {
      let report = @crash.analyze_file(dump)
      println(@json.to_json(report).stringify(indent=2))
    }
    ["-h"] | ["--help"] => println(usage)
    _ => {
      @stdio.stderr.write(usage + "\n")
      @env.exit(2)
    }
  }
}

///|
async fn main {
  let args = @env.args()
  run(args[1:]) catch {
    error => {
      @stdio.stderr.write("moonbit-native-crash: \{error}\n")
      @env.exit(1)
    }
  }
}
