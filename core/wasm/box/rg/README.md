# rg: ripgrep for rbox

ripgrep 16.0.0's `crates/core` (the `rg` program), from crates.io, as a
library for rbox's `rg` applet. ripgrep is by Andrew Gallant, dual-licensed
MIT or Unlicense (COPYING, LICENSE-MIT, UNLICENSE). Its search engine comes
from crates.io as usual (grep, ignore, ...); only the program is here.

Changes, each marked `rbox:` in the source:

* `src/main.rs` became `src/lib.rs`, with `uumain(args) -> i32`; the
  arguments come from the applet (`cli_args`) instead of the process, whose
  argv[0] may be `rbox`.
* One thread: a WASI task has one, so the parallel walker is never used.
* stdin: WASI cannot say whether stdin is a pipe, and the lab gives a task
  empty stdin when nothing is piped, so `rg PATTERN` with no path reads
  stdin once and searches it if it is not empty (otherwise `./`).

PCRE2 (`-P`) is not built.
