# isla-walkcheck (experimental, not in CI)

`walkcheck.rs` is an Isla front end that runs Arm's own translation function,
`AArch64_TranslateAddress` from the Sail Armv8.5-A model, on the page tables
`mmu::build` produces, with a symbolic virtual address, and asks Z3 whether
any address violates the isolation policy. The goal is to remove "the
hardware walk matches `mmu::walk`" from the trusted list.

Status: it builds against Isla and runs, but a single 2 MiB region already
forks into several hundred symbolic paths and did not finish within minutes,
so no result yet. Next steps: pin more of the model's configuration (feature
registers, `HCR_EL2`, `SCR_EL3`), or abstract the parts of the walk that do
not depend on our tables.

To try it: build [Isla](https://github.com/rems-project/isla), copy
`walkcheck.rs` to `src/` there and add a `[[bin]]` for `isla-walkcheck`. It
needs `isla-snapshots/armv8p5.ir`, a libz3, and `tables.txt` (one
`address value` hex pair per line: the level-1 table at `0x4001_0000`
and the level-2 table at `0x4001_1000`, as `mmu::build` makes them).
