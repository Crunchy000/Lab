# Archived: x86_64 guests

This project now targets high-assurance **Arm** VMs only. The x86_64 support is
kept here for reference and is not built or tested.

The last commit that built and tested it is `9def814` (PR #8). At that commit,
`guest/run.sh x86_64 [microvm|q35|pc]` and `guest/httpd.sh x86_64 ...` ran
the blk test and the picoserve server on QEMU `microvm` (virtio-mmio) and on
`q35` and `pc` (virtio-pci).

| File | What it was |
|---|---|
| `arch-x86_64.rs` | `guest/arch/x86_64.rs`: PVH entry, identity map of 4 GiB, long mode, COM1, `isa-debug-exit`, TSC calibrated against PIT channel 0 |
| `link-x86_64.ld` | `guest/link-x86_64.ld`: load at 1 MiB, with the PVH note |
| `pci.rs` | From `src/hw.rs`: the virtio-pci modern register layout and the bus-0 discovery (0xCF8/0xCFC config access, BAR sizing and placement) |

To bring it back, check out `9def814`. Forward-porting would also need these
`src/hw.rs` changes: the `x86_64` `platform` module (the microvm virtio-mmio
window and its DMA region) and the compiler-fence barriers.
