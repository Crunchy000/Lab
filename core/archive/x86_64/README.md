# Archived: x86 PCI without ECAM

The x86-64 guests are back in the tree (`guest/arch/x86_64.rs`,
`guest/link-x86_64.ld`, `guest/run.sh x86_64`), on QEMU `-M q35`, whose
PCI host has a memory-mapped configuration space (ECAM) like aarch64
`virt`'s. What is left here is the one piece that port does not use.

| File | What it was |
|---|---|
| `pci.rs` | From `src/hw.rs` at commit `9def814` (PR #8): the virtio-pci modern register layout and bus-0 discovery through the legacy configuration ports (0xCF8/0xCFC), with BAR sizing and placement, as QEMU `-M pc` and `microvm` without `pcie=on` need |

It is kept for reference and is not built or tested.
