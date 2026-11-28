# pi-boot: verified AArch64 loader + safe Rust unikernel for Raspberry Pi 5
# (also Pi 3/4; Pi 3 is what QEMU emulates).

BUILD   := build
KDIR    := kernel
KELF    := $(KDIR)/target/aarch64-unknown-none/release/kernel8
CLANG   ?= clang
LLD     ?= ld.lld
OBJCOPY ?= llvm-objcopy
PYTHON  ?= python3

.PHONY: all verify prove difftest kani test qemu-test run clean

all: $(BUILD)/kernel8.img

$(BUILD)/boot.elf: boot/boot.S boot/link.ld
	@mkdir -p $(BUILD)
	$(CLANG) --target=aarch64-none-elf -c boot/boot.S -o $(BUILD)/boot.o
	$(LLD) -T boot/link.ld $(BUILD)/boot.o -o $@

$(BUILD)/boot.bin: $(BUILD)/boot.elf
	$(OBJCOPY) -O binary $< $@

$(KELF): FORCE
	cd $(KDIR) && cargo build --release --target aarch64-unknown-none -p kernel8

$(BUILD)/kernel.bin: $(KELF)
	@mkdir -p $(BUILD)
	$(OBJCOPY) -O binary $< $@

$(BUILD)/kernel8.img: $(BUILD)/boot.bin $(BUILD)/kernel.bin tools/mkimage.py
	$(PYTHON) tools/mkimage.py $(BUILD)/boot.bin $(KELF) $(BUILD)/kernel.bin $@

# Everything that is machine checked.
verify: prove difftest kani

prove: $(BUILD)/boot.elf
	cd verify && $(PYTHON) prove_boot.py ../$(BUILD)/boot.elf

difftest: $(BUILD)/boot.elf
	cd verify && $(PYTHON) difftest.py ../$(BUILD)/boot.elf 200

kani:
	cd $(KDIR) && cargo kani -p hw && cargo kani -p unikernel

test:
	cd $(KDIR) && cargo test -p unikernel

qemu-test: $(BUILD)/kernel8.img
	tools/qemu-test.sh $<

run: $(BUILD)/kernel8.img
	qemu-system-aarch64 -M raspi3b -kernel $< -serial stdio -display none

clean:
	rm -rf $(BUILD) $(KDIR)/target verify/__pycache__

FORCE:
