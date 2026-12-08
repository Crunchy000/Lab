#!/usr/bin/env bash
# On the Raspberry Pi 5, under Raspberry Pi OS: put the bare core's files
# (pi5/build.sh) on the boot partition and boot them once.
#
#   pi5/install.sh [OUT]            copy, then ask before rebooting
#   pi5/install.sh --no-reboot OUT  copy only
#
# Copies OUT/kernel8.img and OUT/stage.img to /boot/firmware/core/ and
# OUT/tryboot.txt to /boot/firmware/tryboot.txt, and gives the run a fresh
# number: `ramlog=RUN` in core/cmdline.txt, which the core puts in the
# header of the log it leaves in RAM at exit (core/src/ramlog.rs). The first
# time, it also installs the overlay that keeps Linux off that RAM
# (pi5/lab-ramlog.dts: overlays/lab-ramlog.dtbo and `dtoverlay=lab-ramlog`
# at the end of config.txt). Nothing else on the boot partition changes, and
# the core itself never writes the card. What ran is noted in
# /var/lib/lab-pi5/pending.json, for pi5/report.sh after the run. Then `sudo reboot '0 tryboot'`: the firmware reads tryboot.txt
# for this one boot and starts the core, which resets the board when its
# test is over (or the watchdog does, 15 s after the core stops making
# progress). The next boot is Linux again, from config.txt.
set -euo pipefail
reboot=1
if [[ ${1:-} == --no-reboot ]]; then reboot=0; shift; fi
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/out}"
boot=/boot/firmware
[[ -d $boot ]] || boot=/boot
grep -q 'Raspberry Pi 5' /proc/device-tree/model 2>/dev/null || { echo "this is not a Raspberry Pi 5 ($(tr -d '\0' < /proc/device-tree/model 2>/dev/null || echo unknown))"; exit 1; }
for f in kernel8.img stage.img tryboot.txt; do
  [[ -f $out/$f ]] || { echo "no $out/$f: run pi5/build.sh first"; exit 1; }
done
mem_kib=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
(( mem_kib > 1536 * 1024 )) || { echo "the core needs RAM from 0x4000_0000 to 0x4800_0000 and up: a Pi 5 with 2 GB or more"; exit 1; }
sudo mkdir -p "$boot/core"
sudo cp "$out/kernel8.img" "$out/stage.img" "$boot/core/"
sudo cp "$out/tryboot.txt" "$boot/tryboot.txt"
# Linux must not use the log's RAM in the boot after the core's: the
# overlay that reserves it, once.
if ! cmp -s <(dtc -q -@ -I dts -O dtb "$here/lab-ramlog.dts" 2>/dev/null) "$boot/overlays/lab-ramlog.dtbo" 2>/dev/null; then
  command -v dtc >/dev/null || sudo apt-get install -y -q device-tree-compiler
  dtc -q -@ -I dts -O dtb -o /tmp/lab-ramlog.dtbo "$here/lab-ramlog.dts"
  sudo install -m 0644 /tmp/lab-ramlog.dtbo "$boot/overlays/lab-ramlog.dtbo"
  rm -f /tmp/lab-ramlog.dtbo
fi
if ! grep -qx 'dtoverlay=lab-ramlog' "$boot/config.txt"; then
  printf '\n# The bare core leaves its log in this RAM for Linux (core/pi5/README.md).\n[all]\ndtoverlay=lab-ramlog\n' | sudo tee -a "$boot/config.txt" >/dev/null
  echo "pi5: added dtoverlay=lab-ramlog to $boot/config.txt (keeps Linux off the core's RAM log)"
fi
# The run's number, which the core's log will carry (the firmware passes
# core/cmdline.txt to the core as /chosen/bootargs).
run=$(python3 -c 'import os; print(int.from_bytes(os.urandom(8), "little") | 1)')
echo "ramlog=$run" | sudo tee "$boot/core/cmdline.txt" >/dev/null
test=$(cat "$out/test" 2>/dev/null || echo '?')
# The commit it was built from: OUT/commit in a nightly bundle, else this checkout's.
commit=$(cat "$out/commit" 2>/dev/null || git -C "$here" rev-parse HEAD 2>/dev/null || echo unknown)
sudo mkdir -p /var/lib/lab-pi5
printf '{"run": %s, "test": "%s", "commit": "%s", "installed": "%s"}\n' "$run" "$test" "$commit" "$(date -u +%FT%TZ)" \
  | sudo tee /var/lib/lab-pi5/pending.json >/dev/null
sync
echo "pi5: installed $test (run $run) in $boot/core (kernel8.img $(stat -c %s "$out/kernel8.img") bytes, stage.img $(stat -c %s "$out/stage.img") bytes)"
if (( reboot )); then
  echo "pi5: the next boot runs the bare core once, then the board resets into Linux."
  echo "     It leaves its log in RAM; back in Linux, pi5/report.sh (or the"
  echo "     lab-pi5-report service) reads, checks and posts it. The debug UART at"
  echo "     115200 8N1 shows it live. Rebooting in 10 s (Ctrl-C to stop)."
  sleep 10
  sudo reboot '0 tryboot'
fi
