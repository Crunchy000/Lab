#!/usr/bin/env bash
# On the Raspberry Pi 5, under Raspberry Pi OS: put the bare core's files
# (pi5/build.sh) on the boot partition and boot them once.
#
#   pi5/install.sh [OUT]            copy, then ask before rebooting
#   pi5/install.sh --no-reboot OUT  copy only
#
# Copies OUT/kernel8.img and OUT/stage.img to /boot/firmware/core/ and
# OUT/tryboot.txt to /boot/firmware/tryboot.txt, and sets aside
# /boot/firmware/core/log.bin for the core's log (pi5/sdlog.py prepare: a
# fresh run number in its first sector; the sectors it names go into
# core/cmdline.txt). Nothing else on the boot partition changes: config.txt,
# Linux's kernel and the device trees stay as they are. What ran is noted in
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
# The log's file, and where the core finds it (the firmware passes
# core/cmdline.txt to the core as /chosen/bootargs).
arg=$(sudo python3 "$here/sdlog.py" prepare "$boot/core/log.bin")
echo "$arg" | sudo tee "$boot/core/cmdline.txt" >/dev/null
run=${arg##*,}
test=$(cat "$out/test" 2>/dev/null || echo '?')
commit=$(git -C "$here" rev-parse HEAD 2>/dev/null || echo unknown)
sudo mkdir -p /var/lib/lab-pi5
printf '{"run": %s, "test": "%s", "commit": "%s", "installed": "%s"}\n' "$run" "$test" "$commit" "$(date -u +%FT%TZ)" \
  | sudo tee /var/lib/lab-pi5/pending.json >/dev/null
sync
echo "pi5: installed $test (run $run) in $boot/core (kernel8.img $(stat -c %s "$out/kernel8.img") bytes, stage.img $(stat -c %s "$out/stage.img") bytes)"
if (( reboot )); then
  echo "pi5: the next boot runs the bare core once, then the board resets into Linux."
  echo "     Its log goes to $boot/core/log.bin; back in Linux, pi5/report.sh (or the"
  echo "     lab-pi5-report service) checks and posts it. The debug UART at 115200 8N1"
  echo "     shows it live. Rebooting in 10 s (Ctrl-C to stop)."
  sleep 10
  sudo reboot '0 tryboot'
fi
