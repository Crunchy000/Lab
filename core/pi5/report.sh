#!/usr/bin/env bash
# Back in Linux after a bare core run (pi5/install.sh): read the core's log
# from the SD card, check it (pi5/check.sh), and post the result to GitHub
# as an issue. The lab-pi5-report service (pi5/setup-reporter.sh) runs this
# at every boot; it does nothing unless a run is pending.
#
#   pi5/report.sh            check and post the pending run, if any
#   pi5/report.sh --print    check and print it; post nothing
#
# Exit status: 0 posted (or nothing pending), 1 try again later (the
# network), 2 will not work until the setup changes (no token, refused).
#
# The token is read from /etc/lab-pi5/github-token (root only, 0600): a
# fine-grained token for the one repository, with Issues read and write and
# nothing else. It never goes on the boot partition or into a core image.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
state=${LAB_PI5_STATE:-/var/lib/lab-pi5}
conf=${LAB_PI5_CONF:-/etc/lab-pi5}
boot=${LAB_PI5_BOOT:-/boot/firmware}
[[ -d $boot ]] || boot=/boot
post=1
[[ ${1:-} == --print ]] && post=0

[[ -f $state/pending.json ]] || { echo "lab-pi5: no run pending"; exit 0; }
pending=$(cat "$state/pending.json")
field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get(sys.argv[2], ""))' "$1" "$2"; }
run=$(field "$pending" run)
test=$(field "$pending" test)
commit=$(field "$pending" commit)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if ! hdr=$(python3 "$here/sdlog.py" read "$boot/core/log.bin" "$tmp/log" 2>&1); then
  hdr='{"status": "missing"}'
fi
hrun=$(field "$hdr" run)
status=$(field "$hdr" status)

if [[ $hrun != "$run" ]]; then
  verdict="no log"
  body="The SD card log is not this run's (expected run $run, the card says: \`$hdr\`). Was pi5/install.sh run again before the reboot?"
elif [[ $status != done ]]; then
  verdict="no log"
  body="The core did not write its log (the header still says ARMED). Either the board did not boot the core (no \`sudo reboot '0 tryboot'\`, or the firmware refused tryboot.txt), the core stopped before its exit (the watchdog resets a core that stops for 15 s), or its SD card driver failed: the debug UART would say which."
else
  code=$(field "$hdr" code)
  dropped=$(field "$hdr" dropped)
  if "$here/check.sh" "$test" "$tmp/log" > "$tmp/check" 2>&1; then verdict="pass"; else verdict="FAIL"; fi
  {
    echo "Exit code $code. Checks (pi5/check.sh $test):"
    echo
    echo '```'
    cat "$tmp/check"
    echo '```'
    echo
    [[ $dropped != 0 ]] && echo "The log lost its first $dropped bytes (it keeps the newest 512 KiB)."
    echo "<details><summary>Console log ($(stat -c %s "$tmp/log") bytes)</summary>"
    echo
    echo '```'
    # GitHub takes 65536 characters a body: the log's end, where the result is.
    tail -c 55000 "$tmp/log" | tr -d '\000' | sed 's/```/` ` `/g'
    echo '```'
    echo '</details>'
  } > "$tmp/body"
  body=$(cat "$tmp/body")
fi

title="Pi 5 bare metal: $test, $verdict (run $run)"
body="$body

Commit \`$commit\`, installed $(field "$pending" installed), reported $(date -u +%FT%TZ) by pi5/report.sh on $(hostname)."

if (( ! post )); then
  echo "$title"; echo; echo "$body"
  exit 0
fi

[[ -r $conf/github-token ]] || { echo "lab-pi5: no token at $conf/github-token (pi5/setup-reporter.sh); not posting. pi5/report.sh --print shows the result."; exit 2; }
repo=$(cat "$conf/repo" 2>/dev/null || echo Crunchy000/Lab)
python3 -c 'import json,sys; print(json.dumps({"title": sys.argv[1], "body": sys.argv[2]}))' "$title" "$body" > "$tmp/issue.json"
for i in 1 2 3 4 5 6; do
  # The token reaches curl on its standard input, not its command line.
  code=$(printf 'header = "Authorization: Bearer %s"\n' "$(cat "$conf/github-token")" \
    | curl -sS -o "$tmp/resp" -w '%{http_code}' -K - \
        -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' \
        -X POST "https://api.github.com/repos/$repo/issues" --data-binary "@$tmp/issue.json") || code=000
  if [[ $code == 201 ]]; then
    url=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["html_url"])' "$tmp/resp")
    mkdir -p "$state/done"
    mv "$state/pending.json" "$state/done/$run.json"
    echo "lab-pi5: posted $title: $url"
    exit 0
  fi
  echo "lab-pi5: GitHub said $code: $(head -c 300 "$tmp/resp" 2>/dev/null)"
  # The token or the repository is wrong: trying again will not help.
  [[ $code == 401 || $code == 403 || $code == 404 || $code == 422 ]] && exit 2
  sleep $(( i * 10 ))
done
exit 1
