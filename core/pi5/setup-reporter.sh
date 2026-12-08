#!/usr/bin/env bash
# On the Raspberry Pi 5, once: install the service that posts each bare core
# run's result to GitHub when the Pi is back in Linux (pi5/report.sh).
#
#   pi5/setup-reporter.sh [REPO]        REPO: owner/name, default Crunchy000/Lab
#
# Asks for a fine-grained GitHub token (github.com, Settings, Developer
# settings, Fine-grained tokens): repository access "Only select
# repositories" with just REPO, permission Issues: Read and write, nothing
# else. It is kept in /etc/lab-pi5/github-token, readable by root only, and
# used only by report.sh. Run again to replace it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="${1:-Crunchy000/Lab}"
lib=/usr/local/lib/lab-pi5

sudo install -d -m 0755 "$lib"
sudo install -m 0755 "$here/report.sh" "$here/check.sh" "$lib/"
sudo install -m 0644 "$here/ramlog.py" "$lib/"
sudo install -d -m 0700 /etc/lab-pi5
echo "$repo" | sudo tee /etc/lab-pi5/repo >/dev/null

if sudo test -s /etc/lab-pi5/github-token && [[ ${REPLACE_TOKEN:-} != 1 ]]; then
  echo "lab-pi5: keeping the token already in /etc/lab-pi5/github-token (REPLACE_TOKEN=1 to change it)"
else
  read -rsp "Fine-grained token for $repo (Issues: read and write): " token; echo
  [[ -n $token ]] || { echo "no token given"; exit 1; }
  (umask 077; printf '%s' "$token" | sudo tee /etc/lab-pi5/github-token >/dev/null)
  sudo chmod 0600 /etc/lab-pi5/github-token
  unset token
fi

sudo install -m 0644 "$here/lab-pi5-report.service" /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable lab-pi5-report.service
echo "lab-pi5: installed. After each run (pi5/install.sh), the next boot posts the result to $repo's issues."
echo "         journalctl -u lab-pi5-report shows what it did."
