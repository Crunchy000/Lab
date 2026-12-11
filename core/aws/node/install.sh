#!/usr/bin/env bash
# Install a test node (lab-aws install runs this on n0..n2 over SSH, as root):
# the data volume, the Linux builds of sqlrep and objstore, the core's
# nightly bundle for this architecture, and the node agent as a service.
#
#   install.sh PRIVATE_IP DATA_VOLUME_ID RAW SOURCE_REF  < token
#
#   RAW (non-empty): the data volume is cut into three raw partitions,
#     /dev/lab-data-p1 (1 GiB, objstore), p2 (512 MiB, sqlrep), p3 (the
#     rest, fio); no filesystem, as on the core. Empty: one ext4 filesystem
#     on it, mounted at /var/lib/lab/data.
#   SOURCE_REF (non-empty): build sqlrep and objstore here from that commit
#     instead of taking the nightly release's lab-apps bundle.
set -euo pipefail
ip="$1" vol="$2" raw="${3:-}" src="${4:-}"
release="${LAB_RELEASE:-https://github.com/Crunchy000/Lab/releases/download/nightly}"
arch="$(uname -m)"
barch="$arch"; [[ $arch == aarch64 ]] && barch=arm64
mkdir -p /etc/lab /var/lib/lab /opt/lab/bin
umask 077
cat > /etc/lab/token
umask 022

# --- the data volume
dev=""
for _ in $(seq 60); do
  dev="$(readlink -f "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_${vol/-/}" 2>/dev/null || true)"
  [[ -b $dev ]] && break
  sleep 1
done
[[ -b $dev ]] || { echo "install: no device for $vol"; exit 1; }
if [[ -n $raw ]]; then
  if [[ ! -b ${dev}p3 ]]; then
    printf ',1GiB\n,512MiB\n,\n' | sfdisk -q -X gpt "$dev" || true
    partprobe "$dev" 2>/dev/null || partx -u "$dev" 2>/dev/null || true
    udevadm settle 2>/dev/null || true
    for _ in $(seq 20); do [[ -b ${dev}p3 ]] && break; sleep 0.5; done
  fi
  [[ -b ${dev}p3 ]] || { echo "install: no partitions on $dev"; exit 1; }
  for k in 1 2 3; do ln -sfn "${dev}p$k" "/dev/lab-data-p$k"; done
  mkdir -p /var/lib/lab/data
  echo "install: raw partitions $(ls -l /dev/lab-data-p* | awk '{print $9 "->" $11}' | tr '\n' ' ')"
else
  if ! mountpoint -q /var/lib/lab/data; then
    blkid "$dev" >/dev/null 2>&1 || mkfs.ext4 -q -L labdata "$dev"
    mkdir -p /var/lib/lab/data
    mount "$dev" /var/lib/lab/data
  fi
  echo "install: $dev mounted at /var/lib/lab/data"
fi

# --- sqlrep and objstore for Linux
if [[ -z $src ]]; then
  cd /tmp
  curl -fsSLO "$release/lab-apps-linux-$arch.tar.gz"
  curl -fsSLO "$release/SHA256SUMS-apps"
  sha256sum -c --ignore-missing SHA256SUMS-apps
  tar -C /opt/lab -xzf "lab-apps-linux-$arch.tar.gz"
  echo "install: apps from the nightly release, $(cat /opt/lab/APPS_COMMIT 2>/dev/null)"
else
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -q build-essential git pkg-config > /dev/null
  [[ -x /root/.cargo/bin/cargo ]] || curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal > /dev/null
  export PATH="/root/.cargo/bin:$PATH"
  rm -rf /opt/lab/src
  git clone -q "https://github.com/Crunchy000/Lab" /opt/lab/src
  git -C /opt/lab/src checkout -q "$src"
  host="$(rustc -vV | sed -n 's/host: //p')"
  (cd /opt/lab/src/core/guest/linux/sqlrep && cargo build --release -q --target "$host")
  (cd /opt/lab/src/core/guest/linux/objstore && cargo build --release -q --target "$host")
  cp "/opt/lab/src/core/guest/linux/sqlrep/target/$host/release/sqlrep" "/opt/lab/src/core/guest/linux/objstore/target/$host/release/objstore" /opt/lab/bin/
  git -C /opt/lab/src rev-parse HEAD > /opt/lab/APPS_COMMIT
  echo "install: apps built from $(cat /opt/lab/APPS_COMMIT)"
fi
/opt/lab/bin/sqlrep --help > /dev/null 2>&1 || true
[[ -x /opt/lab/bin/sqlrep && -x /opt/lab/bin/objstore ]] || { echo "install: no sqlrep or objstore"; exit 1; }

# --- the core's nightly bundle (the boot stage)
cd /opt/lab
if curl -fsSLO "$release/core-kvm-$barch.tar.gz" && curl -fsSL -o SHA256SUMS-core "$release/SHA256SUMS"; then
  sha256sum -c --ignore-missing SHA256SUMS-core
  rm -rf "core-kvm-$barch" && tar -xzf "core-kvm-$barch.tar.gz"
  echo "install: core bundle core-kvm-$barch, $(head -1 "core-kvm-$barch/COMMIT")"
else
  echo "install: WARNING: no core bundle for $barch in the nightly release (the boot stage will skip this node)"
fi

# --- the agent
cat > /etc/systemd/system/lab-agent.service <<EOF
[Unit]
Description=lab node agent (core/aws/node/labnode.py)
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 /opt/lab/aws/node/labnode.py agent --listen $ip:7999 --token-file /etc/lab/token --home /var/lib/lab
Restart=always
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable -q lab-agent
systemctl restart lab-agent
for _ in $(seq 50); do
  curl -sf -H "X-Lab-Token: $(cat /etc/lab/token)" "http://$ip:7999/ping" > /dev/null && { echo "install: agent up on $ip:7999, kvm: $([ -w /dev/kvm ] && echo yes || echo no)"; exit 0; }
  sleep 0.2
done
echo "install: the agent did not answer"; journalctl -u lab-agent --no-pager | tail -20; exit 1
