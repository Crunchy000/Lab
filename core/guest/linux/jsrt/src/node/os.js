// node:os, as a task sees its machine: one aarch64 core under the
// capability ABI, no network interfaces of its own.
const os = {
  EOL: "\n",
  devNull: "/dev/null",
  constants: { signals: {}, errno: {} },
  arch: () => "arm64",
  machine: () => "aarch64",
  platform: () => "linux",
  type: () => "Linux",
  release: () => "0.0.0-jsrt",
  version: () => "jsrt",
  hostname: () => "localhost",
  homedir: () => "/",
  tmpdir: () => "/tmp",
  endianness: () => "LE",
  availableParallelism: () => 1,
  cpus: () => [{ model: "aarch64", speed: 0, times: { user: 0, nice: 0, sys: 0, idle: 0, irq: 0 } }],
  loadavg: () => [0, 0, 0],
  uptime: () => Math.floor(performance.now() / 1000),
  freemem: () => 0,
  totalmem: () => 0,
  networkInterfaces: () => ({}),
  userInfo: () => ({ uid: 0, gid: 0, username: "jsrt", homedir: "/", shell: null }),
};
export default os;
export const {
  EOL, devNull, constants, arch, machine, platform, type, release, version, hostname, homedir, tmpdir,
  endianness, availableParallelism, cpus, loadavg, uptime, freemem, totalmem, networkInterfaces, userInfo,
} = os;
