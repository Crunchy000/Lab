// node:process: the global `process` (set up in the prelude).
const p = globalThis.process;
export default p;
export const { env, argv, platform, arch, version, versions, pid, nextTick, hrtime, cwd, uptime, memoryUsage, emitWarning, exit } = p;
