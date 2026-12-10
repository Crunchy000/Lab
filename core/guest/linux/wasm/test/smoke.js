// QuickJS's engine for WASI in Wasmi on the core (guest/wasm.sh).
const t = now();
print("wjs: engine", typeof print, typeof now, [3, 1, 2].sort().join(","), (2n ** 70n).toString());
await Promise.resolve();
print("wjs: async", typeof t);
