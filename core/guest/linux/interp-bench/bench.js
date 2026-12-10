// The same five workloads as bench.py, line for line, for QuickJS native
// and in Wasm (guest/interp-bench.sh), run by jsrun (print and now only).
// Each prints "bench NAME MS RESULT"; the result must match across runs.
const scale = 1;

function fib(n) {
  return n < 2 ? n : fib(n - 1) + fib(n - 2);
}

function nbody(steps) {
  let x = 1.0, v = 0.0, dt = 0.001, e = 0.0;
  for (let i = 0; i < steps; i++) {
    const a = -x;
    v += a * dt;
    x += v * dt;
    e = 0.5 * v * v + 0.5 * x * x;
  }
  return Math.round(e * 1e6) / 1e6;
}

function sort(n) {
  let s = 12345;
  const a = [];
  for (let i = 0; i < n; i++) {
    s = (s * 69069 + 1) % 4294967296;
    a.push(s);
  }
  a.sort((p, q) => p - q);
  return a[n >> 1];
}

function words(n) {
  const counts = new Map();
  for (let i = 0; i < n; i++) {
    const w = "w" + (i % 1000);
    counts.set(w, (counts.get(w) || 0) + 1);
  }
  return counts.size;
}

function jsonrt(n) {
  const doc = [];
  for (let i = 0; i < n; i++) doc.push({ id: i, name: "item" + i, tags: ["a", "b"], v: i * 0.5 });
  return JSON.parse(JSON.stringify(doc)).length;
}

let total = 0;
for (const [name, f, arg] of [["fib", fib, 22 + scale], ["float", nbody, 100000 * scale],
                              ["sort", sort, 50000 * scale], ["dict", words, 100000 * scale],
                              ["json", jsonrt, 5000 * scale]]) {
  const t = now();
  const r = f(arg);
  const ms = now() - t;
  total += ms;
  print("bench", name, ms.toFixed(1), r);
}
print("bench total", total.toFixed(1));
