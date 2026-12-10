# The same five workloads as bench.js, line for line, for CPython native
# and in Wasm (guest/interp-bench.sh). Each prints "bench NAME MS RESULT";
# the result must match across runs.
import json
import sys
import time

now = lambda: time.perf_counter() * 1000


def fib(n):
    return n if n < 2 else fib(n - 1) + fib(n - 2)


def nbody(steps):
    # Two bodies on a spring: floats and attribute-free arithmetic.
    x, v, dt, e = 1.0, 0.0, 0.001, 0.0
    for _ in range(steps):
        a = -x
        v += a * dt
        x += v * dt
        e = 0.5 * v * v + 0.5 * x * x
    return round(e, 6)


def sort(n):
    s, a = 12345, []
    for _ in range(n):
        s = (s * 69069 + 1) % 4294967296
        a.append(s)
    a.sort()
    return a[n // 2]


def words(n):
    counts = {}
    for i in range(n):
        w = "w" + str(i % 1000)
        counts[w] = counts.get(w, 0) + 1
    return len(counts)


def jsonrt(n):
    doc = [{"id": i, "name": "item" + str(i), "tags": ["a", "b"], "v": i * 0.5} for i in range(n)]
    return len(json.loads(json.dumps(doc)))


def main(scale):
    total = 0
    for name, f, arg in [("fib", fib, 22 + scale), ("float", nbody, 100000 * scale),
                         ("sort", sort, 50000 * scale), ("dict", words, 100000 * scale),
                         ("json", jsonrt, 5000 * scale)]:
        t = now()
        r = f(arg)
        ms = now() - t
        total += ms
        print("bench", name, round(ms, 1), r)
    print("bench total", round(total, 1))


main(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
