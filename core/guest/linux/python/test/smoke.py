"""CPython on the core: the parts a script uses, each printing one line
that guest/python.sh looks for."""
import asyncio
import decimal
import hashlib
import json
import os
import platform
import socket
import sys
import threading
import time
import zlib

t0 = time.perf_counter()
print("py: version", sys.version.split()[0], sys.platform, platform.machine())

# The container's files: the base tar is read-only, writes go to the overlay.
with open("/etc/motd") as f:
    print("py: base file", len(f.read()) > 0)
os.makedirs("/tmp/py", exist_ok=True)
with open("/tmp/py/a.txt", "w") as f:
    f.write("line\n" * 1000)
os.rename("/tmp/py/a.txt", "/tmp/py/b.txt")
print("py: overlay", os.path.getsize("/tmp/py/b.txt"), sorted(os.listdir("/tmp/py")))

# Threads (the core's own, over the verified thread table).
out = []
lock = threading.Lock()
def work(n):
    s = sum(range(n))
    with lock:
        out.append(s)
ts = [threading.Thread(target=work, args=(10000 * i,)) for i in range(4)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print("py: threads", sorted(out))

# asyncio: its event loop wakes itself through a socket pair, and sleeps in epoll.
async def main():
    async def w(i):
        await asyncio.sleep(0.01 * i)
        return i
    return await asyncio.gather(*(w(i) for i in range(5)))
print("py: asyncio", asyncio.run(main()))

a, b = socket.socketpair()
a.sendall(b"ping")
print("py: socketpair", b.recv(10))
a.close()
print("py: socketpair eof", b.recv(10))

# Modules built in (no shared objects on the core).
print("py: modules", hashlib.sha256(b"abc").hexdigest()[:16], len(zlib.compress(b"a" * 10000)),
      decimal.Decimal("1.1") + decimal.Decimal("2.2"), json.dumps({"k": [1, 2]}))
print("py: done in", round((time.perf_counter() - t0) * 1000), "ms")
