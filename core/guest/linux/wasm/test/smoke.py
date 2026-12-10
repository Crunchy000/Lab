"""CPython for WASI in Wasmi on the core: each line is one thing that
guest/wasm.sh looks for."""
import hashlib
import json
import os
import sys
import sysconfig

print("wpy: version", sys.version.split()[0], sys.platform, sysconfig.get_platform())
print("wpy: listdir", sorted(os.listdir("/app")))
os.makedirs("/tmp/w", exist_ok=True)
with open("/tmp/w/a.txt", "w") as f:
    f.write("x" * 3000)
os.rename("/tmp/w/a.txt", "/tmp/w/b.txt")
print("wpy: files", os.path.getsize("/tmp/w/b.txt"), os.listdir("/tmp/w"))
print("wpy: modules", hashlib.sha256(b"abc").hexdigest()[:16], json.dumps([1, {"a": 2}]))
