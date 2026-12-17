# A registry tenant for guest/pyhttp.sh: an async handler, a layer on the
# shared CPython runtime.
import asyncio
import os

GREETING = os.environ.get("GREETING", "")


async def handle(request):
    if request.path == "/tmp":
        # A run's own /tmp (tmp=), in a layer built or read from the store.
        with open("/tmp/seen", "a") as f:
            f.write(".")
        with open("/tmp/seen") as f:
            return {"tenant": "alpha", "tmp": len(f.read())}
    if request.path != "/nosleep":
        await asyncio.sleep(0.01)
    return {"tenant": "alpha", "async": True, "greeting": GREETING, "path": request.path}
