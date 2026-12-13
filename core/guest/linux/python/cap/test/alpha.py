# A registry tenant for guest/pyhttp.sh: an async handler, a layer on the
# shared CPython runtime.
import asyncio
import os

GREETING = os.environ.get("GREETING", "")


async def handle(request):
    if request.path != "/nosleep":
        await asyncio.sleep(0.01)
    return {"tenant": "alpha", "async": True, "greeting": GREETING, "path": request.path}
