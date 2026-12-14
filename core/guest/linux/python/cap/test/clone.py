# A template for clones (guest/clone.sh), on the capability ABI: set up
# once, freeze (task_freeze, through _lab), and every run starts here again
# from a copy-on-write image of this memory.
import _lab, hashlib, os, random, sys, time

t0 = time.monotonic()
# Work done once, in the template: every run sees it, none pays for it.
table = {i: hashlib.sha256(str(i).encode()).hexdigest() for i in range(2000)}
state = {"runs": 0}
print(f"py: template ready, {len(table)} entries at={time.monotonic() * 1000:.1f}", flush=True)

r = _lab.freeze()  # freeze here; each clone resumes here with 0
if r != 0:
    print(f"py: task_freeze failed: errno {r}", flush=True)
    sys.exit(1)

# A run: fresh from the template, whatever the runs before it did.
random.seed()
token = os.urandom(8).hex()
state["runs"] += 1
big = bytearray(1 << 20)  # fresh memory reads as zeros
big[::4096] = b"x" * len(big[::4096])
leftover = "mark" in state  # what a run before this one left in memory
state["mark"] = token
ok = table[1234] == hashlib.sha256(b"1234").hexdigest()
print(f"py: run runs={state['runs']} leftover={leftover} zero={big[1] == 0} table={ok} token={token} at={time.monotonic() * 1000:.1f}", flush=True)
# Straight out: an interpreter's teardown would touch (so copy) most of
# its objects' pages, for nothing, since the run is discarded anyway.
sys.stdout.flush()
os._exit(0)
