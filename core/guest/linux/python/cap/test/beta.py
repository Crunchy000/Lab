# A registry tenant for guest/pyhttp.sh: three requests to a run (reuse=3).
# Its /tmp (tmp=) lasts as long as the run: a file kept there counts the same.
COUNT = 0


def handle(request):
    global COUNT
    COUNT += 1
    with open("/tmp/n", "a") as f:
        f.write(".")
    with open("/tmp/n") as f:
        kept = len(f.read())
    return {"tenant": "beta", "count": COUNT, "kept": kept}
