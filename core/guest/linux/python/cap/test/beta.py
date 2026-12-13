# A registry tenant for guest/pyhttp.sh: three requests to a run (reuse=3).
COUNT = 0


def handle(request):
    global COUNT
    COUNT += 1
    return {"tenant": "beta", "count": COUNT}
