#!/usr/bin/env python3
"""The seed corpus kept in the repository: `seeds/<target>.b64`, one input
per line in base64, a small set of inputs that reaches every line the
target reaches (so `coverage.sh` on a fresh checkout shows the coverage
this directory claims, and a new machine does not start from nothing).

  seeds.py unpack [target...]   add each seed to corpus/<target>/ (run.sh and
                                coverage.sh do this first)
  seeds.py pack [target...]     replace seeds/<target>.b64 with a set-cover
                                minimised copy of corpus/<target>/ (needs the
                                libFuzzer build of run.sh)

A seed under a comment line is written by hand and kept by `pack` as it is:
an input that reaches a line libFuzzer cannot tell apart from another (the
optimiser merged their code, so no counter is new there), which the
minimised set would drop. The comment says which line and why.

With no target named, every target that has seeds (unpack) or a corpus (pack).
"""
import base64
import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))


def targets(named, where):
    if named:
        return named
    if where == "seeds":
        return sorted(f[:-4] for f in os.listdir(os.path.join(HERE, "seeds")) if f.endswith(".b64"))
    return sorted(os.listdir(os.path.join(HERE, "corpus")))


def unpack(names):
    for t in targets(names, "seeds"):
        src = os.path.join(HERE, "seeds", t + ".b64")
        if not os.path.exists(src):
            continue
        out = os.path.join(HERE, "corpus", t)
        os.makedirs(out, exist_ok=True)
        for line in open(src):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            data = base64.b64decode(line)
            # libFuzzer names an input by its SHA-1: the same input is one file.
            path = os.path.join(out, hashlib.sha1(data).hexdigest())
            if not os.path.exists(path):
                with open(path, "wb") as f:
                    f.write(data)


def pinned(path):
    """The hand-written seeds of a seeds file: (comment, line) pairs."""
    out, note = [], None
    if os.path.exists(path):
        for line in open(path):
            line = line.rstrip("\n")
            if line.startswith("#"):
                note = line
            elif line and note:
                out.append((note, line))
                note = None
    return out


def pack(names):
    triple = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, cwd=HERE).stdout
    triple = next(l.split(": ")[1] for l in triple.splitlines() if l.startswith("host: "))
    os.makedirs(os.path.join(HERE, "seeds"), exist_ok=True)
    for t in targets(names, "corpus"):
        binary = os.path.join(HERE, "target", triple, "release", t)
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([binary, "-set_cover_merge=1", "-use_value_profile=0", d, os.path.join(HERE, "corpus", t)],
                           capture_output=True, check=True)
            inputs = sorted(open(os.path.join(d, f), "rb").read() for f in os.listdir(d))
        path = os.path.join(HERE, "seeds", t + ".b64")
        keep = pinned(path)
        kept = {line for _, line in keep}
        with open(path, "w") as f:
            for note, line in keep:
                f.write(note + "\n" + line + "\n")
            for data in inputs:
                line = base64.b64encode(data).decode()
                if line not in kept:
                    f.write(line + "\n")
        print(f"{t}: {len(inputs)} seeds, {len(keep)} by hand")


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("pack", "unpack"):
        sys.exit(__doc__)
    {"pack": pack, "unpack": unpack}[sys.argv[1]](sys.argv[2:])
