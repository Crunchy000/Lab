"""Compile CPython's pure-Python stdlib into one zip for the core.

usage: stdlib_zip.py LIB BUILD OUT.zip

Run with the build Python (the same version as the target, so the
bytecode matches). Each module goes in as a .pyc only, checked by hash
and never against the source (there is none on the core, and the base
tar's times mean nothing). Left out: what cannot work there or is not
for running programs (GUI, the test suite, installers, the IDE).
"""
import glob
import importlib.util
import os
import py_compile
import sys
import zipfile

SKIP = {"test", "idlelib", "tkinter", "turtledemo", "ensurepip", "pydoc_data",
        "site-packages", "__phello__", "lib2to3", "venv", "_pyrepl/windows_console.py",
        "turtle.py"}


def skipped(rel):
    top = rel.split(os.sep)[0]
    return top in SKIP or rel.replace(os.sep, "/") in SKIP or os.sep + "tests" + os.sep in os.sep + rel


def main(lib, build, out):
    sources = []
    for root, dirs, files in os.walk(lib):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for f in sorted(files):
            if f.endswith(".py"):
                path = os.path.join(root, f)
                rel = os.path.relpath(path, lib)
                if not skipped(rel):
                    sources.append((path, rel))
    # The build's own description of itself (sysconfig, platform).
    for path in glob.glob(os.path.join(build, "build", "lib.*", "_sysconfigdata_*.py")):
        sources.append((path, os.path.basename(path)))
    tmp = out + ".pyc.tmp"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path, rel in sources:
            py_compile.compile(path, cfile=tmp, dfile="/usr/lib/python/" + rel.replace(os.sep, "/"),
                               doraise=True, optimize=0,
                               invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
            zi = zipfile.ZipInfo(rel.replace(os.sep, "/")[:-3] + ".pyc", (1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            with open(tmp, "rb") as f:
                z.writestr(zi, f.read())
    os.unlink(tmp)
    print(f"{out}: {len(sources)} modules, {os.path.getsize(out)} bytes")


if __name__ == "__main__":
    main(*sys.argv[1:])
