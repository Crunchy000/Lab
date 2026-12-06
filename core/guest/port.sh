#!/usr/bin/env bash
# A free port on 127.0.0.1 for a test's host forwarding rule: `./port.sh`
# for TCP, `./port.sh udp` for UDP. The kernel picks one that nobody holds.
#
# The tests used to take a random number in 20000..40000, part of which is
# the range the kernel hands out to other programs. Now and then the port
# was taken, QEMU stopped with "Could not set up host forwarding rule", and
# the test failed for no fault of the core's (the first nightly run of the
# guest tests failed that way, in lambda.sh).
exec python3 -c 'import socket, sys
kind = socket.SOCK_DGRAM if sys.argv[1:] == ["udp"] else socket.SOCK_STREAM
s = socket.socket(socket.AF_INET, kind)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])' "$@"
