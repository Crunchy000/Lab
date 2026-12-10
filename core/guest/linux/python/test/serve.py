# CPython serving HTTP (asyncio) and making a request (http.client). Under
# tcp=own the TCP is smoltcp inside the interpreter itself (apptcp);
# guest/apptcp.sh drives it from the host.
#
#   python /app/serve.py <upstream port>  (not http.py: that would hide the http package)
#
# First a GET to the host's server at 10.0.2.2:<upstream port>, printed as
# "py: client ..."; then an HTTP/1.1 server with keep-alive on port 8080
# until a request for /quit.
import asyncio
import http.client
import sys

upstream = int(sys.argv[1])

c = http.client.HTTPConnection("10.0.2.2", upstream, timeout=20)
c.request("GET", "/from-python")
r = c.getresponse()
print("py: client", r.status, r.read().decode().strip(), flush=True)
c.close()

served = 0
BIG = b"".join(bytes([97 + i % 26]) * 16 for i in range(4096))


async def handle(reader, writer):
    global served
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            path = head.split(b" ", 2)[1]
            served += 1
            if path == b"/big":
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(BIG) + BIG)
            else:
                body = b"hello from CPython at EL0, its own TCP, request %d\n" % served
                quit = path == b"/quit"
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n" % (len(body), b"Connection: close\r\n" if quit else b"") + body)
                if quit:
                    await writer.drain()
                    print("py: served", served, flush=True)
                    done.set()
                    return
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def main():
    global done
    done = asyncio.Event()
    server = await asyncio.start_server(handle, "0.0.0.0", 8080, backlog=256)
    print("py: listening on 8080", flush=True)
    await done.wait()
    server.close()


asyncio.run(main())
