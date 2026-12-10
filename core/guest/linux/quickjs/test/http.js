// QuickJS serving HTTP and making a request, through the "net" module
// (../net.c). Under tcp=own the TCP is smoltcp inside qjs itself (apptcp);
// guest/apptcp.sh drives it from the host.
//
//   qjs /app/http.js <upstream port>
//
// First a GET to the host's server at 10.0.2.2:<upstream port>, printed as
// "js: client ..."; then an HTTP/1.1 server with keep-alive on port 8080
// until a request for /quit.
import * as std from "std";
import * as os from "os";
import * as net from "net";

const EAGAIN = -11;
const upstream = +scriptArgs[1];

const bytes = (s) => {
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 0xff;
  return b.buffer;
};
const text = (buf, n) => {
  let s = "";
  const u = new Uint8Array(buf, 0, n);
  for (let i = 0; i < n; i += 8192) s += String.fromCharCode.apply(null, u.subarray(i, Math.min(n, i + 8192)));
  return s;
};

// Writes all of buf to a nonblocking fd, waiting for room as it must.
function send(fd, buf, then) {
  let off = 0;
  const go = () => {
    while (off < buf.byteLength) {
      const n = os.write(fd, buf, off, buf.byteLength - off);
      if (n === EAGAIN) {
        os.setWriteHandler(fd, () => {
          os.setWriteHandler(fd, null);
          go();
        });
        return;
      }
      if (n <= 0) return;
      off += n;
    }
    if (then) then();
  };
  go();
}

// Reads what a nonblocking fd has: a string, "" at end of stream, or null
// when nothing is there yet.
const scratch = new ArrayBuffer(65536);
function recv(fd) {
  const n = os.read(fd, scratch, 0, scratch.byteLength);
  if (n === EAGAIN) return null;
  return n > 0 ? text(scratch, n) : "";
}

function client(done) {
  const fd = net.connect("10.0.2.2", upstream);
  if (fd < 0) {
    print("js: client connect failed", fd);
    return done();
  }
  let got = "";
  os.setReadHandler(fd, () => {
    const s = recv(fd);
    if (s === null) return;
    if (s !== "") {
      got += s;
      return;
    }
    os.setReadHandler(fd, null);
    os.close(fd);
    const status = got.split("\r\n")[0];
    const body = got.slice(got.indexOf("\r\n\r\n") + 4).trim();
    print("js: client", status.split(" ")[1], body);
    done();
  });
  send(fd, bytes("GET /from-js HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n"));
}

let served = 0;

function serve() {
  const lfd = net.listen(8080, 256);
  if (lfd < 0) {
    print("js: listen failed", lfd);
    std.exit(1);
  }
  print("js: listening on 8080");
  os.setReadHandler(lfd, () => {
    for (;;) {
      const c = net.accept(lfd);
      if (c < 0) return;
      connection(c);
    }
  });
}

function connection(fd) {
  let buf = "";
  os.setReadHandler(fd, () => {
    const s = recv(fd);
    if (s === null) return;
    if (s === "") {
      os.setReadHandler(fd, null);
      os.close(fd);
      return;
    }
    buf += s;
    let end;
    while ((end = buf.indexOf("\r\n\r\n")) >= 0) {
      const head = buf.slice(0, end);
      buf = buf.slice(end + 4);
      const path = head.split(" ")[1];
      served++;
      if (path === "/big") {
        let body = "";
        for (let i = 0; i < 4096; i++) body += String.fromCharCode(97 + (i % 26)).repeat(16);
        send(fd, bytes(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n` + body));
        continue;
      }
      const body = `hello from QuickJS at EL0, its own TCP, request ${served}\n`;
      const quit = path === "/quit";
      send(fd, bytes(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n${quit ? "Connection: close\r\n" : ""}\r\n` + body), quit ? () => {
        print("js: served", served);
        std.exit(0);
      } : undefined);
    }
  });
}

client(serve);
