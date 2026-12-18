// The JavaScript side of jsrt (main.rs): the Web APIs a Workers-style
// handler expects, over a few natives (N), and the hooks the loop calls.
//
//   console, setTimeout/setInterval/clear*, queueMicrotask, performance.now,
//   TextEncoder/TextDecoder, atob/btoa,
//   Headers, Request, Response, fetch (outgoing requests through the
//   machine's egress task: fetch_open, CAPABI.md "Outgoing requests"),
//   OBJECTS (the tenant's own object storage through the objects
//   task: obj_open, CAPABI.md "Object storage"), and DB (the function's
//   own SQL database through the db task: db_open, SQLSHARD.md).
//
// Bodies are bytes (no ReadableStream yet). Buffer, URL,
// URLSearchParams and crypto (with crypto.subtle) are LLRT's, native
// (../llrt), defined before this runs.
(function (N) {
  "use strict";
  const G = globalThis;
  const define = (o, props) => {
    for (const k of Object.keys(props))
      Object.defineProperty(o, k, { value: props[k], writable: true, configurable: true, enumerable: false });
  };

  // ---- console
  function inspect(v, depth, seen) {
    if (typeof v === "string") return depth === 0 ? v : JSON.stringify(v);
    if (typeof v === "bigint") return `${v}n`;
    if (typeof v === "symbol") return v.toString();
    if (typeof v === "function") return `[Function ${v.name || "(anonymous)"}]`;
    if (v === null || typeof v !== "object") return String(v);
    if (v instanceof Error) return v.stack ? `${v.name}: ${v.message}\n${v.stack}`.trimEnd() : `${v.name}: ${v.message}`;
    if (seen.includes(v)) return "[Circular]";
    if (depth > 4) return Array.isArray(v) ? "[Array]" : "[Object]";
    seen = seen.concat([v]);
    if (Array.isArray(v)) return `[ ${v.map((x) => inspect(x, depth + 1, seen)).join(", ")} ]`;
    if (ArrayBuffer.isView(v)) return `${v.constructor.name}(${v.length}) [ ${Array.prototype.slice.call(v, 0, 50).join(", ")}${v.length > 50 ? ", ..." : ""} ]`;
    if (v instanceof Map) return `Map(${v.size}) { ${[...v].map(([k, x]) => `${inspect(k, depth + 1, seen)} => ${inspect(x, depth + 1, seen)}`).join(", ")} }`;
    if (v instanceof Set) return `Set(${v.size}) { ${[...v].map((x) => inspect(x, depth + 1, seen)).join(", ")} }`;
    if (typeof v.toJSON === "function" || v instanceof URL || v instanceof URLSearchParams) return `${v.constructor.name} ${JSON.stringify(String(v.toJSON ? v.toJSON() : v))}`;
    const ks = Object.keys(v);
    const name = v.constructor && v.constructor !== Object ? `${v.constructor.name} ` : "";
    return `${name}{ ${ks.map((k) => `${/^[A-Za-z_$][\w$]*$/.test(k) ? k : JSON.stringify(k)}: ${inspect(v[k], depth + 1, seen)}`).join(", ")} }`;
  }
  function format(args) {
    let out = "";
    let i = 0;
    if (typeof args[0] === "string" && args[0].includes("%")) {
      i = 1;
      out = args[0].replace(/%[sdifjoO%]/g, (m) => {
        if (m === "%%") return "%";
        if (i >= args.length) return m;
        const a = args[i++];
        if (m === "%s") return typeof a === "string" ? a : inspect(a, 1, []);
        if (m === "%d" || m === "%i") return typeof a === "bigint" ? `${a}n` : String(m === "%i" ? Math.trunc(Number(a)) : Number(a));
        if (m === "%f") return String(Number(a));
        if (m === "%j") return JSON.stringify(a);
        return inspect(a, 1, []);
      });
    }
    for (; i < args.length; i++) out += (out === "" && i === 0 ? "" : " ") + inspect(args[i], 0, []);
    return out;
  }
  const counts = new Map();
  const timings = new Map();
  const console = {};
  for (const [k, fd] of [["log", 1], ["info", 1], ["debug", 1], ["warn", 2], ["error", 2], ["trace", 2]])
    console[k] = (...a) => N.print(fd, format(a) + "\n");
  console.assert = (c, ...a) => { if (!c) N.print(2, "Assertion failed" + (a.length ? ": " + format(a) : "") + "\n"); };
  console.count = (l = "default") => { const n = (counts.get(l) || 0) + 1; counts.set(l, n); N.print(1, `${l}: ${n}\n`); };
  console.time = (l = "default") => { timings.set(l, N.now()); };
  console.timeEnd = (l = "default") => { const t = timings.get(l); if (t !== undefined) { timings.delete(l); N.print(1, `${l}: ${(N.now() - t).toFixed(3)}ms\n`); } };
  console.dir = (v) => N.print(1, inspect(v, 1, []) + "\n");

  // ---- timers (the loop asks next() for the delay to the first, and
  // calls tick() to fire one that is due)
  let lastId = 0;
  const timers = new Map();
  let queue = [];
  function schedule(t) {
    let i = queue.length;
    while (i > 0 && queue[i - 1].at > t.at) i--;
    queue.splice(i, 0, t);
  }
  function addTimer(fn, ms, args, repeat) {
    if (typeof fn !== "function") throw new TypeError("the callback must be a function");
    ms = Number(ms);
    ms = ms > 0 && ms < 2 ** 31 ? ms : repeat ? 1 : 0;
    const t = { id: ++lastId, at: N.now() + ms, fn, args, every: repeat ? ms : -1 };
    timers.set(t.id, t);
    schedule(t);
    return t.id;
  }
  function clearTimer(id) {
    const t = timers.get(typeof id === "object" && id !== null ? Number(id) : id);
    if (t) { timers.delete(t.id); t.dead = true; }
  }
  function next() {
    while (queue.length && queue[0].dead) queue.shift();
    return queue.length ? Math.max(0, queue[0].at - N.now()) : -1;
  }
  function tick() {
    while (queue.length && queue[0].dead) queue.shift();
    if (!queue.length || queue[0].at > N.now()) return false;
    const t = queue.shift();
    if (t.every >= 0) { t.at = N.now() + t.every; schedule(t); } else timers.delete(t.id);
    try {
      t.fn.apply(undefined, t.args);
    } catch (e) {
      console.error("Uncaught", e);
    }
    return true;
  }

  // ---- encoding
  function bytesOf(src) {
    if (src instanceof ArrayBuffer) return new Uint8Array(src);
    if (ArrayBuffer.isView(src)) return new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
    throw new TypeError("expected an ArrayBuffer or a view of one");
  }
  const wellFormed = (s) => (typeof s.toWellFormed === "function" ? s.toWellFormed() : s);
  class TextEncoder {
    get encoding() { return "utf-8"; }
    encode(s = "") { return N.utf8Encode(wellFormed(String(s))); }
    encodeInto(s, dst) {
      // Whole code points only, as many as fit.
      s = wellFormed(String(s));
      let read = 0, written = 0;
      for (const ch of s) {
        const b = N.utf8Encode(ch);
        if (written + b.length > dst.length) break;
        dst.set(b, written);
        written += b.length;
        read += ch.length;
      }
      return { read, written };
    }
  }
  class TextDecoder {
    #fatal; #bom;
    constructor(label = "utf-8", opts = {}) {
      if (!/^\s*(utf-?8|unicode-1-1-utf-8)\s*$/i.test(String(label))) throw new RangeError(`unsupported encoding: ${label}`);
      this.#fatal = !!opts.fatal;
      this.#bom = !!opts.ignoreBOM;
    }
    get encoding() { return "utf-8"; }
    get fatal() { return this.#fatal; }
    get ignoreBOM() { return this.#bom; }
    decode(src) {
      if (src === undefined) return "";
      const b = bytesOf(src);
      return N.utf8Decode(b instanceof Uint8Array && b.byteOffset === 0 && b.length === b.buffer.byteLength ? b : b.slice(), this.#fatal, this.#bom);
    }
  }
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function btoa(s) {
    s = String(s);
    let out = "";
    for (let i = 0; i < s.length; i += 3) {
      const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
      if (a > 255 || b > 255 || c > 255) throw new DOMException("The string contains characters outside Latin1", "InvalidCharacterError");
      const n = (a << 16) | ((b || 0) << 8) | (c || 0);
      out += B64[n >> 18] + B64[(n >> 12) & 63] + (i + 1 < s.length ? B64[(n >> 6) & 63] : "=") + (i + 2 < s.length ? B64[n & 63] : "=");
    }
    return out;
  }
  function atob(s) {
    s = String(s).replace(/[\t\n\f\r ]/g, "");
    if (s.length % 4 === 0) s = s.replace(/==?$/, "");
    if (s.length % 4 === 1 || /[^A-Za-z0-9+/]/.test(s)) throw new DOMException("The string is not correctly encoded", "InvalidCharacterError");
    let out = "", n = 0, bits = 0;
    for (const ch of s) {
      n = (n << 6) | B64.indexOf(ch);
      bits += 6;
      if (bits >= 8) { bits -= 8; out += String.fromCharCode((n >> bits) & 255); }
    }
    return out;
  }

  // ---- crypto: LLRT's (native, ../llrt/src/crypto), defined before this
  // runs. Its SubtleCrypto methods are synchronous natives here (there is
  // no I/O to wait for), so each is wrapped to return a promise, as Web
  // Crypto's do, with a throw becoming a rejection.
  const crypto = G.crypto;
  {
    const later = (f) => function (...a) {
      try { return Promise.resolve(f.apply(this, a)); } catch (e) { return Promise.reject(e); }
    };
    const S = crypto.subtle;
    for (const k of Object.getOwnPropertyNames(S))
      if (typeof S[k] === "function") Object.defineProperty(S, k, { value: later(S[k]), writable: true, configurable: true });
    const SP = Object.getPrototypeOf(S);
    if (typeof SP.getPublicKey === "function")
      Object.defineProperty(SP, "getPublicKey", { value: later(SP.getPublicKey), writable: true, configurable: true });
  }

  // ---- Headers
  const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
  const hName = (n) => { n = String(n); if (!TOKEN.test(n)) throw new TypeError(`invalid header name: ${JSON.stringify(n)}`); return n.toLowerCase(); };
  const hValue = (v) => { v = String(v).replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, ""); if (/[\0\r\n]/.test(v)) throw new TypeError("invalid header value"); return v; };
  class Headers {
    #l = [];
    constructor(init) {
      if (init === undefined || init === null) return;
      if (init instanceof Headers) this.#l = init.#l.map((p) => p.slice());
      else if (typeof init === "object" && typeof init[Symbol.iterator] === "function")
        for (const p of init) { const a = [...p]; if (a.length !== 2) throw new TypeError("each header needs a name and a value"); this.append(a[0], a[1]); }
      else if (typeof init === "object") for (const k of Object.keys(init)) this.append(k, init[k]);
      else throw new TypeError("Headers: expected an object, an iterable of pairs, or Headers");
    }
    append(n, v) { this.#l.push([hName(n), hValue(v)]); }
    delete(n) { n = hName(n); this.#l = this.#l.filter((p) => p[0] !== n); }
    get(n) { n = hName(n); const vs = this.#l.filter((p) => p[0] === n).map((p) => p[1]); return vs.length ? vs.join(", ") : null; }
    getSetCookie() { return this.#l.filter((p) => p[0] === "set-cookie").map((p) => p[1]); }
    has(n) { n = hName(n); return this.#l.some((p) => p[0] === n); }
    set(n, v) {
      n = hName(n); v = hValue(v);
      const i = this.#l.findIndex((p) => p[0] === n);
      if (i < 0) this.#l.push([n, v]);
      else { this.#l[i][1] = v; this.#l = this.#l.filter((p, j) => j <= i || p[0] !== n); }
    }
    *entries() {
      const names = [...new Set(this.#l.map((p) => p[0]))].sort();
      for (const n of names)
        if (n === "set-cookie") for (const v of this.getSetCookie()) yield [n, v];
        else yield [n, this.get(n)];
    }
    *keys() { for (const [k] of this.entries()) yield k; }
    *values() { for (const [, v] of this.entries()) yield v; }
    forEach(cb, self) { for (const [k, v] of this.entries()) cb.call(self, v, k, this); }
    [Symbol.iterator]() { return this.entries(); }
    get [Symbol.toStringTag]() { return "Headers"; }
  }

  // ---- bodies
  const BYTES = Symbol("bytes");
  const USED = Symbol("used");
  function extract(body) {
    if (body === undefined || body === null) return [null, null];
    if (typeof body === "string") return [N.utf8Encode(wellFormed(body)), "text/plain;charset=UTF-8"];
    if (body instanceof URLSearchParams) return [N.utf8Encode(body.toString()), "application/x-www-form-urlencoded;charset=UTF-8"];
    if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return [bytesOf(body).slice(), null];
    if (typeof body === "object" && typeof body.getReader === "function") throw new TypeError("stream bodies are not supported yet");
    return [N.utf8Encode(wellFormed(String(body))), "text/plain;charset=UTF-8"];
  }
  class Body {
    get bodyUsed() { return this[USED]; }
    #take() {
      if (this[USED]) return Promise.reject(new TypeError("Body has already been used"));
      this[USED] = true;
      return Promise.resolve(this[BYTES] || new Uint8Array(0));
    }
    arrayBuffer() { return this.#take().then((b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength)); }
    bytes() { return this.#take().then((b) => b.slice()); }
    text() { return this.#take().then((b) => N.utf8Decode(b, false, false)); }
    json() { return this.text().then((t) => JSON.parse(t)); }
    formData() { return Promise.reject(new TypeError("formData() is not supported yet")); }
    blob() { return Promise.reject(new TypeError("blob() is not supported yet")); }
  }

  const METHODS = ["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"];
  class Request extends Body {
    #method; #url; #headers; #redirect; #signal;
    constructor(input, init = {}) {
      super();
      let src = null;
      if (input instanceof Request) src = input;
      this.#url = src ? src.url : new URL(String(input)).href;
      let m = init.method !== undefined ? String(init.method) : src ? src.method : "GET";
      if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(m)) throw new TypeError(`invalid method: ${m}`);
      if (METHODS.includes(m.toUpperCase())) m = m.toUpperCase();
      if (["CONNECT", "TRACE", "TRACK"].includes(m.toUpperCase())) throw new TypeError(`forbidden method: ${m}`);
      this.#method = m;
      this.#headers = new Headers(init.headers !== undefined ? init.headers : src ? src.headers : undefined);
      this.#redirect = init.redirect || (src ? src.redirect : "follow");
      this.#signal = init.signal || (src ? src.signal : null);
      let bytes = null;
      if (init.body !== undefined && init.body !== null) {
        if (m === "GET" || m === "HEAD") throw new TypeError("a GET or HEAD request cannot have a body");
        const [b, type] = extract(init.body);
        bytes = b;
        if (type && !this.#headers.has("content-type")) this.#headers.set("content-type", type);
      } else if (src && init.body === undefined) {
        if (src.bodyUsed) throw new TypeError("the source request's body has been used");
        bytes = src[BYTES];
      }
      this[BYTES] = bytes;
      this[USED] = false;
    }
    get method() { return this.#method; }
    get url() { return this.#url; }
    get headers() { return this.#headers; }
    get redirect() { return this.#redirect; }
    get signal() { return this.#signal; }
    get body() { return null; }
    clone() { if (this[USED]) throw new TypeError("Body has already been used"); return new Request(this); }
    get [Symbol.toStringTag]() { return "Request"; }
  }

  // ---- WebSockets (Workers-style): `new WebSocketPair()` gives a client
  // end, returned in `new Response(null, { status: 101, webSocket })`, and
  // a server end the handler keeps: `accept()`, then `send`, `close` and
  // "message" and "close" events. The gateway speaks RFC 6455 to the
  // client (src/ws.rs); between it and this runtime each message is a
  // record: FIN and opcode, a 4-byte length, the payload.
  const WS_MAX = 1 << 20;
  const PEER = Symbol("peer"), WS_ID = Symbol("wsId"), ACCEPTED = Symbol("accepted"), QUEUED = Symbol("queued");
  const sockets = new Map();
  function record(op, bytes) {
    const r = new Uint8Array(5 + bytes.length);
    r[0] = 0x80 | op;
    new DataView(r.buffer).setUint32(1, bytes.length);
    r.set(bytes, 5);
    return r;
  }
  class WebSocket {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    #listeners = new Map();
    #frag = null;
    #op = 0;
    constructor() {
      if (new.target === WebSocket && !WebSocket[ACCEPTED]) throw new TypeError("a WebSocket here comes from new WebSocketPair(): outgoing sockets are not supported yet");
      this.readyState = 0;
      this.protocol = "";
      this.extensions = "";
      this.binaryType = "arraybuffer";
      this.onmessage = this.onclose = this.onerror = this.onopen = null;
      this[WS_ID] = 0;
      this[ACCEPTED] = false;
      this[QUEUED] = [];
    }
    accept() {
      if (this[PEER] === undefined || this[PEER][PEER] !== this || this[ACCEPTED]) throw new TypeError("accept() is for the server end of a WebSocketPair, once");
      this[ACCEPTED] = true;
      this.readyState = 1;
    }
    addEventListener(type, fn) {
      if (typeof fn !== "function" && !(fn && typeof fn.handleEvent === "function")) return;
      if (!this.#listeners.has(type)) this.#listeners.set(type, []);
      const l = this.#listeners.get(type);
      if (!l.includes(fn)) l.push(fn);
    }
    removeEventListener(type, fn) {
      const l = this.#listeners.get(type);
      if (l) { const i = l.indexOf(fn); if (i >= 0) l.splice(i, 1); }
    }
    dispatchEvent(ev) {
      const fns = [...(this.#listeners.get(ev.type) || [])];
      const on = this["on" + ev.type];
      if (typeof on === "function") fns.push(on);
      for (const f of fns) {
        const r = typeof f === "function" ? f.call(this, ev) : f.handleEvent(ev);
        if (r && typeof r.then === "function") r.then(undefined, (e) => this.#failed(e));
      }
      return true;
    }
    #failed(e) {
      console.error("jsrt: a WebSocket listener failed:", e);
      if (this.readyState === 1) this.close(1011, "internal error");
    }
    #write(r) {
      if (this[WS_ID]) N.wsSend(this[WS_ID], r);
      else this[QUEUED].push(r);
    }
    send(message) {
      if (this.readyState !== 1) throw new DOMException(this.readyState === 0 ? "accept() the WebSocket first" : "the WebSocket is closed", "InvalidStateError");
      let op, b;
      if (typeof message === "string") { op = 1; b = N.utf8Encode(wellFormed(message)); }
      else if (message instanceof ArrayBuffer || ArrayBuffer.isView(message)) { op = 2; b = bytesOf(message); }
      else { op = 1; b = N.utf8Encode(wellFormed(String(message))); }
      if (b.length > WS_MAX) throw new RangeError(`a WebSocket message is at most ${WS_MAX} bytes`);
      this.#write(record(op, b));
    }
    close(code = 1000, reason = "") {
      if (this.readyState >= 2) return;
      code = Number(code);
      if (!((code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999))) throw new DOMException(`invalid close code: ${code}`, "InvalidAccessError");
      const r = N.utf8Encode(wellFormed(String(reason)));
      if (r.length > 123) throw new DOMException("a close reason is at most 123 bytes", "SyntaxError");
      const p = new Uint8Array(2 + r.length);
      p[0] = code >> 8; p[1] = code & 255; p.set(r, 2);
      this.#write(record(8, p));
      this.readyState = 2;
      if (this[WS_ID]) { N.wsEnd(this[WS_ID]); sockets.delete(this[WS_ID]); }
    }
    // A record from the gateway (wsRecord, main.rs).
    static [Symbol.for("jsrt.ws.record")](ws, b0, p) {
      const fin = (b0 & 0x80) !== 0, op = b0 & 0x7f;
      if (op === 8) {
        const code = p.length >= 2 ? (p[0] << 8) | p[1] : 1005;
        const reason = N.utf8Decode(p.subarray(2), false);
        ws.#ended(code, reason, true);
        return;
      }
      if (op === 1 || op === 2) { ws.#op = op; ws.#frag = fin ? null : [p]; }
      else if (ws.#frag) ws.#frag.push(p);
      if (!fin) return;
      let data = p;
      if (op === 0) {
        const parts = ws.#frag || [];
        ws.#frag = null;
        data = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
        let at = 0;
        for (const x of parts) { data.set(x, at); at += x.length; }
      }
      if (ws.readyState !== 1) return;
      if (ws.#op === 1) {
        try { data = N.utf8Decode(data, true, true); } catch { ws.close(1007, "text that is not UTF-8"); return; }
      } else {
        data = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
      }
      try { ws.dispatchEvent({ type: "message", data, target: ws }); } catch (e) { ws.#failed(e); }
    }
    // The client's close (wasClean), or the link's end (1006).
    #ended(code, reason, wasClean) {
      const was = this.readyState;
      this.readyState = 3;
      if (this[WS_ID]) { N.wsEnd(this[WS_ID]); sockets.delete(this[WS_ID]); }
      if (was >= 2) return;
      try { this.dispatchEvent({ type: "close", code, reason, wasClean, target: this }); } catch (e) { console.error("jsrt: a WebSocket listener failed:", e); }
    }
    static [Symbol.for("jsrt.ws.gone")](ws) { ws.#ended(1006, "", false); }
    get [Symbol.toStringTag]() { return "WebSocket"; }
  }
  class WebSocketPair {
    constructor() {
      WebSocket[ACCEPTED] = true;
      let a, b;
      try { a = new WebSocket(); b = new WebSocket(); } finally { WebSocket[ACCEPTED] = false; }
      a[PEER] = b; b[PEER] = a;
      this[0] = a; this[1] = b;
    }
    *[Symbol.iterator]() { yield this[0]; yield this[1]; }
  }
  function wsRecord(id, b0, p) {
    const ws = sockets.get(id);
    if (ws) WebSocket[Symbol.for("jsrt.ws.record")](ws, b0, p);
  }
  function wsGone(id) {
    const ws = sockets.get(id);
    if (ws) WebSocket[Symbol.for("jsrt.ws.gone")](ws);
  }

  const SETURL = Symbol("setUrl");
  class Response extends Body {
    #status; #statusText; #headers; #type = "default"; #url = ""; #redirected = false; #webSocket = null;
    static [SETURL](r, url, redirected) { r.#url = url; r.#redirected = redirected; r.#type = "basic"; }
    constructor(body = null, init = {}) {
      super();
      const status = init.status === undefined ? 200 : Number(init.status);
      if (init.webSocket !== undefined && init.webSocket !== null) {
        if (status !== 101 || !(init.webSocket instanceof WebSocket) || !init.webSocket[PEER]) throw new TypeError("webSocket is the client end of a WebSocketPair, with status 101");
        this.#webSocket = init.webSocket;
      } else if (!Number.isInteger(status) || status < 200 || status > 599) throw new RangeError(`invalid status: ${init.status}`);
      const text = init.statusText === undefined ? "" : String(init.statusText);
      if (/[^\t\x20-\x7e\x80-\xff]/.test(text)) throw new TypeError("invalid statusText");
      this.#status = status;
      this.#statusText = text;
      this.#headers = new Headers(init.headers);
      let bytes = null;
      if (body !== null && body !== undefined) {
        if ([101, 103, 204, 205, 304].includes(status)) throw new TypeError(`a ${status} response cannot have a body`);
        const [b, type] = extract(body);
        bytes = b;
        if (type && !this.#headers.has("content-type")) this.#headers.set("content-type", type);
      }
      this[BYTES] = bytes;
      this[USED] = false;
    }
    static json(data, init = {}) {
      const s = JSON.stringify(data);
      if (s === undefined) throw new TypeError("the value cannot be serialized to JSON");
      const r = new Response(s, init);
      r.headers.set("content-type", "application/json");
      return r;
    }
    static redirect(url, status = 302) {
      if (![301, 302, 303, 307, 308].includes(status)) throw new RangeError(`invalid redirect status: ${status}`);
      return new Response(null, { status, headers: { location: new URL(String(url)).href } });
    }
    static error() { const r = new Response(null, { status: 200 }); r.#type = "error"; r.#status = 0; return r; }
    get status() { return this.#status; }
    get statusText() { return this.#statusText; }
    get ok() { return this.#status >= 200 && this.#status <= 299; }
    get headers() { return this.#headers; }
    get type() { return this.#type; }
    get url() { return this.#url; }
    get redirected() { return this.#redirected; }
    get webSocket() { return this.#webSocket; }
    get body() { return null; }
    clone() {
      if (this[USED]) throw new TypeError("Body has already been used");
      if (this.#webSocket) throw new TypeError("a WebSocket's Response cannot be cloned");
      const r = new Response(null, { status: this.#status === 0 ? 200 : this.#status, statusText: this.#statusText, headers: this.#headers });
      r[BYTES] = this[BYTES];
      r.#type = this.#type;
      r.#status = this.#status;
      return r;
    }
    get [Symbol.toStringTag]() { return "Response"; }
  }

  // ---- fetch: an outgoing request, as one link to the egress task
  // (N.fetchStart: fetch_open), which writes back the origin's status,
  // fields and body, or a wasi:http error code. The core counts each
  // request (and each redirect followed) against the tenant's fetch=, and
  // lets six be open at once: a seventh waits for one to end.
  const inflight = new Map();
  // Calls waiting for one of their kind to end (BUSY): [fetches, object
  // calls, database calls].
  const waiting = [[], [], []];
  function wire(method, url, headers, bytes) {
    let head = `${method} ${url} HTTP/1.1\r\n`;
    for (const [k, v] of headers) {
      if (k === "content-length" || k === "host" || k === "transfer-encoding" || k === "connection") continue;
      if (k === "set-cookie") continue;
      head += `${k}: ${v}\r\n`;
    }
    if (bytes && bytes.length) head += `content-length: ${bytes.length}\r\n`;
    const h = N.utf8Encode(head + "\r\n");
    if (!bytes || !bytes.length) return h;
    const all = new Uint8Array(h.length + bytes.length);
    all.set(h);
    all.set(bytes, h.length);
    return all;
  }
  function failure(msg, code) {
    const e = new TypeError(msg);
    if (code) e.code = code;
    return e;
  }
  const FETCH_REFUSED = {
    19: "fetch: too many subrequests: this request has made all its tenant allows (fetch=)",
    76: "fetch: this function may make no outgoing requests (no fetch= on its tenant's line)",
  };
  const OBJ_REFUSED = {
    19: "objects: too many object calls: this request has made all its tenant allows (obj=)",
    76: "objects: this function may not use object storage (no obj= on its tenant's line, or no objects task)",
  };
  // start(): the link's id, or minus the WASI errno (N.fetchStart,
  // N.callStart); refused: the message for DQUOT (19) and NOTCAPABLE (76).
  // kind: 0 for the egress task's links (requests and calls), 1 for object
  // calls (to the objects task), 2 for database calls (to the db task),
  // each kind with its own six at once.
  function send(start, refused, what, kind = 0) {
    return new Promise((resolve, reject) => {
      let tries = 0;
      const go = () => {
        const id = start();
        if (id > 0) { inflight.set(id, { resolve, reject, kind }); return; }
        const e = -id;
        const mine = [...inflight.values()].some((f) => f.kind === kind);
        if (e === 10 && mine) { waiting[kind].push(go); return; } // BUSY: when one of ours ends
        if ((e === 6 || e === 10) && tries++ < 100) { setTimeout(go, 20); return; } // AGAIN: the task is full
        if (refused[e]) reject(failure(refused[e], "HTTP-request-denied"));
        else reject(failure(`${what}: the request could not be made (errno ${e})`, "connection-limit-reached"));
      };
      go();
    });
  }
  function settle(id) {
    const f = inflight.get(id);
    inflight.delete(id);
    if (f) for (const go of waiting[f.kind].splice(0)) go();
    return f;
  }
  function fetched(id, status, headers, body) {
    const f = settle(id);
    if (f) f.resolve({ status, headers, body });
  }
  function fetchFailed(id, code) {
    const f = settle(id);
    if (f) f.reject(failure(`fetch failed: ${code}`, code));
  }
  const REDIRECTS = [301, 302, 303, 307, 308];
  const NULL_BODY = [101, 103, 204, 205, 304];
  async function fetch(input, init) {
    const req = new Request(input, init);
    let url = req.url, method = req.method, body = req[BYTES] || null;
    const headers = new Headers(req.headers);
    for (let hop = 0; ; hop++) {
      const u = new URL(url);
      if (u.protocol !== "http:" && u.protocol !== "https:") throw failure(`fetch: ${u.protocol} is not http: or https:`, "HTTP-request-URI-invalid");
      u.hash = "";
      const bytes = wire(method, u.href, headers, body);
      const r = await send(() => N.fetchStart(bytes), FETCH_REFUSED, "fetch");
      const loc = r.headers.find((p) => p[0].toLowerCase() === "location");
      if (REDIRECTS.includes(r.status) && loc && req.redirect !== "manual") {
        if (req.redirect === "error") throw failure("fetch: redirected, and redirect is \"error\"");
        if (hop >= 20) throw failure("fetch: more than 20 redirects", "loop-detected");
        const next = new URL(loc[1], u.href);
        if (next.origin !== u.origin) headers.delete("authorization");
        if ((r.status === 303 && method !== "HEAD") || ((r.status === 301 || r.status === 302) && method === "POST")) {
          method = "GET";
          body = null;
          for (const h of ["content-type", "content-encoding", "content-language", "content-location"]) headers.delete(h);
        }
        url = next.href;
        continue;
      }
      return answer(r, u.href, hop > 0);
    }
  }
  function answer(r, url, redirected) {
    const hs = new Headers();
    for (const [k, v] of r.headers) {
      try { hs.append(k, v); } catch (_) { /* a field a Headers cannot hold */ }
    }
    const nobody = NULL_BODY.includes(r.status) || r.body.length === 0;
    const res = new Response(nobody ? null : r.body, { status: r.status < 200 ? 200 : r.status, headers: hs });
    Response[SETURL](res, url, redirected);
    return res;
  }

  // ---- call: a call to another function of this tenant (one its line's
  // call= names), as one link to the egress task (N.callStart: call_open),
  // which routes it to that function and retries what cannot have reached
  // it yet. call(name, input, init): input is a path ("/x?y", the default
  // "/"), a URL (its path and query are used) or a Request; init as
  // fetch's. Its Response, as the function answered; redirects are not
  // followed. The core counts calls apart from fetches (at most 32 a
  // request), and six of either may be open at once.
  const CALL_NAME = /^[a-z0-9-]{1,64}$/;
  async function call(name, input = "/", init) {
    if (typeof name !== "string" || !CALL_NAME.test(name)) throw failure(`call: ${String(name)} is not a function's name`, "destination-not-found");
    const req = new Request(input instanceof Request ? input : new URL(String(input), `http://${name}/`).href, init);
    const u = new URL(req.url);
    const target = `http://${name}${u.pathname}${u.search}`;
    const bytes = wire(req.method, target, new Headers(req.headers), req[BYTES] || null);
    const r = await send(() => N.callStart(name, bytes), {
      19: `call: too many calls: this request has made all it may (32)`,
      76: `call: ${name} is not a function this one may call (call= on its tenant's line)`,
    }, "call");
    return answer(r, target, false);
  }

  // ---- OBJECTS: the tenant's own object storage (CAPABI.md, "Object
  // storage"), in the shape of an R2 binding: each method one object call
  // (obj_open) to the objects task, which keeps every key beneath this
  // tenant's own prefix. On env as env.OBJECTS (and globalThis.OBJECTS).
  const keyPath = (key) => {
    if (typeof key !== "string" || key.length === 0) throw new TypeError("objects: a key is a non-empty string");
    return "/" + key.split("/").map(encodeURIComponent).join("/");
  };
  async function objCall(method, target, headers, bytes) {
    let head = `${method} ${target} HTTP/1.1\r\n`;
    for (const [k, v] of headers) head += `${k}: ${v}\r\n`;
    if (bytes) head += `content-length: ${bytes.length}\r\n`;
    const h = N.utf8Encode(head + "\r\n");
    let wire = h;
    if (bytes && bytes.length) {
      wire = new Uint8Array(h.length + bytes.length);
      wire.set(h);
      wire.set(bytes, h.length);
    }
    return send(() => N.fetchStart(wire, 1), OBJ_REFUSED, "objects", 1);
  }
  const field = (r, k) => { const p = r.headers.find((x) => x[0].toLowerCase() === k); return p ? p[1] : undefined; };
  function objFailed(what, r) {
    const why = new TextDecoder().decode(r.body);
    const e = new Error(`objects: ${what}: ${r.status} ${why}`);
    e.status = r.status;
    return e;
  }
  function objectOf(key, r, body) {
    const httpEtag = field(r, "etag") || "";
    const lm = field(r, "last-modified");
    const o = {
      key,
      size: Number(field(r, "size") || 0),
      etag: httpEtag.replace(/^"|"$/g, ""),
      httpEtag,
      uploaded: lm ? new Date(lm) : new Date(),
      httpMetadata: field(r, "content-type") ? { contentType: field(r, "content-type") } : {},
    };
    if (body !== undefined) {
      const bytes = body;
      Object.assign(o, {
        bodyUsed: false,
        async bytes() { return bytes.slice(); },
        async arrayBuffer() { return bytes.slice().buffer; },
        async text() { return new TextDecoder().decode(bytes); },
        async json() { return JSON.parse(new TextDecoder().decode(bytes)); },
        async blob() { return typeof Blob === "function" ? new Blob([bytes]) : bytes.slice(); },
      });
    }
    return o;
  }
  function toBytes(v) {
    if (v === null || v === undefined) return new Uint8Array(0);
    if (typeof v === "string") return N.utf8Encode(v);
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    throw new TypeError("objects: put takes a string, an ArrayBuffer or a typed array");
  }
  const OBJECTS = Object.freeze({
    async get(key) {
      const r = await objCall("GET", keyPath(key), [], null);
      if (r.status === 404) return null;
      if (r.status !== 200) throw objFailed("get", r);
      return objectOf(key, r, r.body);
    },
    async head(key) {
      const r = await objCall("HEAD", keyPath(key), [], null);
      if (r.status === 404) return null;
      if (r.status !== 200) throw objFailed("head", r);
      return objectOf(key, r);
    },
    async put(key, value, opts = {}) {
      const bytes = toBytes(value);
      const hs = [];
      const ct = (opts.httpMetadata && opts.httpMetadata.contentType) || opts.contentType || (typeof value === "string" ? "text/plain;charset=UTF-8" : undefined);
      if (ct) hs.push(["content-type", ct]);
      const only = opts.onlyIf || {};
      if (only.etagMatches !== undefined) hs.push(["if-match", `"${String(only.etagMatches).replace(/^"|"$/g, "")}"`]);
      else if (only.etagDoesNotMatch === "*") hs.push(["if-none-match", "*"]);
      const r = await objCall("PUT", keyPath(key), hs, bytes);
      if (r.status === 412) return null;
      if (r.status !== 200) throw objFailed("put", r);
      const o = objectOf(key, r);
      if (ct) o.httpMetadata = { contentType: ct };
      o.size = bytes.length;
      return o;
    },
    async delete(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        const r = await objCall("DELETE", keyPath(k), [], null);
        if (r.status !== 204) throw objFailed("delete", r);
      }
    },
    async list(opts = {}) {
      const q = [];
      if (opts.prefix) q.push(`prefix=${encodeURIComponent(opts.prefix)}`);
      if (opts.cursor) q.push(`after=${encodeURIComponent(opts.cursor)}`);
      if (opts.limit !== undefined) q.push(`limit=${Math.trunc(opts.limit)}`);
      if (opts.delimiter !== undefined) q.push(`delimiter=${encodeURIComponent(opts.delimiter)}`);
      const r = await objCall("GET", "/?" + q.join("&"), [], null);
      if (r.status !== 200) throw objFailed("list", r);
      const l = JSON.parse(new TextDecoder().decode(r.body));
      const out = {
        objects: l.objects.map((o) => ({ key: o.key, size: o.size, etag: o.etag.replace(/^"|"$/g, ""), httpEtag: o.etag, uploaded: new Date(o.uploaded), httpMetadata: {} })),
        delimitedPrefixes: l.prefixes,
        truncated: l.truncated,
      };
      if (l.truncated) out.cursor = l.cursor;
      return out;
    },
  });

  // ---- DB: the function's own SQL database (SQLSHARD.md), in the shape
  // of a D1 binding: prepare(sql).bind(...).all() / run() / first() /
  // raw(), and batch([...]) for several statements in one transaction.
  // Each is one database call (db_open) to the db task, which runs it on
  // this function's database and answers once it is stored. No
  // transaction is held open between calls; a batch is all or nothing.
  // On env as env.DB (and globalThis.DB).
  const DB_REFUSED = {
    19: "db: too many database calls: this request has made all it may (32)",
    76: "db: this function has no database (no db= on its tenant's line, or no db task)",
  };
  function dbParam(v) {
    if (v === null || v === undefined) return null;
    if (typeof v === "boolean") return v ? 1 : 0;
    if (typeof v === "number") {
      if (!Number.isFinite(v)) throw new TypeError("db: a parameter is a finite number");
      return v;
    }
    if (typeof v === "bigint") {
      if (v > 9223372036854775807n || v < -9223372036854775808n) throw new RangeError("db: a bigint parameter is beyond 64 bits");
      if (v > 9007199254740991n || v < -9007199254740991n) throw new RangeError("db: a bigint parameter beyond 2^53 is not yet carried exactly");
      return Number(v);
    }
    if (typeof v === "string") return v;
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) {
      const b = v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
      let s = "";
      for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192));
      return { blob: btoa(s) };
    }
    throw new TypeError(`db: a parameter is null, a number, a string, a boolean or bytes, not ${typeof v}`);
  }
  function dbValue(v) {
    if (v !== null && typeof v === "object" && typeof v.blob === "string") {
      const s = atob(v.blob);
      const b = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
      return b;
    }
    return v;
  }
  class DbError extends Error {
    constructor(message, kind) { super(message); this.name = "DbError"; this.kind = kind; this.retryable = kind === "retry"; }
  }
  async function dbCall(stmts) {
    const body = N.utf8Encode(JSON.stringify({ batch: stmts.map((s) => ({ sql: s.sql, params: s.params })) }));
    const h = N.utf8Encode(`POST / HTTP/1.1\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\n\r\n`);
    const wire = new Uint8Array(h.length + body.length);
    wire.set(h);
    wire.set(body, h.length);
    // "retry": certainly not applied (this node does not hold the
    // database's shard just now); tried again a few times, then thrown.
    for (let tries = 0; ; tries++) {
      const t0 = Date.now();
      const r = await send(() => N.fetchStart(wire, 2), DB_REFUSED, "db", 2);
      let j;
      try { j = JSON.parse(new TextDecoder().decode(r.body)); } catch (_) { throw new DbError(`db: an answer that is not JSON (${r.status})`, "unknown"); }
      if (j.results) {
        const ms = Date.now() - t0;
        return j.results.map((x) => ({ x, ms }));
      }
      if (j.kind === "retry" && tries < 2) { await new Promise((ok) => setTimeout(ok, 250)); continue; }
      throw new DbError(`db: ${j.error}`, j.kind);
    }
  }
  function dbResult(o) {
    const { x, ms } = o;
    const results = x.rows.map((row) => {
      const obj = {};
      x.columns.forEach((c, i) => { obj[c] = dbValue(row[i]); });
      return obj;
    });
    const meta = { changes: x.changes, last_row_id: x.last_row_id, changed_db: x.changes > 0, duration: ms, rows_read: x.rows.length, rows_written: x.changes };
    return { success: true, results, meta };
  }
  class PreparedStatement {
    constructor(sql, params) {
      if (typeof sql !== "string" || sql.length === 0) throw new TypeError("db: prepare takes the statement's SQL, a non-empty string");
      this.sql = sql;
      this.params = params;
    }
    bind(...values) { return new PreparedStatement(this.sql, values.map(dbParam)); }
    async all() { return dbResult((await dbCall([this]))[0]); }
    async run() { return this.all(); }
    async first(column) {
      const r = (await dbCall([this]))[0].x;
      if (r.rows.length === 0) return null;
      if (column !== undefined) {
        const i = r.columns.indexOf(column);
        if (i < 0) throw new DbError(`db: no column ${column}`, "sql");
        return dbValue(r.rows[0][i]);
      }
      return dbResult({ x: { ...r, rows: [r.rows[0]] }, ms: 0 }).results[0];
    }
    async raw(opts = {}) {
      const r = (await dbCall([this]))[0].x;
      const rows = r.rows.map((row) => row.map(dbValue));
      return opts.columnNames ? [r.columns, ...rows] : rows;
    }
  }
  const DB = Object.freeze({
    prepare(sql) { return new PreparedStatement(sql, []); },
    async batch(stmts) {
      if (!Array.isArray(stmts) || stmts.length === 0) throw new TypeError("db: batch takes a non-empty array of prepared statements");
      for (const s of stmts) if (!(s instanceof PreparedStatement)) throw new TypeError("db: batch takes prepared statements (DB.prepare)");
      return (await dbCall(stmts)).map(dbResult);
    },
  });

  if (typeof G.DOMException !== "function") {
    G.DOMException = class DOMException extends Error {
      constructor(message = "", name = "Error") { super(message); this.name = name; }
    };
  }

  const t0 = N.now();
  const performance = { timeOrigin: Date.now() - t0, now: () => N.now() - t0 };
  define(G, {
    console,
    fetch,
    OBJECTS,
    DB,
    call,
    setTimeout: (fn, ms, ...a) => addTimer(fn, ms, a, false),
    setInterval: (fn, ms, ...a) => addTimer(fn, ms, a, true),
    clearTimeout: clearTimer,
    clearInterval: clearTimer,
    queueMicrotask: (fn) => {
      if (typeof fn !== "function") throw new TypeError("the callback must be a function");
      Promise.resolve().then(() => fn());
    },
    TextEncoder, TextDecoder, Headers, Request, Response, WebSocket, WebSocketPair,
  });
  if (typeof G.performance !== "object") define(G, { performance });
  if (typeof G.atob !== "function") define(G, { atob, btoa });
  if (typeof G.structuredClone !== "function")
    define(G, { structuredClone: (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v))) });

  // ---- process (Node's global), and what src/node/util.js takes from
  // the console.
  Object.defineProperty(G, Symbol.for("jsrt.internal"), { value: Object.freeze({ format, inspect }) });
  if (typeof G.process !== "object") {
    const t0 = N.now();
    const hr = () => { const ns = BigInt(Math.round(N.now() * 1e6)); return [Number(ns / 1000000000n), Number(ns % 1000000000n)]; };
    const hrtime = (prev) => {
      const [s, ns] = hr();
      if (!prev) return [s, ns];
      let ds = s - prev[0], dn = ns - prev[1];
      if (dn < 0) { ds--; dn += 1e9; }
      return [ds, dn];
    };
    hrtime.bigint = () => BigInt(Math.round(N.now() * 1e6));
    const process = {
      env: Object.assign({}, N.env),
      argv: ["jsrt", "app.js"],
      execArgv: [],
      platform: "linux",
      arch: "arm64",
      version: "v22.0.0",
      versions: { node: "22.0.0", jsrt: "1", quickjs: "ng" },
      release: { name: "jsrt" },
      pid: 1,
      ppid: 0,
      title: "jsrt",
      exitCode: undefined,
      nextTick: (fn, ...a) => { if (typeof fn !== "function") throw new TypeError("the callback must be a function"); Promise.resolve().then(() => fn(...a)); },
      hrtime,
      cwd: () => "/",
      chdir: () => { throw new Error("process.chdir is not available in jsrt"); },
      uptime: () => (N.now() - t0) / 1000,
      memoryUsage: Object.assign(() => ({ rss: 0, heapTotal: 0, heapUsed: 0, external: 0, arrayBuffers: 0 }), { rss: () => 0 }),
      emitWarning: (w) => console.warn(`Warning: ${w && w.message ? w.message : w}`),
      exit: () => { throw new Error("process.exit is not available in jsrt: return a Response, or throw"); },
      on() { return process; },
      once() { return process; },
      off() { return process; },
      removeListener() { return process; },
      emit() { return false; },
      listenerCount() { return 0; },
      stdout: { write: (s) => { N.print(1, String(s)); return true; }, isTTY: false },
      stderr: { write: (s) => { N.print(2, String(s)); return true; }, isTTY: false },
    };
    define(G, { process });
  }

  // ---- Buffer (LLRT's, native) and the parts of Node's it leaves out
  if (typeof G.Buffer === "function") {
    const Buf = G.Buffer;
    const P = Buf.prototype;
    const cmp = (a, b) => {
      if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) throw new TypeError("the arguments must be Buffers or Uint8Arrays");
      const n = Math.min(a.length, b.length);
      for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
      return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
    };
    const needle = (v, enc) => (typeof v === "string" ? Buf.from(v, enc) : typeof v === "number" ? Uint8Array.of(v & 255) : v);
    const find = (h, v, from, enc) => {
      const n = needle(v, enc);
      let i = from === undefined ? 0 : Math.trunc(from) < 0 ? Math.max(0, h.length + Math.trunc(from)) : Math.trunc(from);
      if (n.length === 0) return Math.min(i, h.length);
      outer: for (; i + n.length <= h.length; i++) {
        for (let j = 0; j < n.length; j++) if (h[i + j] !== n[j]) continue outer;
        return i;
      }
      return -1;
    };
    const extra = {
      equals(o) { return cmp(this, o) === 0; },
      compare(o) { return cmp(this, o); },
      indexOf(v, from, enc) { return find(this, v, typeof from === "string" ? undefined : from, typeof from === "string" ? from : enc); },
      includes(v, from, enc) { return this.indexOf(v, from, enc) !== -1; },
      slice(start, end) { return this.subarray(start, end); },
      toJSON() { return { type: "Buffer", data: Array.from(this) }; },
    };
    for (const k of Object.keys(extra)) if (!Object.prototype.hasOwnProperty.call(P, k)) define(P, { [k]: extra[k] });
    if (typeof Buf.compare !== "function") define(Buf, { compare: cmp });
  }

  // ---- the handler
  let app = null;
  // The handler's env: its environment, its tenant's object storage and
  // its own database.
  let env = Object.freeze(Object.assign(Object.create(null), N.env, { OBJECTS, DB }));
  // A layer of a shared base (main.rs) has its own environment.
  function setEnv(e) {
    env = Object.freeze(Object.assign(Object.create(null), e, { OBJECTS, DB }));
    if (typeof G.process === "object") G.process.env = Object.assign({}, e);
  }
  function init(a) {
    app = a;
    return !!a && typeof a.fetch === "function";
  }
  function fail(id, e) {
    console.error("jsrt: the handler failed:", e);
    N.respond(id, 500, "", [["content-type", "text/plain;charset=UTF-8"]], N.utf8Encode("internal error\n"));
  }
  function serve(id, method, target, headers, body) {
    let req;
    try {
      const host = headers.find((p) => p[0].toLowerCase() === "host");
      const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? target : `http://${host ? host[1] : "localhost"}${target.startsWith("/") ? "" : "/"}${target}`;
      req = new Request(url, { method, headers, body: method === "GET" || method === "HEAD" || body.length === 0 ? null : body });
    } catch (e) {
      N.respond(id, 400, "", [["content-type", "text/plain;charset=UTF-8"]], N.utf8Encode(`bad request: ${e.message}\n`));
      return;
    }
    const ctx = {
      waitUntil(p) { Promise.resolve(p).catch((e) => console.error("jsrt: waitUntil:", e)); },
      passThroughOnException() {},
    };
    let p;
    try {
      p = Promise.resolve(app.fetch(req, env, ctx));
    } catch (e) {
      p = Promise.reject(e);
    }
    p.then((res) => {
      if (!(res instanceof Response)) throw new TypeError("fetch() must return a Response (or a promise of one)");
      if (res.type === "error") { N.respond(id, 502, "", [], null); return; }
      if (res.webSocket) {
        const up = (req.headers.get("upgrade") || "").toLowerCase() === "websocket";
        if (method !== "GET" || !up) throw new TypeError("a WebSocket's Response is for a WebSocket handshake (GET, Upgrade: websocket)");
        const server = res.webSocket[PEER];
        if (!server[ACCEPTED]) throw new TypeError("call accept() on the server end before returning its client end");
        N.upgrade(id, [...res.headers]);
        server[WS_ID] = id;
        sockets.set(id, server);
        for (const r of server[QUEUED].splice(0)) N.wsSend(id, r);
        if (server.readyState >= 2) { N.wsEnd(id); sockets.delete(id); }
        return;
      }
      const b = method === "HEAD" ? null : res[BYTES];
      N.respond(id, res.status, res.statusText, [...res.headers], b);
    }).catch((e) => fail(id, e));
  }
  // ---- Math.random: xoshiro128** seeded from the entropy device, in
  // place of the engine's own, whose seed is fixed when the context is
  // made. A clone of a frozen template (main.rs) would share that seed
  // with every other clone; reseed() gives each its own.
  let r0 = 1, r1 = 0, r2 = 0, r3 = 0;
  const rotl = (x, k) => (x << k) | (x >>> (32 - k));
  const next32 = () => {
    const out = Math.imul(rotl(Math.imul(r1, 5), 7), 9) >>> 0;
    const t = r1 << 9;
    r2 ^= r0; r3 ^= r1; r1 ^= r2; r0 ^= r3; r2 ^= t; r3 = rotl(r3, 11);
    return out;
  };
  const reseed = () => {
    const a = crypto.getRandomValues(new Uint32Array(4));
    [r0, r1, r2, r3] = a;
    if ((r0 | r1 | r2 | r3) === 0) r0 = 1;
  };
  reseed();
  Object.defineProperty(Math, "random", {
    value: function random() { return ((next32() >>> 5) * 67108864 + (next32() >>> 6)) / 9007199254740992; },
    writable: true, configurable: true, enumerable: false,
  });

  return { init, serve, next, tick, reseed, setEnv, fetched, fetchFailed, wsRecord, wsGone };
})
