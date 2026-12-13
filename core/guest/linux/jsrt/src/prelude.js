// The JavaScript side of jsrt (main.rs): the Web APIs a Workers-style
// handler expects, over a few natives (N), and the hooks the loop calls.
//
//   console, setTimeout/setInterval/clear*, queueMicrotask, performance.now,
//   crypto.getRandomValues/randomUUID, TextEncoder/TextDecoder, atob/btoa,
//   URL/URLSearchParams, Headers, Request, Response.
//
// Bodies are bytes (no ReadableStream yet). URL is a small parser for
// absolute URLs until a full one is vendored.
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

  // ---- crypto
  const crypto = {
    getRandomValues(a) {
      if (!ArrayBuffer.isView(a) || a instanceof Float32Array || a instanceof Float64Array || a instanceof DataView)
        throw new TypeError("expected an integer typed array");
      if (a.byteLength > 65536) throw new DOMException("at most 65536 bytes", "QuotaExceededError");
      N.random(new Uint8Array(a.buffer, a.byteOffset, a.byteLength));
      return a;
    },
    randomUUID() {
      const b = crypto.getRandomValues(new Uint8Array(16));
      b[6] = (b[6] & 0x0f) | 0x40;
      b[8] = (b[8] & 0x3f) | 0x80;
      const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
      return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    },
  };

  // ---- URLSearchParams and URL
  const formEncode = (s) =>
    encodeURIComponent(s).replace(/[!'()~]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase()).replace(/%20/g, "+");
  const formDecode = (s) => {
    s = s.replace(/\+/g, " ");
    try { return decodeURIComponent(s); } catch { return s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))); }
  };
  class URLSearchParams {
    #l = [];
    #url = null;
    constructor(init = "") {
      if (init instanceof URLSearchParams) this.#l = init.#l.map((p) => p.slice());
      else if (typeof init === "object" && init !== null) {
        if (typeof init[Symbol.iterator] === "function")
          for (const p of init) { const a = [...p]; if (a.length !== 2) throw new TypeError("each pair needs a name and a value"); this.#l.push([String(a[0]), String(a[1])]); }
        else for (const k of Object.keys(init)) this.#l.push([k, String(init[k])]);
      } else this.#parse(String(init));
    }
    #parse(s) {
      this.#l = [];
      if (s.startsWith("?")) s = s.slice(1);
      for (const part of s.split("&")) {
        if (!part) continue;
        const i = part.indexOf("=");
        this.#l.push(i < 0 ? [formDecode(part), ""] : [formDecode(part.slice(0, i)), formDecode(part.slice(i + 1))]);
      }
    }
    static _attach(p, url, query) { p.#url = url; p.#parse(query); }
    static _reset(p, query) { p.#parse(query); }
    #update() { if (this.#url) URL._setQuery(this.#url, this.toString()); }
    get size() { return this.#l.length; }
    append(k, v) { this.#l.push([String(k), String(v)]); this.#update(); }
    delete(k, v) { k = String(k); this.#l = this.#l.filter((p) => p[0] !== k || (v !== undefined && p[1] !== String(v))); this.#update(); }
    get(k) { k = String(k); const p = this.#l.find((p) => p[0] === k); return p ? p[1] : null; }
    getAll(k) { k = String(k); return this.#l.filter((p) => p[0] === k).map((p) => p[1]); }
    has(k, v) { k = String(k); return this.#l.some((p) => p[0] === k && (v === undefined || p[1] === String(v))); }
    set(k, v) {
      k = String(k); v = String(v);
      const i = this.#l.findIndex((p) => p[0] === k);
      if (i < 0) this.#l.push([k, v]);
      else { this.#l[i][1] = v; this.#l = this.#l.filter((p, j) => j <= i || p[0] !== k); }
      this.#update();
    }
    sort() { this.#l.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)); this.#update(); }
    forEach(cb, self) { for (const [k, v] of this.#l) cb.call(self, v, k, this); }
    *entries() { for (const p of this.#l) yield [p[0], p[1]]; }
    *keys() { for (const p of this.#l) yield p[0]; }
    *values() { for (const p of this.#l) yield p[1]; }
    [Symbol.iterator]() { return this.entries(); }
    toString() { return this.#l.map(([k, v]) => `${formEncode(k)}=${formEncode(v)}`).join("&"); }
    get [Symbol.toStringTag]() { return "URLSearchParams"; }
  }

  const SPECIAL = { "http:": "80", "https:": "443", "ws:": "80", "wss:": "443", "ftp:": "21", "file:": "" };
  // Percent-encode what may not appear raw in a part, keeping %XX.
  const pct = (s, re) => s.replace(re, (c) => Array.from(N.utf8Encode(c), (b) => "%" + b.toString(16).toUpperCase().padStart(2, "0")).join(""));
  const PATH_RE = /[^\x21\x24-\x3b\x3d\x40-\x5f\x61-\x7a\x7c\x7e]|[\ud800-\udbff][\udc00-\udfff]/gu;
  const QUERY_RE = /[^\x21\x24-\x3b\x3d\x3f-\x7e]|[\ud800-\udbff][\udc00-\udfff]/gu;
  const FRAG_RE = /[^\x21\x23-\x3b\x3d\x3f-\x5f\x61-\x7e]|[\ud800-\udbff][\udc00-\udfff]/gu;
  function normPath(path, special) {
    if (special) path = path.replace(/\\/g, "/");
    const segs = path.split("/");
    const out = [];
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i];
      const last = i === segs.length - 1;
      if (s === "." || /^%2e$/i.test(s)) { if (last) out.push(""); }
      else if (s === ".." || /^(\.|%2e)(\.|%2e)$/i.test(s)) { if (out.length > 1) out.pop(); if (last) out.push(""); }
      else out.push(s);
    }
    let p = out.join("/");
    if (special && !p.startsWith("/")) p = "/" + p;
    return pct(p, PATH_RE);
  }
  const ABS_RE = /^([A-Za-z][A-Za-z0-9+.-]*):(.*)$/s;
  class URL {
    #protocol = ""; #username = ""; #password = ""; #hostname = ""; #port = ""; #pathname = ""; #search = ""; #hash = "";
    #params = new URLSearchParams();
    constructor(input, base) {
      input = String(input).replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, "").replace(/[\t\n\r]/g, "");
      let m = ABS_RE.exec(input);
      if (!m) {
        if (base === undefined) throw new TypeError(`Invalid URL: ${input}`);
        const b = base instanceof URL ? base : new URL(base);
        this.#resolve(input, b);
      } else this.#parseAbs(m[1].toLowerCase() + ":", m[2], base !== undefined && !m[2].startsWith("/") && SPECIAL[m[1].toLowerCase() + ":"] !== undefined ? (base instanceof URL ? base : new URL(base)) : null);
      URLSearchParams._attach(this.#params, this, this.#search);
    }
    #parseAbs(protocol, rest, base) {
      this.#protocol = protocol;
      const special = SPECIAL[protocol] !== undefined;
      if (special) rest = rest.replace(/\\/g, "/");
      if (base && base.protocol === protocol && !rest.startsWith("/")) { this.#resolve(rest, base); return; }
      let h = rest.indexOf("#");
      if (h >= 0) { this.#hash = rest.slice(h); rest = rest.slice(0, h); }
      let q = rest.indexOf("?");
      if (q >= 0) { this.#search = rest.slice(q); rest = rest.slice(0, q); }
      if (rest.startsWith("//") || (special && protocol !== "file:")) {
        rest = rest.replace(/^\/*/, "");
        const e = rest.search(/[/]/);
        const auth = e < 0 ? rest : rest.slice(0, e);
        rest = e < 0 ? "" : rest.slice(e);
        this.#authority(auth, special);
        this.#pathname = normPath(rest, special);
      } else {
        this.#pathname = special ? normPath(rest, true) : pct(rest, PATH_RE);
      }
      this.#search = this.#search.length > 1 ? pct(this.#search, QUERY_RE) : "";
      this.#hash = this.#hash.length > 1 ? pct(this.#hash, FRAG_RE) : "";
    }
    #authority(auth, special) {
      const at = auth.lastIndexOf("@");
      if (at >= 0) {
        const ui = auth.slice(0, at);
        auth = auth.slice(at + 1);
        const c = ui.indexOf(":");
        this.#username = pct(c < 0 ? ui : ui.slice(0, c), /[^\x21\x24-\x2e\x30-\x39\x41-\x5a\x5f\x61-\x7a\x7e%]/gu);
        this.#password = c < 0 ? "" : pct(ui.slice(c + 1), /[^\x21\x24-\x2e\x30-\x39\x41-\x5a\x5f\x61-\x7a\x7e%]/gu);
      }
      const pm = /^(\[[^\]]*\]|[^:]*)(?::(\d*))?$/.exec(auth);
      if (!pm) throw new TypeError(`Invalid URL: bad host or port in ${auth}`);
      let host = pm[1];
      if (special) {
        try { host = decodeURIComponent(host); } catch { throw new TypeError(`Invalid URL: bad host ${host}`); }
        host = host.toLowerCase();
        if (!host && this.#protocol !== "file:") throw new TypeError("Invalid URL: empty host");
        if (/[\x00-\x20#%/:<>?@[\\\]^|]/.test(host.replace(/^\[.*\]$/, ""))) throw new TypeError(`Invalid URL: bad host ${host}`);
      }
      this.#hostname = host;
      const port = pm[2] || "";
      if (port && (Number(port) > 65535)) throw new TypeError(`Invalid URL: bad port ${port}`);
      this.#port = port === "" ? "" : String(Number(port));
      if (SPECIAL[this.#protocol] === this.#port) this.#port = "";
    }
    #resolve(input, b) {
      this.#protocol = b.protocol;
      const special = SPECIAL[b.protocol] !== undefined;
      if (special) input = input.replace(/\\/g, "/");
      if (input.startsWith("//")) { this.#parseAbs(b.protocol, input, null); return; }
      this.#username = b.username; this.#password = b.password; this.#hostname = b.hostname; this.#port = b.port;
      let h = input.indexOf("#");
      let frag = "";
      if (h >= 0) { frag = input.slice(h); input = input.slice(0, h); }
      let q = input.indexOf("?");
      let query = null;
      if (q >= 0) { query = input.slice(q); input = input.slice(0, q); }
      if (input === "") {
        this.#pathname = b.pathname;
        this.#search = query === null ? b.search : query.length > 1 ? pct(query, QUERY_RE) : "";
      } else {
        const dir = input.startsWith("/") ? "" : b.pathname.slice(0, b.pathname.lastIndexOf("/") + 1);
        this.#pathname = normPath(dir + input, special);
        this.#search = query && query.length > 1 ? pct(query, QUERY_RE) : "";
      }
      this.#hash = frag.length > 1 ? pct(frag, FRAG_RE) : "";
    }
    static _setQuery(u, q) { u.#search = q ? "?" + q : ""; }
    static canParse(u, b) { try { new URL(u, b); return true; } catch { return false; } }
    static parse(u, b) { try { return new URL(u, b); } catch { return null; } }
    get protocol() { return this.#protocol; }
    set protocol(v) { v = String(v).replace(/:.*$/, "").toLowerCase() + ":"; if ((SPECIAL[v] !== undefined) === (SPECIAL[this.#protocol] !== undefined) && /^[a-z][a-z0-9+.-]*:$/.test(v)) { this.#protocol = v; if (SPECIAL[v] === this.#port) this.#port = ""; } }
    get username() { return this.#username; }
    set username(v) { this.#username = pct(String(v), /[^\x21\x24-\x2e\x30-\x39\x41-\x5a\x5f\x61-\x7a\x7e%]/gu); }
    get password() { return this.#password; }
    set password(v) { this.#password = pct(String(v), /[^\x21\x24-\x2e\x30-\x39\x41-\x5a\x5f\x61-\x7a\x7e%]/gu); }
    get hostname() { return this.#hostname; }
    set hostname(v) { const old = [this.#username, this.#password, this.#port]; this.#authority(String(v), SPECIAL[this.#protocol] !== undefined); [this.#username, this.#password, this.#port] = old; }
    get port() { return this.#port; }
    set port(v) { v = String(v).replace(/\D.*$/, ""); if (v === "") this.#port = ""; else if (Number(v) <= 65535) this.#port = SPECIAL[this.#protocol] === String(Number(v)) ? "" : String(Number(v)); }
    get host() { return this.#port ? `${this.#hostname}:${this.#port}` : this.#hostname; }
    set host(v) { const old = [this.#username, this.#password]; this.#authority(String(v), SPECIAL[this.#protocol] !== undefined); [this.#username, this.#password] = old; }
    get origin() { return SPECIAL[this.#protocol] !== undefined && this.#protocol !== "file:" ? `${this.#protocol}//${this.host}` : "null"; }
    get pathname() { return this.#pathname; }
    set pathname(v) { this.#pathname = normPath(String(v), SPECIAL[this.#protocol] !== undefined); }
    get search() { return this.#search; }
    set search(v) { v = String(v); if (v.startsWith("?")) v = v.slice(1); this.#search = v ? "?" + pct(v, QUERY_RE) : ""; URLSearchParams._reset(this.#params, this.#search); }
    get searchParams() { return this.#params; }
    get hash() { return this.#hash; }
    set hash(v) { v = String(v); if (v.startsWith("#")) v = v.slice(1); this.#hash = v ? "#" + pct(v, FRAG_RE) : ""; }
    get href() {
      const auth = this.#hostname !== "" || SPECIAL[this.#protocol] !== undefined
        ? "//" + (this.#username || this.#password ? this.#username + (this.#password ? ":" + this.#password : "") + "@" : "") + this.host
        : "";
      return this.#protocol + auth + this.#pathname + this.#search + this.#hash;
    }
    set href(v) { const u = new URL(v); this.#protocol = u.protocol; this.#username = u.username; this.#password = u.password; this.#hostname = u.hostname; this.#port = u.port; this.#pathname = u.pathname; this.#search = u.search; this.#hash = u.hash; URLSearchParams._reset(this.#params, this.#search); }
    toString() { return this.href; }
    toJSON() { return this.href; }
    get [Symbol.toStringTag]() { return "URL"; }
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

  class Response extends Body {
    #status; #statusText; #headers; #type = "default"; #url = "";
    constructor(body = null, init = {}) {
      super();
      const status = init.status === undefined ? 200 : Number(init.status);
      if (!Number.isInteger(status) || status < 200 || status > 599) throw new RangeError(`invalid status: ${init.status}`);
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
    get redirected() { return false; }
    get body() { return null; }
    clone() {
      if (this[USED]) throw new TypeError("Body has already been used");
      const r = new Response(null, { status: this.#status === 0 ? 200 : this.#status, statusText: this.#statusText, headers: this.#headers });
      r[BYTES] = this[BYTES];
      r.#type = this.#type;
      r.#status = this.#status;
      return r;
    }
    get [Symbol.toStringTag]() { return "Response"; }
  }

  if (typeof G.DOMException !== "function") {
    G.DOMException = class DOMException extends Error {
      constructor(message = "", name = "Error") { super(message); this.name = name; }
    };
  }

  const t0 = N.now();
  const performance = { timeOrigin: Date.now() - t0, now: () => N.now() - t0 };
  define(G, {
    console,
    setTimeout: (fn, ms, ...a) => addTimer(fn, ms, a, false),
    setInterval: (fn, ms, ...a) => addTimer(fn, ms, a, true),
    clearTimeout: clearTimer,
    clearInterval: clearTimer,
    queueMicrotask: (fn) => {
      if (typeof fn !== "function") throw new TypeError("the callback must be a function");
      Promise.resolve().then(() => fn());
    },
    TextEncoder, TextDecoder, crypto, URL, URLSearchParams, Headers, Request, Response,
  });
  if (typeof G.performance !== "object") define(G, { performance });
  if (typeof G.atob !== "function") define(G, { atob, btoa });
  if (typeof G.structuredClone !== "function")
    define(G, { structuredClone: (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v))) });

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
  const env = Object.freeze(Object.assign(Object.create(null), N.env));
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
      const b = method === "HEAD" ? null : res[BYTES];
      N.respond(id, res.status, res.statusText, [...res.headers], b);
    }).catch((e) => fail(id, e));
  }
  return { init, serve, next, tick };
})
