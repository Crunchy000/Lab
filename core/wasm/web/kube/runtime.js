// The lab's container runtime: a container is an image's files (a disk
// image made through the core's verified store) plus its config, and every
// process in it is a task on a node's core. Page JavaScript, not verified:
// it decides which program a command runs, the task's environment and which
// disk image it gets; the core and the wasm engine keep the task in its box.
//
// Programs: `python` (CPython 3.12) and `ruby` (CRuby 3.4) are prebuilt
// WASI 0.1 interpreters; every other command is one of rbox's coreutils
// applets (WASI 0.3). An image has the programs of its base: python or
// ruby (plus the applets), rbox alone, or nothing (scratch).
//
// Working directory: the WASI libcs in these programs start in "/" and
// ignore the initial-cwd the core reports, so for WORKDIR the runtime makes
// a relative script or file argument absolute, and a two-line start-up hook
// in the base image (/etc/lab) changes directory (PYTHONPATH sitecustomize,
// RUBYOPT -r), so the program's own relative paths work too.
import { makeShell } from "../core.js";
import { SITE_HOOK, pipArgs, pipCommand } from "./pip.js";
import { diskIo } from "./samples.js";

const enc = new TextEncoder(), dec = new TextDecoder();

export const APPLETS = "base64 basename cat comm cp cut date dirname echo expr factor false fold head ls mkdir mv nl od paste printf pwd rm rmdir seq sort tac tail tee touch tr true uniq wc yes uname rg".split(" ");
// Applets whose non-option arguments are paths (resolved against WORKDIR).
const PATH_APPLETS = new Set("base64 cat comm cp cut fold head ls mkdir mv nl od paste rm rmdir sort tac tail tee touch uniq wc".split(" "));
// Extra arguments a program always gets.
export const BUNDLE_ARGS = { ruby: ["--disable-gems"] };

// The program (bundle) a command runs, or null.
export function programOf(cmd) {
  const b = String(cmd).split("/").pop();
  if (/^python(3(\.\d+)?)?$/.test(b)) return "python";
  if (b === "ruby") return "ruby";
  if (APPLETS.includes(b)) return "rbox";
  return null;
}

// Base images: what each provides. Their files are made by `baseDisk`.
export const BASES = {
  python: { programs: ["python", "rbox"], tags: ["3.12", "3.12-wasi", "latest"], env: { PYTHONUNBUFFERED: "1", PYTHONDONTWRITEBYTECODE: "1", PYTHON_VERSION: "3.12.0" }, cmd: ["python3"], about: "CPython 3.12 (WASI 0.1, with its standard library) and rbox's coreutils" },
  ruby: { programs: ["ruby", "rbox"], tags: ["3.4", "latest"], env: { RUBY_VERSION: "3.4" }, cmd: ["ruby", "-e", "puts RUBY_DESCRIPTION"], about: "CRuby 3.4 (WASI 0.1, no standard library) and rbox's coreutils" },
  rbox: { programs: ["rbox"], tags: ["latest"], env: {}, cmd: ["uname", "-a"], about: "rbox: 35 coreutils applets and ripgrep (WASI 0.3)" },
  busybox: { programs: ["rbox"], tags: ["latest"], env: {}, cmd: ["uname", "-a"], about: "an alias of rbox" },
  scratch: { programs: [], tags: [], env: {}, cmd: [], about: "empty" },
};

const SITE_PY = "# lab runtime: start in WORKDIR (the WASI libc starts in /).\nimport os\nos.chdir(os.environ.get('PWD') or '/')\n" + SITE_HOOK;
const CHDIR_RB = "# lab runtime: start in WORKDIR (the WASI libc starts in /).\nDir.chdir(ENV['PWD'] || '/')\n";

// The files of a base image, as a disk image: a few directories, an
// os-release, and the WORKDIR hooks.
export async function baseDisk(node, base) {
  if (base === "scratch") return null;
  let r = await node.run("rbox", ["mkdir", "-p", "/etc/lab", "/tmp", "/root", "/usr/local/bin"], {});
  let disk = r.disk;
  const files = { "/etc/os-release": `NAME="Lab wasm"\nID=lab\nPRETTY_NAME="Lab wasm (${base}, ${BASES[base].about})"\n` };
  if (base === "python") files["/etc/lab/sitecustomize.py"] = SITE_PY;
  if (base === "ruby") files["/etc/lab/chdir.rb"] = CHDIR_RB;
  for (const [p, c] of Object.entries(files)) {
    r = await node.put(disk, p, enc.encode(c));
    if (r.err) throw new Error(`base image ${base}: cannot write ${p}`);
    disk = r.disk;
  }
  return disk;
}

// ------------------------------------------------------- disk images --

// A disk image (the core's snapshot, see machine.rs): [kind u8 (0 file,
// 1 directory)][name length u16][name, no leading /][length u32][data]...
export function readDisk(bytes) {
  const out = [];
  if (!bytes) return out;
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let i = 0;
  while (i + 3 <= bytes.length) {
    const dir = bytes[i] === 1, nl = v.getUint16(i + 1, true);
    const name = dec.decode(bytes.subarray(i + 3, i + 3 + nl));
    const len = v.getUint32(i + 3 + nl, true);
    const at = i + 7 + nl;
    out.push({ name, dir, data: dir ? null : bytes.subarray(at, at + len) });
    i = at + len;
  }
  return out;
}
export function writeDisk(entries) {
  const parts = entries.map((e) => {
    const n = enc.encode(e.name), d = e.dir ? new Uint8Array() : e.data;
    const b = new Uint8Array(7 + n.length + d.length), v = new DataView(b.buffer);
    b[0] = e.dir ? 1 : 0; v.setUint16(1, n.length, true); b.set(n, 3); v.setUint32(3 + n.length, d.length, true); b.set(d, 7 + n.length);
    return b;
  });
  const out = new Uint8Array(parts.reduce((a, b) => a + b.length, 0));
  let o = 0;
  for (const b of parts) { out.set(b, o); o += b.length; }
  return out;
}
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// Volumes: before each task the runtime lays each mount's files over the
// container's disk at its path; after it, a writable mount's changes go
// back to the volume (so another pod, or the next one, sees them).
// A mount: { path, file (one file, a subPath), load() -> Map(rel -> bytes,
// or null for a directory) | bytes when `file`, save?({ put: Map, del: [] }) }.
function overlay(disk, mounts) {
  let es = readDisk(disk);
  const seen = [];
  const dirs = new Set(es.filter((e) => e.dir).map((e) => e.name));
  const addDir = (d) => {
    const parts = d.split("/");
    for (let i = 1; i <= parts.length; i++) { const x = parts.slice(0, i).join("/"); if (x && !dirs.has(x)) { dirs.add(x); es.push({ name: x, dir: true, data: null }); } }
  };
  for (const m of mounts) {
    const root = m.path.replace(/^\/+|\/+$/g, "");
    if (m.file) {
      es = es.filter((e) => e.name !== root);
      const data = m.load();
      if (root.includes("/")) addDir(root.slice(0, root.lastIndexOf("/")));
      if (data) es.push({ name: root, dir: false, data });
      seen.push(null);
      continue;
    }
    es = es.filter((e) => e.name !== root && !e.name.startsWith(root + "/"));
    for (const d of [...dirs]) if (d === root || d.startsWith(root + "/")) dirs.delete(d);
    addDir(root);
    const files = m.load();
    for (const [rel, data] of files) {
      if (data === null) addDir(`${root}/${rel}`);
      else { if (rel.includes("/")) addDir(`${root}/${rel.slice(0, rel.lastIndexOf("/"))}`); es.push({ name: `${root}/${rel}`, dir: false, data }); }
    }
    seen.push(files);
  }
  // Directories first, parents before children.
  es.sort((a, b) => (b.dir - a.dir) || (a.dir ? a.name.split("/").length - b.name.split("/").length : 0));
  return { disk: writeDisk(es), seen };
}
function collect(disk, mounts, seen) {
  const es = readDisk(disk);
  mounts.forEach((m, i) => {
    if (!m.save || m.file) return;
    const root = m.path.replace(/^\/+|\/+$/g, "");
    const now = new Map();
    for (const e of es) if (e.name.startsWith(root + "/")) now.set(e.name.slice(root.length + 1), e.dir ? null : e.data);
    const was = seen[i], put = new Map(), del = [];
    for (const [k, v] of now) { const w = was.get(k); if (w === undefined || (v === null) !== (w === null) || (v && !same(v, w))) put.set(k, v && v.slice()); }
    for (const k of was.keys()) if (!now.has(k)) del.push(k);
    if (put.size || del.length) m.save({ put, del });
  });
}

const abs = (wd, p) => (p.startsWith("/") ? p : (wd.replace(/\/+$/, "") + "/" + p).replace(/\/\.\//g, "/").replace(/\/\.$/, ""));

// Resolve a command's path arguments against WORKDIR (see the top).
function resolveArgs(prog, argv, wd) {
  if (!wd || wd === "/") return argv;
  const out = [argv[0]];
  if (prog === "python" || prog === "ruby") {
    const takesValue = prog === "python" ? new Set(["-c", "-m", "-W", "-X", "-Q"]) : new Set(["-e", "-r", "-I", "-C", "-E", "-x"]);
    let i = 1;
    for (; i < argv.length; i++) {
      const a = argv[i];
      if (a === "-c" || a === "-m" || (prog === "ruby" && a === "-e")) { out.push(...argv.slice(i)); return out; }
      if (a.startsWith("-")) { out.push(a); if (takesValue.has(a) && i + 1 < argv.length) out.push(argv[++i]); continue; }
      out.push(abs(wd, a), ...argv.slice(i + 1));
      return out;
    }
    return out;
  }
  const b = String(argv[0]).split("/").pop();
  if (PATH_APPLETS.has(b)) {
    const rest = argv.slice(1).map((a) => (a.startsWith("-") ? a : abs(wd, a)));
    if (b === "ls" && !rest.some((a) => !a.startsWith("-"))) rest.push(wd);
    return [argv[0], ...rest];
  }
  return argv;
}

// A container: `image` ({ config: { programs, env, workdir, ... } }) and its
// own copy of the image's disk on `node`. `exec` runs one command as a task
// (shell form `sh -c '...'` through the demo's small shell); the disk
// changes it makes stay with the container.
export function makeContainer({ node, image, disk = image.disk, env = {}, workdir = null, hostname = "localhost", mounts = [] }) {
  const cfg = image.config;
  const wd = workdir || cfg.workdir || "/";
  const self = {
    disk,
    node,
    // A throwaway copy on the same disk: what it changes is never kept.
    // Each request to a server runs on one, so no request sees files an
    // earlier one wrote (like the arm core's lambda tasks). Volumes stay
    // mounted: what a request writes to one is kept, as on a real server.
    fork() {
      return makeContainer({ node: self.node, image, disk: self.disk, env, workdir, hostname, mounts });
    },
    // Run argv; `extraEnv` (a request's CGI variables) is added to the environment.
    async exec(argv, stdin = new Uint8Array(), limits = { timeMs: 10_000 }, extraEnv = {}) {
      if (!argv.length) return { code: 127, stdout: new Uint8Array(), stderr: enc.encode("no command given (the image has no CMD or ENTRYPOINT)\n"), disk: self.disk };
      const b0 = String(argv[0]).split("/").pop();
      if ((b0 === "sh" || b0 === "bash") && argv[1] === "-c") return self.shell(argv[2] ?? "", stdin, limits, extraEnv);
      const pa = pipArgs(argv);
      if (pa && cfg.programs.includes("python")) return self.pip(pa, limits);
      const prog = programOf(argv[0]);
      if (!prog || !cfg.programs.includes(prog)) {
        return { code: 127, stdout: new Uint8Array(), stderr: enc.encode(`exec: "${argv[0]}": executable file not found in $PATH\n`), disk: self.disk };
      }
      if (b0 === "pwd") return { code: 0, stdout: enc.encode(wd + "\n"), stderr: new Uint8Array(), disk: self.disk };
      const e = { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: "/root", HOSTNAME: hostname, ...cfg.env, ...env, ...extraEnv, PWD: wd };
      if (prog === "python") e.PYTHONPATH = "/etc/lab" + (e.PYTHONPATH ? ":" + e.PYTHONPATH : "");
      if (prog === "ruby") e.RUBYOPT = "-r/etc/lab/chdir.rb" + (e.RUBYOPT ? " " + e.RUBYOPT : "");
      const args = resolveArgs(prog, argv, wd);
      const head = prog === "rbox" ? [b0] : [prog, ...(BUNDLE_ARGS[prog] ?? [])];
      let disk = self.disk, seen = null;
      if (mounts.length) ({ disk, seen } = overlay(disk, mounts));
      const r = await node.run(prog, [...head, ...args.slice(1)], { stdin, disk, env: e, limits });
      if (!r.trapped) {
        self.disk = r.disk;
        if (mounts.length && r.disk) collect(r.disk, mounts, seen);
      }
      return r;
    },
    async put(path, data, append) {
      const r = await node.put(self.disk, abs(wd, path), data, append);
      if (!r.err) self.disk = r.disk;
      return r.err;
    },
    // pip, run here (see pip.js): PyPI is fetched by the page; the wheels
    // are written to the container's disk and precompiled in a Python task.
    async pip(args, limits) {
      const run = (argv, lim = limits) => self.exec(argv, new Uint8Array(), lim);
      const io = {
        ...diskIo((argv) => run(argv)),
        read: (p) => diskIo((argv) => run(argv)).read(abs(wd, p)),
        put: (p, d) => self.put(p, d, false),
        rm: (p) => run(["rm", "-f", p]),
        mkdir: (d) => run(["mkdir", "-p", d]),
        python: (argv) => run(argv, { ...limits, timeMs: Math.max(limits.timeMs ?? 0, 60_000) }),
      };
      const r = await pipCommand(args, io);
      return { code: r.code, stdout: enc.encode(r.out), stderr: enc.encode(r.err), disk: self.disk };
    },
    // `sh -c LINE`: `;` and `&&` lists over the demo shell's pipes and redirects.
    async shell(line, stdin, limits, extraEnv) {
      const sh = makeShell((argv, s) => self.exec(argv, s && s.length ? s : stdin, limits, extraEnv), (p, d, a) => self.put(p, d, a));
      let out = "", err = "", code = 0;
      for (const { cmd, op } of splitList(line)) {
        if (op === "&&" && code !== 0) continue;
        const r = await sh.run(cmd);
        out += r.out; err += r.err; code = r.code ?? 0;
      }
      return { code, stdout: enc.encode(out), stderr: enc.encode(err), disk: self.disk };
    },
  };
  return self;
}

// Split a shell line at `;` and `&&` outside quotes: [{ cmd, op }] where op
// is how the command joins the one before it.
export function splitList(l) {
  const out = []; let cur = "", q = null, op = ";";
  for (let i = 0; i < l.length; i++) {
    const c = l[i];
    if (q) { if (c === q) q = null; cur += c; continue; }
    if (c === "'" || c === '"') { q = c; cur += c; continue; }
    if (c === ";" || (c === "&" && l[i + 1] === "&")) {
      if (cur.trim()) out.push({ cmd: cur.trim(), op });
      op = c === ";" ? ";" : "&&"; cur = "";
      if (c === "&") i++;
      continue;
    }
    cur += c;
  }
  if (cur.trim()) out.push({ cmd: cur.trim(), op });
  return out;
}

// ------------------------------------------------------------------ CGI --
// A request to a server container: the container's command runs as one
// task with the request in its environment (CGI/1.1, RFC 3875) and the body
// on stdin; its stdout is the response (headers, a blank line, the body).
export const REASONS = { 200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 302: "Found", 304: "Not Modified", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout" };

export async function cgiRequest(container, argv, req, { serverName = "localhost", serverPort = 80, remoteAddr = "10.244.0.1" } = {}) {
  const u = new URL(req.url);
  const body = req.body ?? new Uint8Array();
  // A path with a bad %-escape (`/%E0`) is the client's error, not a crash.
  let pathInfo;
  try { pathInfo = decodeURIComponent(u.pathname); } catch {
    return { status: 400, headers: [["content-type", "text/plain"]], body: enc.encode("400 Bad Request: the path has an invalid %-escape\n"), stderr: new Uint8Array(), code: 0, ms: 0 };
  }
  const env = {
    GATEWAY_INTERFACE: "CGI/1.1", SERVER_PROTOCOL: "HTTP/1.1", SERVER_SOFTWARE: "lab-kubelet/1",
    REQUEST_METHOD: req.method, SCRIPT_NAME: "", PATH_INFO: pathInfo,
    QUERY_STRING: u.search.replace(/^\?/, ""), REQUEST_URI: u.pathname + u.search,
    SERVER_NAME: serverName, SERVER_PORT: String(serverPort), REMOTE_ADDR: remoteAddr,
  };
  if (body.length) env.CONTENT_LENGTH = String(body.length);
  for (const [k, v] of req.headers ?? []) {
    const n = k.toLowerCase();
    if (n === "content-type") env.CONTENT_TYPE = v;
    else if (n !== "content-length") env["HTTP_" + n.toUpperCase().replace(/-/g, "_")] = v;
  }
  const t0 = performance.now();
  const r = await container.fork().exec(argv, body, { timeMs: 10_000 }, env);
  const ms = performance.now() - t0;
  const res = parseCgi(r.stdout);
  if (r.code !== 0 || !res) {
    const why = r.code !== 0 ? `the container's command exited with code ${r.code}` : "the container's command did not print CGI headers";
    return { status: 502, headers: [["content-type", "text/plain"]], body: enc.encode(`502 Bad Gateway: ${why}\n`), stderr: r.stderr, code: r.code, ms, failed: true };
  }
  return { ...res, stderr: r.stderr, code: 0, ms };
}

// Parse CGI output: header lines, a blank line, the body. null if invalid.
export function parseCgi(out) {
  let i = -1, sep = 0;
  for (let k = 0; k < out.length; k++) {
    if (out[k] === 10 && out[k + 1] === 10) { i = k; sep = 2; break; }
    if (out[k] === 13 && out[k + 1] === 10 && out[k + 2] === 13 && out[k + 3] === 10) { i = k; sep = 4; break; }
  }
  if (i < 0) {
    // Headers only, with no blank line at the end.
    const t = dec.decode(out);
    if (!/^[A-Za-z][\w-]*:/.test(t)) return null;
    i = out.length; sep = 0;
  }
  const head = dec.decode(out.subarray(0, i)).split(/\r?\n/).filter(Boolean);
  const headers = [];
  let status = 200;
  for (const l of head) {
    const m = /^([A-Za-z][\w-]*):\s*(.*)$/.exec(l);
    if (!m) return null;
    if (m[1].toLowerCase() === "status") status = parseInt(m[2], 10) || 200;
    else headers.push([m[1].toLowerCase(), m[2]]);
  }
  if (!headers.length && status === 200 && !head.length) return null;
  if (headers.some(([k]) => k === "location") && !head.some((l) => /^status:/i.test(l))) status = 302;
  const body = out.subarray(Math.min(out.length, i + sep));
  return { status, headers, body };
}
