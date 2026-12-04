// pip for the lab's Python: packages come from PyPI, fetched by the page
// (PyPI and files.pythonhosted.org allow it: Access-Control-Allow-Origin *),
// and are installed as wheels, one file each, which CPython imports from
// directly (zipimport). Page JavaScript, not verified.
//
// Only pure-Python packages work: this CPython is a WASI build that loads no
// compiled extensions. A package with no pure wheel is built from its source
// archive when its Python files stand alone (MarkupSafe's are a fallback for
// its C speedups); otherwise pip says it cannot be installed.
//
// Installed to SITE (one .whl per package, plus sitecustomize.py, which puts
// them on sys.path). Each wheel is repacked so zipimport can read it (an
// empty __init__.py for a namespace package, which zipimport does not
// support), then precompiled in a Python task: a .pyc beside every .py, so a
// request does not compile Flask again every time.

// Not under /usr: this CPython's own files are mounted over /usr, which hides
// the disk's /usr from it.
export const SITE = "/lib/python3.12/site-packages";
export const PY_VERSION = "3.12.0";
const INDEX = "https://pypi.org/pypi";
const enc = new TextEncoder(), dec = new TextDecoder();

// How pip reaches PyPI (tests put a stand-in index here).
export const pipConfig = { fetch: (...a) => globalThis.fetch(...a) };

// The pip arguments of a command line, or null: pip, pip3, pip3.12,
// python -m pip, python3 -m pip.
export function pipArgs(argv) {
  const b = String(argv[0] ?? "").split("/").pop();
  if (/^pip(3(\.\d+)?)?$/.test(b)) return argv.slice(1);
  if (/^python(3(\.\d+)?)?$/.test(b) && argv[1] === "-m" && argv[2] === "pip") return argv.slice(3);
  return null;
}

// The path hook, for a Python whose sitecustomize is not the lab's own (the
// demo terminal); the base image's /etc/lab/sitecustomize.py does the same.
export const SITE_HOOK = `# Wheels installed by the lab's pip: each is imported from directly.
import os as _os, sys as _sys
_d = ${JSON.stringify(SITE)}
if _os.path.isdir(_d):
    for _f in sorted(_os.listdir(_d)):
        if _f.endswith(".whl"):
            _sys.path.append(_d + "/" + _f)
`;

// Run in a Python task after an install: a .pyc beside each .py in the new
// wheels (zipimport uses a .pyc whose source time matches).
export const PRECOMPILE = `import sys, zipfile, os, time, importlib._bootstrap_external as be
for w in sys.argv[1:]:
    with zipfile.ZipFile(w) as z:
        items = [(i, z.read(i)) for i in z.infolist()]
    with zipfile.ZipFile(w + ".tmp", "w", zipfile.ZIP_DEFLATED) as out:
        for i, data in items:
            if i.filename.endswith(".pyc"):
                continue
            out.writestr(i, data)
            if i.filename.endswith(".py"):
                try:
                    code = compile(data, w + "/" + i.filename, "exec", dont_inherit=True)
                except SyntaxError:
                    continue
                mtime = int(time.mktime(i.date_time + (0, 0, -1)))
                out.writestr(i.filename + "c", be._code_to_timestamp_pyc(code, mtime, len(data) & 0xFFFFFFFF))
    os.replace(w + ".tmp", w)
`;

// ------------------------------------------------------------ versions --

export const normalize = (n) => n.toLowerCase().replace(/[-_.]+/g, "-");

// PEP 440, the parts that matter here: release, pre, post, dev.
export function parseVersion(v) {
  const m = /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9.]+)?\s*$/i.exec(v);
  if (!m) return null;
  const pre = m[3] ? [{ a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 }[m[3].toLowerCase()], +(m[4] || 0)] : null;
  const post = m[5] != null ? +m[5] : m[6] ? +(m[7] || 0) : null;
  const dev = m[8] ? +(m[9] || 0) : null;
  return { epoch: +(m[1] || 0), release: m[2].split(".").map(Number), pre, post, dev, text: v };
}
const isPre = (v) => !!(v.pre || v.dev != null);
export function cmpVersion(a, b) {
  if (a.epoch !== b.epoch) return a.epoch - b.epoch;
  const n = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < n; i++) { const d = (a.release[i] ?? 0) - (b.release[i] ?? 0); if (d) return d; }
  // dev < pre < (final) < post
  const key = (v) => [v.pre ? 1 : v.dev != null && v.post == null ? 0 : 2, v.pre?.[0] ?? 0, v.pre?.[1] ?? 0, v.post ?? -1, v.dev != null ? v.dev : Infinity];
  const ka = key(a), kb = key(b);
  for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] < kb[i] ? -1 : 1;
  return 0;
}
// "~=1.4.5, >=1.4, !=1.5.*" against a version.
export function satisfies(v, spec) {
  if (!spec || !spec.trim()) return true;
  return spec.split(",").map((s) => s.trim()).filter(Boolean).every((c) => {
    const m = /^(~=|===|==|!=|<=|>=|<|>)\s*(.+)$/.exec(c);
    if (!m) return true;
    const [, op, raw] = m;
    if (op === "===") return v.text === raw;
    if ((op === "==" || op === "!=") && raw.endsWith(".*")) {
      const pre = raw.slice(0, -2).split(".").map(Number);
      const hit = pre.every((x, i) => (v.release[i] ?? 0) === x);
      return op === "==" ? hit : !hit;
    }
    const w = parseVersion(raw);
    if (!w) return true;
    const d = cmpVersion(v, w);
    switch (op) {
      case "==": return d === 0;
      case "!=": return d !== 0;
      case "<=": return d <= 0;
      case ">=": return d >= 0;
      case "<": return d < 0 && !(isPre(v) && !isPre(w) && cmpVersion({ ...v, pre: null, dev: null, post: null }, w) === 0);
      case ">": return d > 0 && !(v.post != null && w.post == null && cmpVersion({ ...v, post: null }, w) === 0);
      case "~=": { const up = w.release.slice(0, Math.max(1, w.release.length - 1)); up[up.length - 1]++; return d >= 0 && cmpVersion(v, { epoch: w.epoch, release: up, pre: null, post: null, dev: 0 }) < 0; }
    }
    return true;
  });
}

// ------------------------------------------------------ requirements --

// "name[extra1,extra2] (>=1.0) ; marker" -> { name, extras, spec, marker }
export function parseRequirement(s) {
  const [main, marker] = splitMarker(s);
  const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*\(?\s*([^;()]*?)\s*\)?\s*$/.exec(main);
  if (!m) return null;
  if (/@/.test(m[3])) return { name: m[1], extras: [], spec: "", marker, url: m[3] };
  return { name: m[1], extras: (m[2] ?? "").split(",").map((x) => x.trim()).filter(Boolean), spec: m[3].replace(/\s+/g, ""), marker };
}
function splitMarker(s) {
  let q = null;
  for (let i = 0; i < s.length; i++) {
    if (q) { if (s[i] === q) q = null; continue; }
    if (s[i] === '"' || s[i] === "'") q = s[i];
    else if (s[i] === ";") return [s.slice(0, i), s.slice(i + 1).trim()];
  }
  return [s, null];
}

// PEP 508 markers, for this Python: WASI CPython 3.12.
export function markerTrue(marker, extras = []) {
  if (!marker) return true;
  const env = { python_version: "3.12", python_full_version: PY_VERSION, os_name: "posix", sys_platform: "wasi", platform_system: "", platform_machine: "wasm32", platform_python_implementation: "CPython", implementation_name: "cpython", implementation_version: PY_VERSION, platform_release: "", platform_version: "" };
  const toks = marker.match(/"[^"]*"|'[^']*'|\(|\)|===|==|!=|<=|>=|~=|<|>|\bnot in\b|\bin\b|\band\b|\bor\b|[A-Za-z_][A-Za-z0-9_.]*/g) ?? [];
  let i = 0;
  const peek = () => toks[i], take = () => toks[i++];
  const value = () => { const t = take(); return /^["']/.test(t) ? { lit: t.slice(1, -1) } : { var: t }; };
  const atom = () => {
    if (peek() === "(") { take(); const v = or(); take(); return v; }
    const l = value(), op = take(), r = value();
    const isExtra = l.var === "extra" || r.var === "extra";
    if (isExtra) { const want = normalize((l.lit ?? r.lit) || ""); const has = extras.map(normalize).includes(want); return op === "==" ? has : op === "!=" ? !has : false; }
    const lv = l.lit ?? env[l.var] ?? "", rv = r.lit ?? env[r.var] ?? "";
    if (op === "in") return rv.includes(lv);
    if (op === "not in") return !rv.includes(lv);
    const a = parseVersion(lv), b = parseVersion(rv);
    if (a && b && /version/.test(l.var ?? r.var ?? "")) return satisfies(a, op + rv);
    return op === "==" ? lv === rv : op === "!=" ? lv !== rv : false;
  };
  const and = () => { let v = atom(); while (peek() === "and") { take(); const w = atom(); v = v && w; } return v; };
  const or = () => { let v = and(); while (peek() === "or") { take(); const w = and(); v = v || w; } return v; };
  try { return or(); } catch { return false; }
}

// Requires-Dist lines of a METADATA / PKG-INFO file, and its name and version.
export function readMetadata(text) {
  const head = text.split(/\r?\n\r?\n/)[0];
  const field = (k) => [...head.matchAll(new RegExp(`^${k}:\\s*(.*)$`, "gmi"))].map((m) => m[1].trim());
  return { name: field("Name")[0], version: field("Version")[0], requires: field("Requires-Dist"), requiresPython: field("Requires-Python")[0] ?? "", summary: field("Summary")[0] ?? "" };
}

// --------------------------------------------------------------- zip --

const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = (d) => { let c = 0xffffffff; for (let i = 0; i < d.length; i++) c = CRC[(c ^ d[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
async function stream(data, how, kind) {
  const s = new Blob([data]).stream().pipeThrough(kind === "in" ? new DecompressionStream(how) : new CompressionStream(how));
  return new Uint8Array(await new Response(s).arrayBuffer());
}

// [{ name, data, time, date }] from a zip archive.
export async function unzip(buf) {
  const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let e = buf.length - 22;
  while (e >= 0 && v.getUint32(e, true) !== 0x06054b50) e--;
  if (e < 0) throw new Error("not a zip archive");
  const n = v.getUint16(e + 10, true);
  let p = v.getUint32(e + 16, true);
  const out = [];
  for (let k = 0; k < n; k++) {
    if (v.getUint32(p, true) !== 0x02014b50) throw new Error("bad zip directory");
    const method = v.getUint16(p + 10, true), time = v.getUint16(p + 12, true), date = v.getUint16(p + 14, true);
    const csize = v.getUint32(p + 20, true), nlen = v.getUint16(p + 28, true), xlen = v.getUint16(p + 30, true), clen = v.getUint16(p + 32, true), off = v.getUint32(p + 42, true);
    const name = dec.decode(buf.subarray(p + 46, p + 46 + nlen));
    p += 46 + nlen + xlen + clen;
    if (name.endsWith("/")) continue;
    const start = off + 30 + v.getUint16(off + 26, true) + v.getUint16(off + 28, true);
    const raw = buf.subarray(start, start + csize);
    const data = method === 0 ? raw.slice() : method === 8 ? await stream(raw, "deflate-raw", "in") : null;
    if (!data) throw new Error(`zip entry ${name}: compression method ${method}`);
    out.push({ name, data, time, date });
  }
  return out;
}

// A zip archive (deflated) from [{ name, data, time?, date? }].
export async function zip(entries) {
  const parts = [], dir = [];
  let off = 0;
  const now = new Date();
  const dtime = (now.getUTCHours() << 11) | (now.getUTCMinutes() << 5) | (now.getUTCSeconds() >> 1);
  const ddate = ((now.getUTCFullYear() - 1980) << 9) | ((now.getUTCMonth() + 1) << 5) | now.getUTCDate();
  for (const e of entries) {
    const name = enc.encode(e.name), comp = await stream(e.data, "deflate-raw", "out"), crc = crc32(e.data);
    const h = new DataView(new ArrayBuffer(30));
    h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(6, 0x0800, true); h.setUint16(8, 8, true);
    h.setUint16(10, e.time ?? dtime, true); h.setUint16(12, e.date ?? ddate, true);
    h.setUint32(14, crc, true); h.setUint32(18, comp.length, true); h.setUint32(22, e.data.length, true); h.setUint16(26, name.length, true);
    parts.push(new Uint8Array(h.buffer), name, comp);
    const c = new DataView(new ArrayBuffer(46));
    c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, 0x0800, true); c.setUint16(10, 8, true);
    c.setUint16(12, e.time ?? dtime, true); c.setUint16(14, e.date ?? ddate, true);
    c.setUint32(16, crc, true); c.setUint32(20, comp.length, true); c.setUint32(24, e.data.length, true); c.setUint16(28, name.length, true); c.setUint32(42, off, true);
    dir.push(new Uint8Array(c.buffer), name);
    off += 30 + name.length + comp.length;
  }
  const dsize = dir.reduce((a, d) => a + d.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, entries.length, true); end.setUint16(10, entries.length, true); end.setUint32(12, dsize, true); end.setUint32(16, off, true);
  return new Uint8Array(await new Blob([...parts, ...dir, end.buffer]).arrayBuffer());
}

// [{ name, data }] from a .tar.gz.
export async function untgz(buf) {
  const t = await stream(buf, "gzip", "in");
  const out = [];
  let p = 0, longName = null, paxPath = null;
  const str = (a, b) => dec.decode(t.subarray(a, b)).replace(/\0.*$/s, "");
  while (p + 512 <= t.length) {
    if (t[p] === 0) break;
    let name = str(p, p + 100);
    const prefix = str(p + 345, p + 500);
    if (prefix) name = prefix + "/" + name;
    const size = parseInt(str(p + 124, p + 136).trim() || "0", 8);
    const type = String.fromCharCode(t[p + 156] || 48);
    const data = t.subarray(p + 512, p + 512 + size);
    p += 512 + Math.ceil(size / 512) * 512;
    if (type === "L") { longName = dec.decode(data).replace(/\0.*$/s, ""); continue; }
    if (type === "x") { const m = /\d+ path=([^\n]*)\n/.exec(dec.decode(data)); paxPath = m ? m[1] : null; continue; }
    if (type === "g") continue;
    name = paxPath ?? longName ?? name; paxPath = longName = null;
    if (type === "0" || type === "\0" || type === "7") out.push({ name, data: data.slice() });
  }
  return out;
}

// --------------------------------------------------------------- pip --

const PURE = /-(?:py3|py2\.py3|py3\d*|py2\.py3\d*)-none-any\.whl$/;

// Repack a wheel so zipimport can read it: every directory of a package
// that holds .py files gets an __init__.py (zipimport has no namespace
// packages); .pyc files are dropped (made again for this Python).
async function repack(files) {
  const names = new Set(files.map((f) => f.name));
  const dirs = new Set();
  for (const f of files) {
    if (!f.name.endsWith(".py") || /\.(dist|egg)-info\//.test(f.name) || !f.name.includes("/")) continue;
    let d = f.name.slice(0, f.name.lastIndexOf("/"));
    while (d && !/\.data$/.test(d.split("/")[0])) { dirs.add(d); d = d.includes("/") ? d.slice(0, d.lastIndexOf("/")) : ""; }
  }
  const add = [...dirs].filter((d) => !names.has(d + "/__init__.py")).map((d) => ({ name: d + "/__init__.py", data: new Uint8Array() }));
  // A wheel's .data/purelib goes to the top level.
  const kept = files.filter((f) => !f.name.endsWith(".pyc") && !/__pycache__\//.test(f.name)).map((f) => {
    const m = /^[^/]+\.data\/(?:purelib|platlib)\/(.*)$/.exec(f.name);
    return m ? { ...f, name: m[1] } : f;
  }).filter((f) => !/^[^/]+\.data\//.test(f.name));
  return { data: await zip([...kept, ...add]), namespaces: add.map((a) => a.name.slice(0, -12).replace(/\//g, ".")) };
}

// A wheel from a source archive: its packages' Python files, if they stand
// alone (no C, Cython or Rust extension that is not optional).
async function wheelFromSdist(name, version, buf) {
  const files = await untgz(buf);
  const root = files[0]?.name.split("/")[0] ?? "";
  const rel = files.map((f) => ({ ...f, rel: f.name.slice(root.length + 1) }));
  const pkginfo = rel.find((f) => f.rel === "PKG-INFO");
  const meta = pkginfo ? readMetadata(dec.decode(pkginfo.data)) : { requires: [] };
  // Dependencies from pyproject.toml when PKG-INFO has none (dynamic).
  if (!meta.requires.length) {
    const pp = rel.find((f) => f.rel === "pyproject.toml");
    const m = pp && /^dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(dec.decode(pp.data));
    if (m) meta.requires = [...m[1].matchAll(/"([^"]+)"|'([^']+)'/g)].map((x) => x[1] ?? x[2]);
  }
  const base = rel.some((f) => f.rel.startsWith("src/") && f.rel.endsWith("/__init__.py")) ? "src/" : "";
  const skip = /^(tests?|docs?|examples?|benchmarks?|scripts|tools|build|ci)\//;
  const tops = new Set(rel.filter((f) => f.rel.startsWith(base) && f.rel.endsWith("/__init__.py")).map((f) => f.rel.slice(base.length).split("/")[0]).filter((t) => !skip.test(t + "/")));
  const mods = rel.filter((f) => f.rel.startsWith(base) && /^[^/]+\.py$/.test(f.rel.slice(base.length)) && !/^(setup|conftest|noxfile|tasks)\.py$/.test(f.rel.slice(base.length)));
  if (!tops.size && !mods.length) throw new Error(`${name} ${version}: no Python package found in its source archive`);
  const out = [];
  for (const f of rel) {
    const r = f.rel.slice(base.length);
    if (!f.rel.startsWith(base) || !tops.has(r.split("/")[0])) continue;
    if (/\.(pyx|pxd|c|h|cpp|rs)$/.test(r)) continue;
    out.push({ name: r, data: f.data });
  }
  const pyFiles = out.filter((f) => f.name.endsWith(".py"));
  for (const t of tops) {
    const has = pyFiles.filter((f) => f.name.startsWith(t + "/"));
    const native = rel.filter((f) => f.rel.slice(base.length).startsWith(t + "/") && /\.(pyx|c|cpp|rs)$/.test(f.rel)).length;
    if (native && has.length <= 1) throw new Error(`${name} ${version} needs compiled code (C, Cython or Rust), which this Python cannot load`);
  }
  out.push(...mods.map((f) => ({ name: f.rel.slice(base.length), data: f.data })));
  const di = `${name.replace(/-/g, "_")}-${version}.dist-info`;
  out.push({ name: `${di}/METADATA`, data: pkginfo?.data ?? enc.encode(`Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n`) });
  out.push({ name: `${di}/WHEEL`, data: enc.encode("Wheel-Version: 1.0\nGenerator: lab-pip\nRoot-Is-Purelib: true\nTag: py3-none-any\n") });
  out.push({ name: `${di}/RECORD`, data: new Uint8Array() });
  return { files: out, requires: meta.requires };
}

// pip's resolver, newest first: `reqs` (requirement strings) -> the wheels to
// install, [{ name, version, file, data, fromSource, namespaces }].
// `installed`: normalized name -> version already there.
export async function resolve(reqs, { fetch = pipConfig.fetch, log = () => {}, installed = new Map(), noDeps = false, upgrade = false } = {}) {
  const want = new Map();   // normalized name -> { name, specs: [], extras: Set, from }
  const chosen = new Map(); // normalized name -> result
  const queue = [];
  const addReq = (s, from) => {
    const r = typeof s === "string" ? parseRequirement(s) : s;
    if (!r) throw new Error(`invalid requirement: ${s}`);
    if (r.url) throw new Error(`${r.name}: installing from a URL is not supported`);
    const k = normalize(r.name);
    const w = want.get(k) ?? { name: r.name, specs: [], extras: new Set(), from };
    if (r.spec) w.specs.push(r.spec);
    const newExtra = r.extras.some((e) => !w.extras.has(e));
    r.extras.forEach((e) => w.extras.add(e));
    want.set(k, w);
    if (chosen.has(k)) {
      const c = chosen.get(k);
      if (!satisfies(parseVersion(c.version), r.spec)) throw new Error(`cannot satisfy ${r.name}${r.spec} (needed by ${from}): ${c.version} was already chosen for ${c.from}`);
      if (newExtra) queue.push(k);
    } else queue.push(k);
  };
  for (const r of reqs) addReq(r, "you");
  const metaCache = new Map();
  const getJson = async (url) => {
    const r = await fetch(url, { headers: { Accept: "application/json" } });
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
    return r.json();
  };
  while (queue.length) {
    const k = queue.shift();
    const w = want.get(k);
    const spec = w.specs.join(",");
    if (!chosen.has(k)) {
      if (!upgrade && installed.has(k) && satisfies(parseVersion(installed.get(k)), spec)) {
        chosen.set(k, { name: w.name, version: installed.get(k), skip: true, from: w.from });
        log(`Requirement already satisfied: ${w.name} (${installed.get(k)})`);
        continue;
      }
      let j = metaCache.get(k);
      if (!j) { j = await getJson(`${INDEX}/${encodeURIComponent(k)}/json`); metaCache.set(k, j); }
      if (!j) throw new Error(`No matching distribution found for ${w.name} (PyPI has no project with that name)`);
      const allowPre = /\d(a|b|rc|dev)/.test(spec);
      const cands = Object.entries(j.releases ?? {})
        .map(([ver, files]) => ({ ver, v: parseVersion(ver), files: files.filter((f) => !f.yanked) }))
        .filter((c) => c.v && c.files.length && (allowPre || !isPre(c.v)) && satisfies(c.v, spec))
        .sort((a, b) => cmpVersion(b.v, a.v));
      let pick = null, binaryOnly = null;
      for (const c of cands) {
        const okPy = (f) => !f.requires_python || satisfies(parseVersion(PY_VERSION), f.requires_python);
        const wheel = c.files.find((f) => f.packagetype === "bdist_wheel" && PURE.test(f.filename) && okPy(f));
        const sdist = c.files.find((f) => f.packagetype === "sdist" && /\.tar\.gz$/.test(f.filename) && okPy(f));
        if (wheel || sdist) { pick = { ver: c.ver, file: wheel ?? sdist }; break; }
        if (!binaryOnly && c.files.some(okPy)) binaryOnly = c.ver;
      }
      if (!pick) throw new Error(binaryOnly ? `${w.name} ${binaryOnly} has only compiled builds (no pure-Python wheel or source), which this Python cannot load` : `No matching distribution found for ${w.name}${spec ? " " + spec : ""}`);
      log(`Collecting ${w.name}${spec ? spec : ""}${w.from !== "you" ? ` (from ${w.from})` : ""}`);
      log(`  Downloading ${pick.file.filename} (${(pick.file.size / 1024).toFixed(0)} kB)`);
      const r = await fetch(pick.file.url);
      if (!r.ok) throw new Error(`${pick.file.url}: HTTP ${r.status}`);
      const buf = new Uint8Array(await r.arrayBuffer());
      const want256 = pick.file.digests?.sha256;
      if (want256 && globalThis.crypto?.subtle) {
        const got = [...new Uint8Array(await crypto.subtle.digest("SHA-256", buf))].map((b) => b.toString(16).padStart(2, "0")).join("");
        if (got !== want256) throw new Error(`${pick.file.filename}: SHA-256 does not match PyPI's (${got})`);
      }
      let files, requires, fromSource = false;
      if (pick.file.packagetype === "sdist") {
        log(`  Building ${w.name} ${pick.ver} from source: its pure-Python parts only`);
        ({ files, requires } = await wheelFromSdist(j.info?.name ?? w.name, pick.ver, buf));
        fromSource = true;
      } else {
        files = await unzip(buf);
        const m = files.find((f) => /^[^/]+\.dist-info\/METADATA$/.test(f.name));
        requires = m ? readMetadata(dec.decode(m.data)).requires : [];
      }
      const { data, namespaces } = await repack(files);
      const name = j.info?.name ?? w.name;
      chosen.set(k, { name, version: pick.ver, file: `${name.replace(/-/g, "_")}-${pick.ver}-py3-none-any.whl`, data, fromSource, namespaces, requires, from: w.from });
    }
    const c = chosen.get(k);
    if (noDeps || c.skip) continue;
    for (const d of c.requires ?? []) {
      const r = parseRequirement(d);
      if (!r || !markerTrue(r.marker, [...w.extras])) continue;
      addReq(r, c.name);
    }
  }
  return [...chosen.values()].filter((c) => !c.skip);
}

// ----------------------------------------------------------- command --

// `pip ARGS` against a disk: `io` = { list(dir) -> [{ path, dir }]|null,
// read(path) -> bytes|null, put(path, data) -> err, rm(path), python(argv) ->
// { code, stdout, stderr } }. Returns { code, out, err }.
export async function pipCommand(args, io, { fetch = pipConfig.fetch } = {}) {
  let out = "", err = "";
  const log = (l) => { out += l + "\n"; };
  const sub = args.find((a) => !a.startsWith("-"));
  const rest = args.slice(args.indexOf(sub) + 1);
  if (args.includes("--version") || args.includes("-V")) return { code: 0, out: `pip 24.0 (lab) from ${SITE} (python 3.12)\n`, err };
  const installed = async () => {
    const l = (await io.list(SITE)) ?? [];
    const m = new Map();
    for (const e of l) { const x = /^([^/]+)-([^-/]+)-py3-none-any\.whl$/.exec(e.path.split("/").pop()); if (x) m.set(normalize(x[1]), { name: x[1], version: x[2], path: e.path }); }
    return m;
  };
  switch (sub) {
    case "install": {
      const reqs = [];
      let noDeps = false, upgrade = false, quiet = false;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === "-r" || a === "--requirement") {
          const f = rest[++i];
          const d = f && await io.read(f);
          if (d == null) return { code: 1, out, err: `ERROR: Could not open requirements file: ${f}\n` };
          for (const l of dec.decode(d).split("\n")) { const t = l.replace(/(^|\s)#.*$/, "").trim(); if (t && !t.startsWith("-")) reqs.push(t); }
        } else if (a === "--no-deps") noDeps = true;
        else if (a === "-U" || a === "--upgrade") upgrade = true;
        else if (a === "-q" || a === "--quiet") quiet = true;
        else if (a.startsWith("-")) continue;
        else reqs.push(a);
      }
      if (!reqs.length) return { code: 1, out, err: "ERROR: You must give at least one requirement to install (see \"pip help install\")\n" };
      const have = await installed();
      let wheels;
      try {
        wheels = await resolve(reqs, { fetch, log, noDeps, upgrade, installed: new Map([...have].map(([k, v]) => [k, v.version])) });
      } catch (e) {
        return { code: 1, out: quiet ? "" : out, err: `ERROR: ${e.message}\n` };
      }
      if (!wheels.length) return { code: 0, out: quiet ? "" : out, err };
      log(`Installing collected packages: ${wheels.map((w) => w.name).join(", ")}`);
      const paths = [];
      if (io.mkdir) await io.mkdir(SITE);
      for (const w of wheels) {
        const old = have.get(normalize(w.name));
        if (old) await io.rm(old.path);
        const p = `${SITE}/${w.file}`;
        const e = await io.put(p, w.data);
        if (e) return { code: 1, out, err: `ERROR: could not write ${p} (error ${e}: the disk holds 16 MiB, 8 MiB a file, 128 entries)\n` };
        paths.push(p);
      }
      if (io.hook) await io.hook();
      const r = await io.python(["python", "-c", PRECOMPILE, ...paths]);
      if (r.code !== 0) err += `WARNING: precompiling failed, imports will compile each time:\n${dec.decode(r.stderr)}`;
      log(`Successfully installed ${wheels.map((w) => `${w.name}-${w.version}`).join(" ")}`);
      const src = wheels.filter((w) => w.fromSource);
      if (src.length) log(`(built from source, pure-Python parts only: ${src.map((w) => w.name).join(", ")})`);
      return { code: 0, out: quiet ? "" : out, err };
    }
    case "uninstall": {
      const have = await installed();
      for (const n of rest.filter((a) => !a.startsWith("-"))) {
        const h = have.get(normalize(n));
        if (!h) { err += `WARNING: Skipping ${n} as it is not installed.\n`; continue; }
        await io.rm(h.path);
        log(`Successfully uninstalled ${h.name}-${h.version}`);
      }
      return { code: 0, out, err };
    }
    case "list": case "freeze": {
      const have = [...(await installed()).values()].sort((a, b) => a.name.localeCompare(b.name));
      if (sub === "freeze") return { code: 0, out: have.map((h) => `${h.name}==${h.version}\n`).join(""), err };
      const w = Math.max(7, ...have.map((h) => h.name.length));
      return { code: 0, out: `${"Package".padEnd(w)} Version\n${"-".repeat(w)} -------\n` + have.map((h) => `${h.name.padEnd(w)} ${h.version}\n`).join(""), err };
    }
    case "show": {
      const have = await installed();
      for (const n of rest.filter((a) => !a.startsWith("-"))) {
        const h = have.get(normalize(n));
        if (!h) { err += `WARNING: Package(s) not found: ${n}\n`; continue; }
        const files = await unzip(await io.read(h.path));
        const m = files.find((f) => /\.dist-info\/METADATA$/.test(f.name));
        const md = m ? readMetadata(dec.decode(m.data)) : { requires: [], summary: "" };
        log(`Name: ${h.name}\nVersion: ${h.version}\nSummary: ${md.summary}\nLocation: ${h.path}\nRequires: ${md.requires.filter((r) => !/extra\s*==/.test(r)).map((r) => parseRequirement(r)?.name).filter(Boolean).join(", ")}`);
      }
      return { code: err && !out ? 1 : 0, out, err };
    }
    default:
      return { code: sub ? 1 : 0, out: sub ? "" : "Usage: pip install NAME... | -r requirements.txt, pip list, pip show NAME, pip uninstall NAME, pip freeze\n", err: sub ? `ERROR: unknown command "${sub}"\n` : "" };
  }
}
