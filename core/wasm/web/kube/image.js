// Images, the image builder (Dockerfile) and the lab registry. Page
// JavaScript, not verified. An image is a config (programs, env, workdir,
// entrypoint, cmd, exposed ports, labels) and its files: one disk image,
// made through the core's verified store, so an image holds at most 16 MiB,
// 8 MiB a file, 128 files and directories. Each COPY or RUN step writes into
// the disk image with tasks on the build node (RUN runs the command itself
// as a task, like `docker build`); each step's result is a layer in the
// image's history.
//
// References follow Docker's rules: "hello" is docker.io/library/hello:latest;
// a first component with a dot, a colon or "localhost" is a registry host.
// The lab registry is `registry.lab`; docker.io has only the base images
// (python, ruby, rbox, busybox).
import { BASES, baseDisk, makeContainer, programOf } from "./runtime.js";

const enc = new TextEncoder(), dec = new TextDecoder();
export const REGISTRY = "registry.lab";

export function parseRef(ref) {
  let host = "docker.io", path = String(ref).trim(), digest = null;
  const at = path.indexOf("@");
  if (at >= 0) { digest = path.slice(at + 1); path = path.slice(0, at); }
  const i = path.indexOf("/");
  if (i > 0 && (/[.:]/.test(path.slice(0, i)) || path.slice(0, i) === "localhost")) { host = path.slice(0, i); path = path.slice(i + 1); }
  let tag = "latest";
  const c = path.lastIndexOf(":");
  if (c > 0) { tag = path.slice(c + 1); path = path.slice(0, c); }
  if (!/^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$/.test(path) || !/^[\w][\w.-]{0,127}$/.test(tag)) return null;
  if (host === "docker.io" && !path.includes("/")) path = "library/" + path;
  const repoShort = host === "docker.io" ? path.replace(/^library\//, "") : `${host}/${path}`;
  return { host, path, tag, digest, full: `${host}/${path}:${tag}`, repo: repoShort, short: `${repoShort}:${tag}` };
}

async function sha256(parts) {
  const n = parts.reduce((a, p) => a + p.length, 0), all = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { all.set(p, o); o += p.length; }
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", all));
  return "sha256:" + [...h].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Expand $VAR, ${VAR}, ${VAR:-word}, ${VAR:+word}; \$ is a literal $.
export function expandVars(s, vars) {
  return s.replace(/\\\$|\$\{(\w+)(?::([-+])([^}]*))?\}|\$(\w+)/g, (m, a, op, word, b) => {
    if (m === "\\$") return "$";
    const k = a ?? b, v = vars[k];
    if (op === "-") return v ? v : word;
    if (op === "+") return v ? word : "";
    return v ?? "";
  });
}

// Dockerfile -> [{ cmd, args, json, line }]: line continuations, comments.
export function parseDockerfile(text) {
  const out = [];
  const lines = text.replace(/\r/g, "").split("\n");
  let buf = "", start = 0;
  for (let i = 0; i < lines.length; i++) {
    let l = lines[i];
    if (!buf && /^\s*#/.test(l)) continue;
    if (buf && /^\s*#/.test(l)) continue;
    if (!buf) start = i + 1;
    if (/\\\s*$/.test(l)) { buf += l.replace(/\\\s*$/, "") + " "; continue; }
    buf += l;
    const t = buf.trim(); buf = "";
    if (!t) continue;
    const m = /^(\w+)\s*(.*)$/s.exec(t);
    if (!m) throw new Error(`Dockerfile:${start}: cannot parse "${t}"`);
    const rest = m[2].trim();
    let json = null;
    if (rest.startsWith("[")) { try { const j = JSON.parse(rest); if (Array.isArray(j) && j.every((x) => typeof x === "string")) json = j; } catch {} }
    out.push({ cmd: m[1].toUpperCase(), args: rest, json, line: start });
  }
  return out;
}

// Split "a b 'c d'" into words (for COPY, EXPOSE...).
function words(s) {
  const out = []; let cur = null, q = null;
  for (const c of s) {
    if (q) { if (c === q) q = null; else cur += c; continue; }
    if (c === "'" || c === '"') { q = c; cur ??= ""; continue; }
    if (/\s/.test(c)) { if (cur !== null) out.push(cur); cur = null; continue; }
    cur = (cur ?? "") + c;
  }
  if (cur !== null) out.push(cur);
  return out;
}

// key=value pairs (ENV/LABEL/ARG), or the legacy "ENV key value".
function kvPairs(s, legacy = true) {
  const w = words(s);
  if (legacy && w.length >= 2 && !w[0].includes("=")) { const i = s.search(/\s/); return [[w[0], s.slice(i).trim().replace(/^["']|["']$/g, "")]]; }
  return w.map((x) => { const i = x.indexOf("="); return i < 0 ? [x, null] : [x.slice(0, i), x.slice(i + 1)]; });
}

const normPath = (p) => {
  const out = [];
  for (const s of p.split("/")) { if (!s || s === ".") continue; if (s === "..") { if (!out.length) return null; out.pop(); } else out.push(s); }
  return out.join("/");
};
const globRe = (g) => new RegExp("^" + g.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]") + "$");

// The engine: local images (`docker images`), the builder, and the lab
// registry. `node` is the build node (a node.js runner).
export function makeEngine({ node, now = () => Date.now() }) {
  const images = new Map();      // id -> image
  const tags = new Map();        // full ref -> id
  const registry = new Map();    // "host/path" -> Map(tag -> image)
  const baseCache = new Map();
  const listeners = new Set();
  const changed = () => { for (const f of listeners) f(); };

  async function baseImage(name, tag) {
    const b = BASES[name];
    if (!b || (name !== "scratch" && !b.tags.includes(tag))) return null;
    const key = `${name}:${tag}`;
    if (!baseCache.has(key)) {
      baseCache.set(key, (async () => {
        const disk = await baseDisk(node, name);
        const config = { base: name, programs: b.programs, env: { ...b.env }, workdir: "/", entrypoint: [], cmd: [...b.cmd], exposed: [], labels: { "org.opencontainers.image.description": b.about }, user: "" };
        const img = { config, disk, history: [{ created_by: `lab base image ${name}:${tag} (${b.about})`, size: disk?.length ?? 0 }], created: 0 };
        img.id = await digestOf(img);
        return img;
      })());
    }
    return baseCache.get(key);
  }

  async function digestOf(img) {
    return sha256([enc.encode(JSON.stringify(img.config)), img.disk ?? new Uint8Array()]);
  }

  function store(img, refs = []) {
    images.set(img.id, img);
    for (const r of refs) tags.set(r.full, img.id);
    changed();
  }

  // A local image by reference or id prefix.
  function local(ref) {
    const r = parseRef(ref);
    if (r && tags.has(r.full)) return images.get(tags.get(r.full));
    const id = String(ref).replace(/^sha256:/, "");
    if (/^[0-9a-f]{4,64}$/.test(id)) for (const [k, v] of images) if (k.slice(7).startsWith(id)) return v;
    return null;
  }

  // Pull: a base image from docker.io, or an image from the lab registry.
  // Returns { image } or { error }.
  async function pull(ref) {
    const r = parseRef(ref);
    if (!r) return { error: `invalid reference format: "${ref}"` };
    if (r.host === "docker.io") {
      const name = r.path.replace(/^library\//, "");
      if (r.path.startsWith("library/") && BASES[name] && name !== "scratch") {
        const img = await baseImage(name, r.tag);
        if (img) return { image: img, ref: r };
        return { error: `manifest for ${r.short} not found: manifest unknown (the lab has ${name}:${BASES[name].tags.join(", " + name + ":")})` };
      }
      return { error: `pull access denied for ${r.repo}, repository does not exist or may require 'docker login' (docker.io in the lab has only python, ruby, rbox and busybox; push your images to ${REGISTRY})` };
    }
    if (r.host === REGISTRY || r.host === "localhost:5000") {
      const img = registry.get(`${REGISTRY}/${r.path}`)?.get(r.tag);
      if (img) return { image: img, ref: r };
      return { error: `${r.host}/${r.path}:${r.tag}: not found (push it first: docker push ${REGISTRY}/${r.path}:${r.tag})` };
    }
    return { error: `Get "https://${r.host}/v2/": dial tcp: lookup ${r.host}: no such host (the lab's registry is ${REGISTRY})` };
  }

  function push(ref) {
    const r = parseRef(ref);
    if (!r) return { error: `invalid reference format: "${ref}"` };
    const img = local(ref);
    if (!img) return { error: `An image does not exist locally with the tag: ${r.short}` };
    if (r.host === "docker.io") return { error: `denied: requested access to the resource is denied (to push to the lab registry, tag it ${REGISTRY}/${r.repo}:${r.tag})` };
    if (r.host !== REGISTRY && r.host !== "localhost:5000") return { error: `Get "https://${r.host}/v2/": dial tcp: lookup ${r.host}: no such host` };
    const key = `${REGISTRY}/${r.path}`;
    if (!registry.has(key)) registry.set(key, new Map());
    registry.get(key).set(r.tag, img);
    changed();
    return { image: img, ref: r };
  }

  function tag(src, dst) {
    const img = local(src);
    const r = parseRef(dst);
    if (!img) return { error: `No such image: ${src}` };
    if (!r) return { error: `invalid reference format: "${dst}"` };
    tags.set(r.full, img.id);
    changed();
    return { image: img };
  }

  function rmi(ref) {
    const r = parseRef(ref);
    if (r && tags.has(r.full)) {
      const id = tags.get(r.full);
      tags.delete(r.full);
      const out = [`Untagged: ${r.short}`];
      if (![...tags.values()].includes(id)) { images.delete(id); out.push(`Deleted: ${id}`); }
      changed();
      return { out };
    }
    const img = local(ref);
    if (!img) return { error: `No such image: ${ref}` };
    const refs = [...tags].filter(([, v]) => v === img.id).map(([k]) => k);
    for (const k of refs) tags.delete(k);
    images.delete(img.id);
    changed();
    return { out: [...refs.map((k) => `Untagged: ${parseRef(k).short}`), `Deleted: ${img.id}`] };
  }

  // Build. `ctx` reads the build context from the shell's disk:
  // { read(path) -> Uint8Array|null, list(dir) -> [{ path, dir }] (recursive) }.
  // `log(line)` gets the build output as it happens.
  async function build({ dockerfile, contextDir, ctx, tagsOut = [], buildArgs = {}, target = null, log = () => {} }) {
    const t0 = performance.now();
    const steps = parseDockerfile(dockerfile);
    if (!steps.length) throw new Error("the Dockerfile cannot be empty");
    const ignore = await loadIgnore(ctx, contextDir);
    const stages = [];
    const globalArgs = {};
    let st = null, n = 0;
    const total = steps.filter((s) => !["ARG", "LABEL", "MAINTAINER"].includes(s.cmd) || st).length;
    log(`[+] Building (${steps.length} instructions, context ${contextDir})`);
    log(` => [internal] load build definition from Dockerfile`);
    for (const s of steps) {
      const vars = st ? { ...st.args, ...st.img.config.env } : globalArgs;
      const step = (msg) => { n++; log(` => [${st?.name ?? "stage-" + stages.length} ${n}/${total}] ${msg}`); };
      if (s.cmd === "FROM") {
        const w = words(expandVars(s.args, globalArgs)).filter((x) => !x.startsWith("--platform"));
        const ref = w[0], name = /^as$/i.test(w[1] ?? "") ? w[2] : null;
        let img = stages.find((x) => x.name === ref)?.img;
        if (!img) {
          if (ref === "scratch") img = { config: { base: "scratch", programs: [], env: {}, workdir: "/", entrypoint: [], cmd: [], exposed: [], labels: {}, user: "" }, disk: null, history: [] };
          else img = local(ref) ?? (await pull(ref)).image;
          if (!img) throw new Error(`Dockerfile:${s.line}: FROM ${ref}: ${(await pull(ref)).error}`);
        }
        if (st) stages.push(st);
        st = { name: name ?? `stage-${stages.length}`, img: { ...img, config: structuredClone(img.config), history: [...img.history] }, args: { ...globalArgs } };
        n = 0;
        step(`FROM ${ref}${img.id ? " " + img.id.slice(0, 19) : ""}`);
        continue;
      }
      if (s.cmd === "ARG") {
        for (const [k, v] of kvPairs(s.args, false)) {
          const val = buildArgs[k] ?? (v === null ? (st ? globalArgs[k] : undefined) : expandVars(v, vars));
          if (st) st.args[k] = val ?? ""; else globalArgs[k] = val ?? "";
        }
        continue;
      }
      if (!st) throw new Error(`Dockerfile:${s.line}: ${s.cmd} before FROM`);
      const c = st.img.config;
      const hist = (created_by) => st.img.history.push({ created_by, size: st.img.disk?.length ?? 0 });
      switch (s.cmd) {
        case "WORKDIR": {
          const wd = expandVars(s.args, vars);
          c.workdir = wd.startsWith("/") ? wd : (c.workdir.replace(/\/$/, "") + "/" + wd);
          step(`WORKDIR ${c.workdir}`);
          await mkdirs([c.workdir]);
          hist(`WORKDIR ${c.workdir}`);
          break;
        }
        case "ENV":
          for (const [k, v] of kvPairs(s.args)) c.env[k] = expandVars(v ?? "", vars);
          hist(`ENV ${s.args}`);
          break;
        case "LABEL":
          for (const [k, v] of kvPairs(s.args, false)) c.labels[k] = expandVars(v ?? "", vars);
          break;
        case "MAINTAINER": c.labels.maintainer = s.args; break;
        case "EXPOSE":
          for (const p of words(expandVars(s.args, vars))) {
            const port = parseInt(p, 10);
            if (!(port > 0 && port < 65536)) throw new Error(`Dockerfile:${s.line}: invalid port "${p}"`);
            if (!c.exposed.includes(port)) c.exposed.push(port);
          }
          hist(`EXPOSE ${s.args}`);
          break;
        case "USER": c.user = s.args; log(`    (USER is recorded only: every task runs as the same user in the lab)`); break;
        case "CMD": c.cmd = s.json ?? ["/bin/sh", "-c", s.args]; hist(`CMD ${JSON.stringify(c.cmd)}`); break;
        case "ENTRYPOINT": c.entrypoint = s.json ?? ["/bin/sh", "-c", s.args]; hist(`ENTRYPOINT ${JSON.stringify(c.entrypoint)}`); break;
        case "COPY": case "ADD": {
          let w = s.json ?? words(s.args);
          let from = null;
          w = w.filter((x) => { const m = /^--from=(.*)$/.exec(x); if (m) { from = m[1]; return false; } return !x.startsWith("--"); }).map((x) => expandVars(x, vars));
          if (w.length < 2) throw new Error(`Dockerfile:${s.line}: ${s.cmd} needs a source and a destination`);
          step(`${s.cmd} ${from ? `--from=${from} ` : ""}${w.join(" ")}`);
          const dest = w.pop();
          if (w.some((x) => /^https?:\/\//.test(x))) throw new Error(`Dockerfile:${s.line}: ${s.cmd} from a URL: the lab has no network outside the page`);
          const files = from ? await fromStage(from, w, s.line) : await fromContext(w, s.line);
          const destAbs = dest.startsWith("/") ? dest : (c.workdir.replace(/\/$/, "") + "/" + dest);
          const asDir = dest.endsWith("/") || w.length > 1 || files.some((f) => f.inDir) || dest === "." || dest === "./";
          const writes = files.filter((f) => !f.dir).map((f) => ({ to: asDir ? join(destAbs, f.rel) : destAbs, data: f.data }));
          const dirs = new Set(files.filter((f) => f.dir).map((f) => join(destAbs, f.rel)));
          if (asDir) dirs.add(destAbs);
          for (const wr of writes) dirs.add(wr.to.slice(0, wr.to.lastIndexOf("/")) || "/");
          await mkdirs([...dirs].filter((d) => d && d !== "/"));
          let bytes = 0;
          for (const wr of writes) {
            const r = await node.put(st.img.disk, wr.to, wr.data);
            if (r.err) throw new Error(`Dockerfile:${s.line}: ${s.cmd}: cannot write ${wr.to} (error ${r.err}: the image's disk holds 16 MiB, 8 MiB a file, 128 entries)`);
            st.img.disk = r.disk; bytes += wr.data.length;
          }
          log(`    copied ${writes.length} file${writes.length === 1 ? "" : "s"}, ${bytes} bytes`);
          hist(`${s.cmd} ${w.join(" ")} ${dest}`);
          break;
        }
        case "RUN": {
          const argv = s.json ?? ["/bin/sh", "-c", expandVars(s.args, vars)];
          step(`RUN ${s.json ? JSON.stringify(s.json) : s.args}`);
          const ct = makeContainer({ node, image: st.img, disk: st.img.disk, env: st.args, hostname: "buildkitsandbox" });
          const t = performance.now();
          const r = await ct.exec(argv, new Uint8Array(), { timeMs: 30_000 });
          const text = dec.decode(r.stdout) + dec.decode(r.stderr);
          for (const l of text.split("\n").filter(Boolean)) log(`    ${((performance.now() - t) / 1000).toFixed(3)} ${l}`);
          if (r.code !== 0) throw new Error(`process "${argv.join(" ")}" did not complete successfully: exit code: ${r.code}`);
          if (!st.img.disk && r.disk) st.img.disk = r.disk; else st.img.disk = ct.disk;
          hist(`RUN ${s.args}`);
          break;
        }
        case "HEALTHCHECK": case "VOLUME": case "STOPSIGNAL": case "SHELL": case "ONBUILD":
          log(`    (${s.cmd} is ignored in the lab)`);
          break;
        default:
          throw new Error(`Dockerfile:${s.line}: unknown instruction: ${s.cmd}`);
      }
      if (target && st.name === target) break;
    }
    stages.push(st);
    const fin = (target && stages.find((x) => x.name === target)) || st;
    const img = { config: fin.img.config, disk: fin.img.disk, history: fin.img.history, created: now() };
    img.id = await digestOf(img);
    log(` => exporting to image`);
    log(` => => writing image ${img.id}`);
    const refs = tagsOut.map((t) => { const r = parseRef(t); if (!r) throw new Error(`invalid tag "${t}"`); return r; });
    for (const r of refs) log(` => => naming to ${r.full}`);
    store(img, refs);
    log(`[+] Built in ${((performance.now() - t0) / 1000).toFixed(1)}s · ${img.disk?.length ?? 0} bytes of files`);
    return img;

    async function mkdirs(list) {
      if (!list.length) return;
      // The build node's own rbox makes them, so this works FROM scratch too.
      const r = await node.run("rbox", ["mkdir", "-p", ...list], { disk: st.img.disk });
      if (r.code !== 0) throw new Error(`mkdir ${list.join(" ")}: ${dec.decode(r.stderr).trim()}`);
      st.img.disk = r.disk;
    }
    async function fromContext(srcs, line) {
      const all = await ctx.list(contextDir);
      const rel = (p) => p.slice(contextDir.replace(/\/$/, "").length).replace(/^\/+/, "");
      const entries = all.map((e) => ({ ...e, rel: rel(e.path) })).filter((e) => !ignored(ignore, e.rel));
      const out = [];
      for (const src of srcs) {
        const n0 = normPath(src);
        if (n0 === null) throw new Error(`Dockerfile:${line}: forbidden path outside the build context: ${src}`);
        const re = /[*?]/.test(n0) ? globRe(n0) : null;
        const hits = re ? entries.filter((e) => re.test(e.rel)) : entries.filter((e) => e.rel === n0 || n0 === "");
        if (n0 === "") { for (const e of entries) out.push({ rel: e.rel, dir: e.dir, inDir: true, path: e.path }); continue; }
        if (!hits.length) throw new Error(`Dockerfile:${line}: "${src}": not found in the build context ${contextDir}`);
        for (const h of hits) {
          if (h.dir) {
            for (const e of entries) if (e.rel.startsWith(h.rel + "/")) out.push({ rel: e.rel.slice(h.rel.length + 1), dir: e.dir, inDir: true, path: e.path });
          } else out.push({ rel: h.rel.split("/").pop(), dir: false, path: h.path });
        }
      }
      for (const f of out) if (!f.dir) { f.data = await ctx.read(f.path); if (!f.data) throw new Error(`cannot read ${f.path}`); }
      return out;
    }
    async function fromStage(from, srcs, line) {
      const src = stages.find((x) => x.name === from || String(stages.indexOf(x)) === from)?.img ?? local(from) ?? (await pull(from)).image;
      if (!src) throw new Error(`Dockerfile:${line}: COPY --from=${from}: no such stage or image`);
      const out = [];
      for (const p of srcs) {
        const r = await node.run("rbox", ["cat", p], { disk: src.disk });
        if (r.code !== 0) throw new Error(`Dockerfile:${line}: COPY --from=${from} ${p}: not found (directories: copy files one by one)`);
        out.push({ rel: p.split("/").pop(), dir: false, data: r.stdout });
      }
      return out;
    }
  }

  return {
    images, tags, registry, build, pull, push, tag, rmi, local, baseImage, node,
    onChange(f) { listeners.add(f); return () => listeners.delete(f); },
    // Tags pointing at an image, short form.
    refsOf(img) { return [...tags].filter(([, v]) => v === img.id).map(([k]) => parseRef(k)); },
    catalog() { return [...registry.keys()].map((k) => k.slice(REGISTRY.length + 1)).sort(); },
  };
}

const join = (a, b) => (a.replace(/\/+$/, "") + "/" + b).replace(/\/+/g, "/");

async function loadIgnore(ctx, dir) {
  const d = await ctx.read(join(dir, ".dockerignore"));
  if (!d) return [];
  return dec.decode(d).split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((p) => ({ neg: p.startsWith("!"), re: globRe(normPath(p.replace(/^!/, "")) ?? p) }));
}
function ignored(rules, rel) {
  let out = false;
  for (const r of rules) {
    const parts = rel.split("/");
    if (parts.some((_, i) => r.re.test(parts.slice(0, i + 1).join("/")))) out = !r.neg;
  }
  return out;
}

export { programOf };
