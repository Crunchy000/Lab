// docker / podman / buildah, curl and http for the lab, and `makeLab`,
// which puts the engine, the cluster, the network and the commands
// together. Written from the Docker CLI reference, curl's man page and
// HTTPie's docs: the common flags, output shaped like the real tools. Page
// JavaScript, not verified; every container they start is a wasm task.
import { makeEngine, parseRef, REGISTRY } from "./image.js";
import { makeCluster, WORKERS, CONTROL_PLANE } from "./cluster.js";
import { makeNet } from "./net.js";
import { lintYaml, report } from "./lint.js";
import { makeKubectl, table, age, flags } from "./kubectl.js";
import { makeContainer, cgiRequest, REASONS, BASES } from "./runtime.js";

const enc = new TextEncoder(), dec = new TextDecoder();
const short = (id) => id.replace(/^sha256:/, "").slice(0, 12);
const size = (n) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)}MB` : n >= 1024 ? `${(n / 1024).toFixed(1)}kB` : `${n}B`);
const DOCKER_VALUES = new Set(["t", "tag", "f", "file", "build-arg", "target", "p", "publish", "e", "env", "name", "w", "workdir", "entrypoint"]);
const res = (code, out = "", err = "") => ({ code, stdout: enc.encode(out), stderr: enc.encode(err) });

// `io`: the shell's disk: { read(path) -> bytes|null, list(dir) -> [{ path, dir }]|null (null: not a directory) }.
// `runners`: worker name -> node runner; `buildNode`: the runner for builds and docker run.
export function makeLab({ runners, buildNode, forkRunner = null, io, now = () => Date.now() }) {
  const engine = makeEngine({ node: buildNode, now });
  const cluster = makeCluster({ engine, runners, forkRunner, now });
  const localPorts = new Map();
  const containers = new Map();
  const net = makeNet({ cluster, engine, localPorts });
  const config = { namespace: "default" };
  const kubectl = makeKubectl({ cluster, io, now, config });
  let cseq = 0;
  const nodeStopped = new Map();
  const nodeId = (n) => [...n].reduce((h, ch) => ((h * 31 + ch.charCodeAt(0)) >>> 0), 7).toString(16).padStart(8, "0") + "c0de";

  // ------------------------------------------------------------ docker --
  async function docker(args, stdin, prog = "docker") {
    const sub = args.find((a) => !a.startsWith("-"));
    const { _, f, dash } = flags(args, DOCKER_VALUES, sub === "run" || sub === "exec" ? 2 : Infinity);
    let [cmd, ...rest] = _;
    if (cmd === "image" || cmd === "container") { const sub = rest.shift(); cmd = { ls: cmd === "image" ? "images" : "ps", list: "images", rm: cmd === "image" ? "rmi" : "rm", inspect: "inspect", history: "history", build: "build", push: "push", pull: "pull", tag: "tag", prune: "prune" }[sub] ?? sub; }
    if (prog === "buildah" && (cmd === "bud" || cmd === "build-using-dockerfile")) cmd = "build";
    const name = prog;
    switch (cmd) {
      case undefined: case "help":
        return res(0, `Usage: ${name} COMMAND (the lab's ${name}: images are wasm programs and a disk image of files)\n\nbuild [-t NAME[:TAG]] [-f Dockerfile] [--build-arg K=V] [--target STAGE] DIR\nimages, tag SRC DST, push REF, pull REF, rmi REF, history REF, inspect REF\nrun [--rm] [-d] [-p HOST:CTR] [-e K=V] [--name N] [-w DIR] [--entrypoint CMD] IMAGE [CMD...]\nps [-a], logs NAME, exec NAME CMD..., stop NAME, rm [-f] NAME\nstop|kill|start|restart lab-worker2: a node of the cluster (kind runs each node as a container)\n\nBase images: ${Object.keys(BASES).filter((b) => b !== "scratch").join(", ")}, scratch. Registry: ${REGISTRY}\n`);
      case "version": return res(0, `Client: lab ${name} 1.0 (page JavaScript)\nServer: lab engine; containers are WASI tasks on the verified core\n`);
      case "build": {
        const dir = rest[0];
        if (!dir) return res(1, "", `ERROR: "${name} build" requires exactly 1 argument (the build context, a directory on the disk)\n`);
        const dfPath = f.f ?? f.file ?? `${dir.replace(/\/$/, "")}/Dockerfile`;
        const df = await io.read(String(dfPath).includes("/") || dir === "." ? dfPath : `${dir}/${dfPath}`) ?? await io.read(String(dfPath));
        if (!df) return res(1, "", `ERROR: failed to solve: failed to read dockerfile: open ${dfPath}: no such file or directory\n`);
        const ctxDir = dir === "." ? "/" : (dir.startsWith("/") ? dir : "/" + dir);
        const log = [];
        const buildArgs = {};
        for (const a of [].concat(f["build-arg"] ?? [])) { const i = a.indexOf("="); buildArgs[a.slice(0, i)] = a.slice(i + 1); }
        try {
          const img = await engine.build({ dockerfile: dec.decode(df), contextDir: ctxDir, ctx: io, tagsOut: [].concat(f.t ?? f.tag ?? []), buildArgs, target: f.target ?? null, log: (l) => log.push(l) });
          return res(0, f.q ? img.id + "\n" : (prog === "docker" ? "" : `STEP: done\n`) + log.join("\n") + "\n" + (prog === "docker" ? "" : img.id.slice(7, 19) + "\n"));
        } catch (e) {
          return res(1, log.join("\n") + "\n", `ERROR: failed to solve: ${e.message}\n`);
        }
      }
      case "images": {
        const rows = [["REPOSITORY", "TAG", "IMAGE ID", "CREATED", "SIZE"]];
        for (const [ref, id] of [...engine.tags].sort()) {
          const r = parseRef(ref), img = engine.images.get(id);
          rows.push([r.repo, r.tag, short(id), img.created ? age(new Date(img.created).toISOString(), now()) + " ago" : "-", size(img.disk?.length ?? 0)]);
        }
        return res(0, table(rows));
      }
      case "tag": { const r = engine.tag(rest[0], rest[1]); return r.error ? res(1, "", `Error response from daemon: ${r.error}\n`) : res(0); }
      case "push": {
        const r = engine.push(rest[0] ?? "");
        if (r.error) return res(1, "", `${r.error}\n`);
        return res(0, `The push refers to repository [${r.ref.host === "localhost:5000" ? REGISTRY : r.ref.host}/${r.ref.path}]\n${short(r.image.id)}: Pushed\n${r.ref.tag}: digest: ${r.image.id} size: ${r.image.disk?.length ?? 0}\n`);
      }
      case "pull": {
        const r = await engine.pull(rest[0] ?? "");
        if (r.error) return res(1, "", `Error response from daemon: ${r.error}\n`);
        engine.images.set(r.image.id, r.image);
        engine.tags.set(r.ref.full, r.image.id);
        return res(0, `${r.ref.tag}: Pulling from ${r.ref.path}\nDigest: ${r.image.id}\nStatus: Downloaded newer image for ${r.ref.short}\n${r.ref.full}\n`);
      }
      case "rmi": {
        let out = "", err = "", code = 0;
        for (const x of rest) { const r = engine.rmi(x); if (r.error) { err += `Error response from daemon: ${r.error}\n`; code = 1; } else out += r.out.join("\n") + "\n"; }
        return res(code, out, err);
      }
      case "history": {
        const img = engine.local(rest[0] ?? "");
        if (!img) return res(1, "", `Error response from daemon: No such image: ${rest[0]}\n`);
        return res(0, table([["IMAGE", "CREATED BY", "SIZE"], ...[...img.history].reverse().map((h, i) => [i ? "<missing>" : short(img.id), h.created_by.slice(0, 60), size(h.size)])]));
      }
      case "inspect": {
        const c = containers.get(rest[0]);
        if (c) return res(0, JSON.stringify([{ Id: c.id, Name: "/" + c.name, Image: c.image.id, Config: { Image: c.ref, Cmd: c.argv, Env: Object.entries(c.env).map(([k, v]) => `${k}=${v}`) }, State: c.state, NetworkSettings: { Ports: c.port ? { [`${c.port}/tcp`]: [{ HostPort: String(c.hostPort) }] } : {} } }], null, 4) + "\n");
        const img = engine.local(rest[0] ?? "");
        if (!img) return res(1, "", `Error: No such object: ${rest[0]}\n`);
        const c2 = img.config;
        return res(0, JSON.stringify([{ Id: img.id, RepoTags: engine.refsOf(img).map((r) => r.short), Created: new Date(img.created || 0).toISOString(), Size: img.disk?.length ?? 0, Config: { Env: Object.entries(c2.env).map(([k, v]) => `${k}=${v}`), Cmd: c2.cmd, Entrypoint: c2.entrypoint.length ? c2.entrypoint : null, WorkingDir: c2.workdir, ExposedPorts: Object.fromEntries(c2.exposed.map((p) => [`${p}/tcp`, {}])), Labels: c2.labels, User: c2.user }, Lab: { base: c2.base, programs: c2.programs, files: "one disk image made through the core's verified store" } }], null, 4) + "\n");
      }
      case "run": return run(rest, f, dash, stdin);
      case "ps": {
        const rows = [["CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"]];
        // The cluster's nodes, as kind runs them: one container per node.
        const boot = cluster.get("Node", null, CONTROL_PLANE).metadata.creationTimestamp;
        for (const n of [CONTROL_PLANE, ...WORKERS]) if (f.a || f.all || !cluster.isDown(n)) rows.push([nodeId(n), "kindest/node:v1.34.0-lab", '"/usr/local/bin/entr…"', age(boot, now()) + " ago", cluster.isDown(n) ? `Exited (137) ${age(new Date(nodeStopped.get(n) ?? now()).toISOString(), now())} ago` : `Up ${age(boot, now())}`, n === CONTROL_PLANE ? "127.0.0.1:6443->6443/tcp" : "", n]);
        for (const c of containers.values()) if (f.a || f.all || c.state.Running) rows.push([c.id.slice(0, 12), c.ref, JSON.stringify(c.argv.join(" ")).slice(0, 22), age(c.created, now()) + " ago", c.state.Running ? `Up ${age(c.created, now())}` : `Exited (${c.state.ExitCode}) ${age(c.state.FinishedAt, now())} ago`, c.port ? `0.0.0.0:${c.hostPort}->${c.port}/tcp` : "", c.name]);
        return res(0, table(rows));
      }
      case "logs": { const c = findC(rest[0]); return c ? res(0, c.logs.join("")) : res(1, "", `Error: No such container: ${rest[0]}\n`); }
      case "exec": {
        const c = findC(rest[0]);
        if (!c || !c.state.Running) return res(1, "", `Error response from daemon: container ${rest[0]} is not running\n`);
        const r = await c.ct.exec(rest.slice(1).concat(dash ?? []), stdin);
        return { code: r.code, stdout: r.stdout, stderr: r.stderr };
      }
      // A node of the cluster (kind's node containers): stop or kill it to
      // see a node fail; start or restart brings it back.
      case "start": case "restart": {
        let out = "", err = "";
        for (const n of rest) {
          if (!WORKERS.includes(n)) { err += n === CONTROL_PLANE ? `Error response from daemon: the lab keeps ${n} running (it is this page)\n` : findC(n) ? `Error response from daemon: the lab's containers can't be restarted; docker run it again\n` : `Error response from daemon: No such container: ${n}\n`; continue; }
          const r = cmd === "start" ? cluster.nodeUp(n) : await cluster.nodeRestart(n);
          if (r.error && cmd === "start" && !cluster.isDown(n)) { out += n + "\n"; continue; }
          if (r.error) { err += `Error response from daemon: ${r.error}\n`; continue; }
          nodeStopped.delete(n);
          out += n + "\n";
        }
        return res(err ? 1 : 0, out, err);
      }
      case "stop": case "kill": case "rm": {
        let out = "", err = "";
        for (const n of rest) {
          if ((cmd === "stop" || cmd === "kill") && (WORKERS.includes(n) || n === CONTROL_PLANE)) {
            if (n === CONTROL_PLANE) { err += `Error response from daemon: the lab keeps ${n} running (it is this page); stop a worker instead\n`; continue; }
            const r = cluster.nodeDown(n);
            if (r.error && !cluster.isDown(n)) { err += `Error response from daemon: ${r.error}\n`; continue; }
            if (!r.error) nodeStopped.set(n, now());
            out += n + "\n";
            continue;
          }
          const c = findC(n);
          if (!c) { err += `Error response from daemon: No such container: ${n}\n`; continue; }
          if (cmd === "rm" && c.state.Running && !f.f && !f.force) { err += `Error response from daemon: cannot remove container "/${c.name}": container is running: stop the container before removing or force remove\n`; continue; }
          stopC(c);
          if (cmd === "rm") containers.delete(c.id);
          out += n + "\n";
        }
        engineChanged();
        return res(err ? 1 : 0, out, err);
      }
      case "info": return res(0, `Containers: ${containers.size}\nImages: ${engine.images.size}\nServer Version: lab\nOperating System: Lab wasm core (verified isolation core in the browser)\nRegistry: ${REGISTRY}\n`);
      default: return res(1, "", `${name}: '${cmd}' is not a ${name} command (the lab has build, images, tag, push, pull, rmi, history, inspect, run, ps, logs, exec, stop, kill, start, restart, rm)\n`);
    }
  }
  const findC = (n) => containers.get(n) ?? [...containers.values()].find((c) => c.name === n || c.id.startsWith(n));
  function stopC(c) {
    if (c.hostPort) localPorts.delete(c.hostPort);
    if (c.state.Running) { c.state = { Running: false, ExitCode: 137, FinishedAt: new Date(now()).toISOString() }; }
    if (c.proc && c.proc !== buildNode) c.proc.terminate();
  }
  const engineListeners = new Set();
  const engineChanged = () => { for (const f2 of engineListeners) f2(); };

  async function run(rest, f, dash, stdin) {
    const ref = rest[0];
    if (!ref) return res(125, "", `"docker run" requires at least 1 argument: docker run [OPTIONS] IMAGE [COMMAND] [ARG...]\n`);
    let img = engine.local(ref);
    if (!img) {
      const p = await engine.pull(ref);
      if (p.error) return res(125, "", `Unable to find image '${ref}' locally\ndocker: Error response from daemon: ${p.error}\n`);
      img = p.image;
    }
    const env = {};
    for (const x of [].concat(f.e ?? [], f.env ?? [])) { const i = x.indexOf("="); env[x.slice(0, i)] = x.slice(i + 1); }
    const cmdArgs = [...rest.slice(1), ...(dash ?? [])];
    const ep = f.entrypoint ? [f.entrypoint] : img.config.entrypoint;
    const argv = [...ep, ...(cmdArgs.length ? cmdArgs : f.entrypoint ? [] : img.config.cmd)];
    const id = (++cseq).toString(16).padStart(4, "0") + [...crypto.getRandomValues(new Uint8Array(30))].map((b) => b.toString(16).padStart(2, "0")).join("");
    const cname = f.name ?? `lab_${["brave", "calm", "eager", "quiet", "swift"][cseq % 5]}_${["turing", "hopper", "lovelace", "ritchie", "liskov"][(cseq >> 2) % 5]}${cseq}`;
    let port = null, hostPort = null;
    if (f.p || f.publish) {
      const m = /^(?:[\d.]+:)?(\d+):(\d+)(?:\/tcp)?$/.exec(String(f.p ?? f.publish));
      if (!m) return res(125, "", `docker: invalid publish spec "${f.p ?? f.publish}" (use HOST:CONTAINER)\n`);
      hostPort = +m[1]; port = +m[2];
      if (localPorts.has(hostPort)) return res(125, "", `docker: Error response from daemon: driver failed programming external connectivity: Bind for 0.0.0.0:${hostPort} failed: port is already allocated.\n`);
    }
    const server = port !== null || (img.config.exposed.length > 0 && !cmdArgs.length && !f.entrypoint);
    const detach = !!(f.d || f.detach) || server;
    if (port === null && server) port = img.config.exposed[0];
    if (port) env.PORT ??= String(port);
    const runner = !server && detach && forkRunner ? forkRunner("docker") : buildNode;
    const ct = makeContainer({ node: runner, image: img, env, workdir: f.w ?? f.workdir, hostname: id.slice(0, 12) });
    const c = { id, name: cname, ref, image: img, argv, env, ct, port, hostPort, proc: runner, logs: [], created: new Date(now()).toISOString(), state: { Running: true, StartedAt: new Date(now()).toISOString() } };
    if (!(f.rm && !detach)) containers.set(id, c);
    engineChanged();
    if (server) {
      if (hostPort) localPorts.set(hostPort, { name: cname, port, serve: async (req) => { const r = await cgiRequest(ct, argv, req, { serverName: "localhost", serverPort: port, remoteAddr: "172.17.0.1" }); if (r.stderr?.length) c.logs.push(dec.decode(r.stderr)); return r; } });
      const note = !(f.d || f.detach) ? `(this image serves HTTP on ${port}/tcp, so it runs detached: in the lab each request runs its command as one task)\n` : "";
      return res(0, id + "\n", note + (hostPort ? "" : `(no -p: publish it with -p HOST:${port} to curl it from localhost)\n`));
    }
    const job = ct.exec(argv, stdin, detach ? { service: true } : { timeMs: 10_000 }).then((r) => {
      c.logs.push(dec.decode(r.stdout), dec.decode(r.stderr));
      c.state = { Running: false, ExitCode: r.code, FinishedAt: new Date(now()).toISOString() };
      if (runner !== buildNode) runner.terminate();
      engineChanged();
      return r;
    });
    if (detach) return res(0, id + "\n");
    const r = await job;
    if (f.rm) containers.delete(id);
    return { code: r.code, stdout: r.stdout, stderr: r.stderr };
  }

  // -------------------------------------------------------------- curl --
  async function curl(args, stdin) {
    const o = { method: null, headers: [], data: null, include: false, verbose: false, silent: false, fail: false, head: false, location: false, write: null, url: null, showErr: false };
    for (let i = 0; i < args.length; i++) {
      const a = args[i], next = () => args[++i];
      if (a === "-X" || a === "--request") o.method = next();
      else if (a === "-H" || a === "--header") o.headers.push(next());
      else if (a === "-d" || a === "--data" || a === "--data-raw" || a === "--data-binary") { const v = next(); o.data = v === "@-" ? dec.decode(stdin) : v; o.form = true; }
      else if (a === "--json") { o.data = next(); o.json = true; }
      else if (a === "-i" || a === "--include") o.include = true;
      else if (a === "-v" || a === "--verbose") o.verbose = true;
      else if (a === "-s" || a === "--silent") o.silent = true;
      else if (a === "-S" || a === "--show-error") o.showErr = true;
      else if (a === "-f" || a === "--fail") o.fail = true;
      else if (a === "-I" || a === "--head") o.head = true;
      else if (a === "-L" || a === "--location") o.location = true;
      else if (a === "-w" || a === "--write-out") o.write = next();
      else if (a === "-k" || a === "--insecure" || a === "-sS" || a === "-fsSL" || a === "-sL") { if (a.includes("s")) o.silent = true; if (a.includes("L")) o.location = true; if (a.includes("f")) o.fail = true; }
      else if (a === "-o" || a === "--output") o.output = next();
      else if (a === "--max-time" || a === "-m" || a === "--connect-timeout") next();
      else if (a.startsWith("-")) return res(2, "", `curl: option ${a}: is unknown (the lab's curl has -X -H -d --json -i -v -s -f -I -L -w)\n`);
      else o.url = a;
    }
    if (!o.url) return res(2, "", "curl: no URL specified\ncurl: try 'curl --help' for more information\n");
    const headers = o.headers.map((h) => { const i = h.indexOf(":"); return [h.slice(0, i).trim(), h.slice(i + 1).trim()]; });
    if (o.form && !headers.some(([k]) => k.toLowerCase() === "content-type")) headers.push(["Content-Type", "application/x-www-form-urlencoded"]);
    if (o.json) headers.push(["Content-Type", "application/json"], ["Accept", "application/json"]);
    const method = o.method ?? (o.head ? "HEAD" : o.data !== null ? "POST" : "GET");
    return fetchy({ url: o.url, method, headers, body: o.data !== null ? enc.encode(o.data) : new Uint8Array() }, (r, u, trace, verbose) => {
      let out = "", err = "";
      if (o.verbose) err += trace;
      const status = `HTTP/1.1 ${r.status} ${REASONS[r.status] ?? ""}`.trimEnd();
      const hdrs = r.headers.map(([k, v]) => `${k}: ${v}`).join("\r\n");
      if (o.verbose) err += `< ${status}\n${r.headers.map(([k, v]) => `< ${k}: ${v}`).join("\n")}\n<\n`;
      if (o.include || o.head) out += `${status}\r\n${hdrs}\r\n\r\n`;
      if (o.fail && r.status >= 400) return res(22, out, o.silent && !o.showErr ? "" : `curl: (22) The requested URL returned error: ${r.status}\n`);
      if (!o.head && o.output && o.output !== "-") {
        if (o.output !== "/dev/null" && io.put) return io.put(o.output, r.body).then((e) => (e ? res(23, out, `curl: (23) Failure writing output to destination ${o.output}\n`) : res(0, out + (o.write ? fmtW(o.write, r, u) : ""), err)));
      } else if (!o.head) out += dec.decode(r.body);
      if (o.write) out += fmtW(o.write, r, u);
      return res(0, out, err);
    }, (e) => res(e.code, "", (o.verbose ? e.trace ?? "" : "") + (o.silent && !o.showErr ? "" : `curl: (${e.code}) ${e.msg}\n`)), o.location, o.verbose);
  }

  const fmtW = (w, r, u) => w.replace(/%\{http_code\}/g, String(r.status)).replace(/%\{url_effective\}/g, u).replace(/\\n/g, "\n");

  // HTTPie: http [METHOD] URL [Header:Value] [name=value] [name:=json] [param==value]
  async function http(args, stdin) {
    const { _, f } = flags(args.filter((a) => !/^[\w-]+(:=|==|=|:)/.test(a) || a.startsWith("http")));
    const items = args.filter((a) => /^[\w-]+(:=|==|=|:)/.test(a) && !/^https?:/.test(a) && !_.includes(a));
    let [m, url] = _;
    if (!url) { url = m; m = null; }
    if (!url) return res(1, "", "usage: http [METHOD] URL [Header:value] [name=value] [name:=json] [param==value]\n");
    if (/^:\d*/.test(url)) url = "localhost" + url;
    if (!/^https?:\/\//.test(url)) url = "http://" + url;
    const u = new URL(url);
    const headers = [], data = {};
    for (const it of items) {
      let mm;
      if ((mm = /^([\w-]+)==(.*)$/s.exec(it))) u.searchParams.append(mm[1], mm[2]);
      else if ((mm = /^([\w-]+):=(.*)$/s.exec(it))) { try { data[mm[1]] = JSON.parse(mm[2]); } catch { return res(1, "", `http: error: "${it}": not JSON\n`); } }
      else if ((mm = /^([\w-]+)=(.*)$/s.exec(it))) data[mm[1]] = mm[2];
      else if ((mm = /^([\w-]+):(.*)$/s.exec(it))) headers.push([mm[1], mm[2]]);
    }
    const hasData = Object.keys(data).length > 0;
    if (hasData) headers.push(["Content-Type", "application/json"], ["Accept", "application/json, */*;q=0.5"]);
    const method = (m ?? (hasData ? "POST" : "GET")).toUpperCase();
    return fetchy({ url: u.href, method, headers, body: hasData ? enc.encode(JSON.stringify(data)) : new Uint8Array() }, (r) => {
      let body = dec.decode(r.body);
      if (r.headers.some(([k, v]) => k === "content-type" && /json/.test(v))) { try { body = JSON.stringify(JSON.parse(body), null, 4) + "\n"; } catch {} }
      const head = `HTTP/1.1 ${r.status} ${REASONS[r.status] ?? ""}\n${r.headers.map(([k, v]) => `${k.replace(/(^|-)\w/g, (c) => c.toUpperCase())}: ${v}`).join("\n")}\n\n`;
      const out = f.b || f.body ? body : f.h || f.headers ? head : head + body;
      return res(r.status >= 400 && f["check-status"] ? Math.floor(r.status / 100) : 0, out);
    }, (e) => res(1, "", `http: error: ConnectionError: ${e.msg}\n`), !!(f.F || f.follow), false);
  }

  async function fetchy(req, ok, fail, follow, verbose) {
    let url = /^https?:\/\//.test(req.url) ? req.url : "http://" + req.url;
    let trace = "";
    for (let hop = 0; hop < 5; hop++) {
      let u;
      try { u = new URL(url); } catch { return fail({ code: 3, msg: `URL rejected: Malformed input to a URL function` }); }
      const headers = [["Host", u.host], ["User-Agent", "curl/8.11.0"], ["Accept", "*/*"], ...req.headers];
      const r = await net.request({ method: req.method, url, headers, body: req.body }, { ns: config.namespace });
      const t = net.resolve(u.hostname, config.namespace);
      trace += (t ? `* Host ${u.host} was resolved.\n` : "") + r.trace.map((l) => (l.startsWith("lab:") ? `* \x1b[38;5;208m${l}\x1b[0m` : `* ${l}`)).join("\n") + "\n";
      if (r.error) return fail({ ...r.error, trace });
      if (verbose) trace += `* Connected to ${u.hostname} (${t?.ip}) port ${u.port || 80}\n> ${req.method} ${u.pathname}${u.search} HTTP/1.1\n${headers.map(([k, v]) => `> ${k}: ${v}`).join("\n")}\n>\n`;
      const loc = r.res.headers.find(([k]) => k === "location")?.[1];
      if (follow && loc && r.res.status >= 300 && r.res.status < 400) { url = new URL(loc, url).href; continue; }
      return ok(r.res, url, trace, verbose);
    }
    return fail({ code: 47, msg: "Maximum (5) redirects followed" });
  }

  // yamllint FILE|DIR...: syntax, style and Kubernetes checks (lint.js).
  // Exit 1 if any file has an error (or, with --strict, a warning).
  async function yamllint(args) {
    const strict = args.includes("--strict") || args.includes("-s");
    const paths = args.filter((a) => !a.startsWith("-"));
    if (args.includes("--help") || args.includes("-h") || !paths.length) return res(paths.length ? 0 : 2, "", "usage: yamllint [--strict] FILE_OR_DIR...\n  YAML syntax and style, and Kubernetes manifest checks: fields, names,\n  selectors against pod labels, ports, values that must be strings.\n");
    let out = "", errs = "", bad = 0, files = 0, problems = 0;
    for (const p of paths) {
      const entries = await io.list(p);
      const list = entries ? entries.filter((x) => !x.dir && /\.ya?ml$/.test(x.path)).map((x) => x.path).sort() : [p];
      for (const f of list) {
        const d = await io.read(f);
        if (d == null) { errs += `yamllint: ${f}: no such file\n`; bad = 1; continue; }
        files++;
        const found = lintYaml(dec.decode(d));
        problems += found.length;
        if (found.some((x) => x.severity === "error" || strict)) bad = 1;
        out += report(f.replace(/^\//, ""), found);
        if (found.length) out += "\n";
      }
    }
    return res(bad, out + (files ? `${files} file${files === 1 ? "" : "s"} checked, ${problems ? `${problems} problem${problems === 1 ? "" : "s"}` : "no problems"}\n` : ""), errs);
  }

  return {
    engine, cluster, net, config, containers,
    commands: {
      docker: (a, s) => docker(a, s, "docker"),
      podman: (a, s) => docker(a, s, "podman"),
      buildah: (a, s) => docker(a, s, "buildah"),
      kubectl,
      k: kubectl,
      curl,
      yamllint,
      http,
    },
    onEngineChange(f2) { engineListeners.add(f2); const off = engine.onChange(f2); return () => { engineListeners.delete(f2); off(); }; },
    stop() { cluster.stop(); for (const c of containers.values()) stopC(c); },
  };
}
