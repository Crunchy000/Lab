// pip in the lab, against a stand-in PyPI (no network): versions, markers,
// zip and tar handling, then `RUN pip install` in a docker build, the
// installed package imported in the container, a package built from a
// source archive, a namespace package, and the errors. With PIP_LIVE=1 it
// also installs Flask from the real PyPI and serves a request with it.
// Usage: node test/pip.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { compileP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";
import { inlineNode } from "../web/kube/node.js";
import { makeLab } from "../web/kube/cli.js";
import { diskIo, SAMPLE_FILES } from "../web/kube/samples.js";
import { WORKERS } from "../web/kube/cluster.js";
import { pipConfig, parseVersion, satisfies, markerTrue, parseRequirement, zip, unzip, untgz, resolve } from "../web/kube/pip.js";

const [coreP, rboxP, pyP] = process.argv.slice(2).length ? process.argv.slice(2) : ["web/core.wasm", "web/rbox-p3.p3b", "web/python.p3b"];
const enc = new TextEncoder(), dec = new TextDecoder();
let bad = 0;
function report(ok, what, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${ok ? "" : "\n" + String(detail).replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}

// Versions and markers.
const v = (s) => parseVersion(s);
report(satisfies(v("3.0.3"), ">=3,<4") && !satisfies(v("4.0"), ">=3,<4") && satisfies(v("1.4.7"), "~=1.4.5") && !satisfies(v("1.5"), "~=1.4.5")
  && satisfies(v("2.1.0"), "==2.1.*") && !satisfies(v("2.2"), "==2.1.*") && !satisfies(v("3.0rc1"), "<3") && satisfies(v("1.0.post1"), ">=1.0"),
  "PEP 440: ranges, ~=, ==X.*, a pre-release is not below its release");
report(markerTrue('python_version >= "3.8"') && !markerTrue('python_version < "3.10"') && !markerTrue('sys_platform == "win32"')
  && markerTrue('extra == "async"', ["async"]) && !markerTrue('extra == "async"') && markerTrue('(os_name == "posix" and python_version > "3") or extra == "x"'),
  "PEP 508 markers for this Python");
const req = parseRequirement('Jinja2[i18n] (>=3.1.2) ; python_version >= "3.7"');
report(req.name === "Jinja2" && req.extras[0] === "i18n" && req.spec === ">=3.1.2" && req.marker === 'python_version >= "3.7"', "requirements: name, extras, version, marker");
const z = await unzip(await zip([{ name: "a/b.py", data: enc.encode("x = 1\n") }, { name: "c.txt", data: new Uint8Array(70000).fill(65) }]));
report(z.length === 2 && dec.decode(z[0].data) === "x = 1\n" && z[1].data.length === 70000, "zip and unzip (deflate)");

// A stand-in PyPI: packages made here.
const tar = (files) => {
  const blocks = [];
  for (const [name, text] of Object.entries(files)) {
    const data = enc.encode(text), h = new Uint8Array(512);
    h.set(enc.encode(name), 0);
    h.set(enc.encode("0000644\0"), 100);
    h.set(enc.encode(data.length.toString(8).padStart(11, "0") + "\0"), 124);
    h.set(enc.encode("00000000000\0"), 136);
    h[156] = 48;
    h.set(enc.encode("ustar\0"), 257);
    h.fill(32, 148, 156);
    const sum = h.reduce((a, b) => a + b, 0);
    h.set(enc.encode(sum.toString(8).padStart(6, "0") + "\0 "), 148);
    blocks.push(h, data, new Uint8Array((512 - (data.length % 512)) % 512));
  }
  blocks.push(new Uint8Array(1024));
  return new Blob(blocks).stream().pipeThrough(new CompressionStream("gzip"));
};
const wheel = (name, ver, files, requires = []) => zip([
  ...Object.entries(files).map(([n, t]) => ({ name: n, data: enc.encode(t) })),
  { name: `${name}-${ver}.dist-info/METADATA`, data: enc.encode(`Metadata-Version: 2.1\nName: ${name}\nVersion: ${ver}\n${requires.map((r) => `Requires-Dist: ${r}\n`).join("")}\nlong description\n`) },
]);
const blobs = {
  "labgreet-1.2.0-py3-none-any.whl": await wheel("labgreet", "1.2.0", { "labgreet/__init__.py": "from labdep import shout\ndef hello(n): return shout('hello ' + n)\n" }, ["labdep>=0.2", 'labwin; sys_platform == "win32"', 'labextra; extra == "more"']),
  "labgreet-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl": new Uint8Array(10),
  "labdep-0.3.0.tar.gz": new Uint8Array(await new Response(tar({
    "labdep-0.3.0/PKG-INFO": "Metadata-Version: 2.1\nName: labdep\nVersion: 0.3.0\n\n",
    "labdep-0.3.0/setup.py": "raise SystemExit('not run')\n",
    "labdep-0.3.0/src/labdep/__init__.py": "from labdep.ns.tool import up\ndef shout(s): return up(s) + '!'\n",
    "labdep-0.3.0/src/labdep/ns/tool.py": "def up(s): return s.upper()\n",
    "labdep-0.3.0/src/labdep/_speedups.c": "/* optional */\n",
    "labdep-0.3.0/tests/test_x.py": "\n",
  })).arrayBuffer()),
  "labdep-0.1.0-py3-none-any.whl": await wheel("labdep", "0.1.0", { "labdep/__init__.py": "def shout(s): return s\n" }),
  "labnative-1.0.tar.gz": new Uint8Array(await new Response(tar({ "labnative-1.0/PKG-INFO": "Name: labnative\nVersion: 1.0\n\n", "labnative-1.0/labnative/__init__.py": "from ._core import *\n", "labnative-1.0/labnative/_core.pyx": "\n" })).arrayBuffer()),
};
const file = (fn, type) => ({ filename: fn, packagetype: type, url: `https://files.example/${fn}`, size: blobs[fn].length, digests: { sha256: createHash("sha256").update(blobs[fn]).digest("hex") }, yanked: false, requires_python: ">=3.8" });
const index = {
  labgreet: { info: { name: "labgreet" }, releases: { "1.2.0": [file("labgreet-1.2.0-py3-none-any.whl", "bdist_wheel")], "2.0.0": [file("labgreet-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl", "bdist_wheel")] } },
  labdep: { info: { name: "labdep" }, releases: { "0.1.0": [file("labdep-0.1.0-py3-none-any.whl", "bdist_wheel")], "0.3.0": [file("labdep-0.3.0.tar.gz", "sdist")] } },
  labnative: { info: { name: "labnative" }, releases: { "1.0": [file("labnative-1.0.tar.gz", "sdist")] } },
};
const fetched = [];
const fakeFetch = async (url) => {
  fetched.push(url);
  let m = /^https:\/\/pypi\.org\/pypi\/([^/]+)\/json$/.exec(url);
  if (m) return index[m[1]] ? new Response(JSON.stringify(index[m[1]]), { headers: { "content-type": "application/json" } }) : new Response("", { status: 404 });
  m = /^https:\/\/files\.example\/(.+)$/.exec(url);
  if (m && blobs[m[1]]) return new Response(blobs[m[1]]);
  return new Response("", { status: 404 });
};
const live = process.env.PIP_LIVE === "1";
if (!live) pipConfig.fetch = fakeFetch;

const picked = await resolve(["labgreet>=1"], { fetch: fakeFetch });
report(picked.map((p) => `${p.name}-${p.version}`).join(" ") === "labgreet-1.2.0 labdep-0.3.0" && picked[1].fromSource,
  "resolve: skips a compiled-only release, follows Requires-Dist (marker false: skipped), builds a source-only package", picked.map((p) => `${p.name}-${p.version}`).join(" "));

// The lab: docker build with RUN pip install, run it.
const coreModule = await WebAssembly.compile(readFileSync(coreP));
const files = { rbox: rboxP, python: pyP };
const compiled = {};
const bundles = (n) => (compiled[n] ??= compileP3(readFileSync(files[n])));
const sh = await makeTasks(coreModule, await bundles("rbox"));
const runners = Object.fromEntries(WORKERS.map((w) => [w, inlineNode(w, coreModule, bundles)]));
const lab = makeLab({ runners, buildNode: inlineNode("build", coreModule, bundles), io: diskIo((a) => sh.exec(a)) });
async function run(line) {
  const [cmd, ...args] = line.match(/'[^']*'|"[^"]*"|\S+/g).map((w) => w.replace(/^['"]|['"]$/g, ""));
  const r = await lab.commands[cmd](args, new Uint8Array());
  return { code: r.code, out: dec.decode(r.stdout), err: dec.decode(r.stderr) };
}

if (!live) {
  await sh.exec(["mkdir", "-p", "p/ok", "p/native"]);
  await sh.put("p/ok/requirements.txt", enc.encode("# what the app needs\nlabgreet>=1.0\n"));
  await sh.put("p/ok/Dockerfile", enc.encode("FROM python:3.12\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install -r requirements.txt\nCMD [\"python\", \"-c\", \"import labgreet, labdep; print(labgreet.hello('lab')); print(labgreet.__file__)\"]\n"));
  let r = await run("docker build -t pipok p/ok");
  report(r.code === 0 && /Collecting labgreet>=1\.0/.test(r.out) && /Collecting labdep>=0\.2 \(from labgreet\)/.test(r.out) && /Building labdep 0\.3\.0 from source/.test(r.out) && /Successfully installed labgreet-1\.2\.0 labdep-0\.3\.0/.test(r.out),
    "docker build: RUN pip install -r requirements.txt (a wheel and a dependency built from source)", r.out + r.err);
  r = await run("docker run --rm pipok");
  report(r.code === 0 && r.out.startsWith("HELLO LAB!\n") && /site-packages\/labgreet-1\.2\.0-py3-none-any\.whl\/labgreet\/__init__\.py/.test(r.out),
    "the container imports them from the wheels (and a subpackage with no __init__.py)", r.out + r.err);
  r = await run("docker run --rm pipok python -c 'import zipfile,glob; print(sorted(n for w in glob.glob(\"/lib/python3.12/site-packages/*.whl\") for n in zipfile.ZipFile(w).namelist() if n.endswith(\".pyc\")))'");
  report(/labdep\/__init__\.pyc/.test(r.out) && /labdep\/ns\/tool\.pyc/.test(r.out) && /labgreet\/__init__\.pyc/.test(r.out), "each .py has a precompiled .pyc beside it", r.out + r.err);
  r = await run("docker run --rm pipok pip list");
  report(r.code === 0 && /labdep\s+0\.3\.0/.test(r.out) && /labgreet\s+1\.2\.0/.test(r.out), "pip list in the container", r.out + r.err);
  r = await run("docker run --rm pipok python -m pip install labgreet");
  report(r.code === 0 && /Requirement already satisfied: labgreet \(1\.2\.0\)/.test(r.out), "python -m pip: already satisfied", r.out + r.err);
  await sh.put("p/native/Dockerfile", enc.encode("FROM python:3.12\nRUN pip install labnative\n"));
  r = await run("docker build -t pipnative p/native");
  report(r.code !== 0 && /labnative 1\.0 needs compiled code/.test(r.out + r.err), "a package that needs compiled code fails the build, saying why", r.out + r.err);
  await sh.put("p/native/Dockerfile", enc.encode("FROM python:3.12\nRUN pip install nosuchpackage\n"));
  r = await run("docker build -t pipnative p/native");
  report(r.code !== 0 && /No matching distribution found for nosuchpackage/.test(r.out + r.err), "an unknown package fails the build", r.out + r.err);
  await sh.put("p/native/Dockerfile", enc.encode("FROM rbox\nRUN pip install labgreet\n"));
  r = await run("docker build -t pipnative p/native");
  report(r.code !== 0 && /executable file not found/.test(r.out + r.err), "no pip in an image without Python", r.out + r.err);
} else {
  // The real PyPI: Flask, served by the sample app.
  await sh.exec(["mkdir", "-p", "k8s/hello-flask"]);
  for (const [p, c] of Object.entries(SAMPLE_FILES)) if (p.startsWith("k8s/hello-flask/")) await sh.put(p, enc.encode(c));
  let t = performance.now();
  let r = await run("docker build -t registry.lab/hello-flask:v1 k8s/hello-flask");
  report(r.code === 0 && /Successfully installed .*Flask-3/.test(r.out), `live: docker build of the Flask sample (${((performance.now() - t) / 1000).toFixed(1)} s)`, r.out + r.err);
  console.log(r.out.split("\n").filter((l) => /Collecting|Successfully|source/.test(l)).join("\n"));
  await run("docker push registry.lab/hello-flask:v1");
  await run("kubectl create namespace demo");
  await sh.put("gw.yaml", enc.encode(SAMPLE_FILES["k8s/manifests/gateway.yaml"]));
  r = await run("kubectl apply -f gw.yaml");
  r = await run("kubectl apply -f k8s/hello-flask/k8s.yaml");
  report(r.code === 0, "live: kubectl apply the Flask app", r.out + r.err);
  r = await run("kubectl rollout status deploy/hello-flask -n demo --timeout=120s");
  report(r.code === 0, "live: rolled out", r.out + r.err);
  t = performance.now();
  r = await run("curl -s -H 'Accept: text/html' 'http://hello-flask.lab.test/?name=Matt'");
  report(/Hello, Matt!/.test(r.out) && /Flask 3\./.test(r.out), `live: a request through the gateway (${((performance.now() - t) / 1000).toFixed(2)} s)`, r.out + r.err);
  t = performance.now();
  r = await run("curl -s http://hello-flask.lab.test/api?name=x");
  report(/"app":\s*"hello-flask"/.test(r.out), `live: /api (${((performance.now() - t) / 1000).toFixed(2)} s)`, r.out + r.err);
}
console.log(bad ? `${bad} failed` : "all passed");
process.exit(bad ? 1 : 0);
