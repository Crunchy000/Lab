// The lab's network, for curl and http: names and addresses to services,
// pods, gateways, nodes, the registry and `docker run -p` ports. Page
// JavaScript, not verified. There are no packets: a request is handed to
// the target as an object, and a server container answers it with one task
// (CGI, runtime.js). The terminal is a client on the nodes' network, so
// ClusterIPs, pod IPs, NodePorts, LoadBalancer IPs, gateway addresses and
// cluster DNS names (in the current namespace for short names) all work.
import { REGISTRY } from "./image.js";
import { matches } from "./cluster.js";

const enc = new TextEncoder();
const json = (status, o, extra = []) => ({ status, headers: [["content-type", "application/json"], ...extra], body: enc.encode(JSON.stringify(o, null, 2) + "\n") });

export function makeNet({ cluster, engine, localPorts }) {
  const rr = new Map();
  const nodes = () => cluster.list("Node");
  const nodeIp = (n) => n.status.addresses.find((a) => a.type === "InternalIP").address;

  // host -> { kind, ip, ... } or null; `ns` is the namespace short names use.
  function resolve(host, ns) {
    const h = host.toLowerCase().replace(/\.$/, "");
    if (h === "localhost" || h === "127.0.0.1") return { kind: "local", ip: "127.0.0.1" };
    if (h === REGISTRY) return { kind: "registry", ip: "172.18.0.50" };
    const ipHit = /^\d+\.\d+\.\d+\.\d+$/.test(h) ? byIp(h) : null;
    if (ipHit) return ipHit;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return { kind: "nothing", ip: h };
    const m = /^([a-z0-9-]+)(?:\.([a-z0-9-]+))?(?:\.svc)?(?:\.cluster\.local)?$/.exec(h);
    if (m && (h.endsWith(".svc") || h.endsWith(".svc.cluster.local") || !h.includes(".") || (m[2] && cluster.get("Namespace", null, m[2]) && !/\.(lab|test|local|com|io|dev|example)$/.test(h)))) {
      const svc = cluster.get("Service", m[2] ?? ns, m[1]);
      if (svc) return { kind: "svc", svc, ip: svc.spec.clusterIP, fqdn: `${svc.metadata.name}.${svc.metadata.namespace}.svc.cluster.local` };
    }
    const node = cluster.get("Node", null, h);
    if (node) return { kind: "node", node, ip: nodeIp(node) };
    // Route hostnames: the lab's DNS points them at their gateways.
    for (const r of cluster.list("HTTPRoute")) {
      if (!(r.spec.hostnames ?? []).some((x) => hostMatch(x, h))) continue;
      const p = cluster.routeParents(r).find((x) => x.gw && x.ok && x.gw.status?.addresses);
      if (p) return { kind: "gw", gw: p.gw, ip: p.gw.status.addresses[0].value };
    }
    for (const g of cluster.list("Gateway")) for (const l of g.spec.listeners) if (l.hostname && hostMatch(l.hostname, h) && g.status?.addresses) return { kind: "gw", gw: g, ip: g.status.addresses[0].value };
    return null;
  }
  function byIp(ip) {
    for (const n of nodes()) if (nodeIp(n) === ip) return { kind: "node", node: n, ip };
    for (const s of cluster.list("Service")) {
      if (s.spec.clusterIP === ip) return { kind: "svc", svc: s, ip };
      if (s.status?.loadBalancer?.ingress?.some((x) => x.ip === ip)) return { kind: "lb", svc: s, ip };
    }
    for (const g of cluster.list("Gateway")) if (g.status?.addresses?.some((a) => a.value === ip)) return { kind: "gw", gw: g, ip };
    for (const p of cluster.list("Pod")) if (p.status.podIP === ip && !p.metadata.deletionTimestamp) return { kind: "pod", pod: p, ip };
    return null;
  }

  // Send `req` ({ method, url, headers: [[k, v]], body }). Returns
  // { res, trace } or { error: { code, msg }, trace }. `trace` is lab notes
  // for curl -v: where the request went.
  async function request(req, { ns = "default", hops = 0 } = {}) {
    const u = new URL(req.url);
    const port = +u.port || (u.protocol === "https:" ? 443 : 80);
    const trace = [];
    const t = resolve(u.hostname, ns);
    if (!t) return { error: { code: 6, msg: `Could not resolve host: ${u.hostname}` }, trace };
    trace.push(`IPv4: ${t.ip}`, `  Trying ${t.ip}:${port}...`);
    const refused = (why) => ({ error: { code: 7, msg: `Failed to connect to ${u.hostname} port ${port} after 0 ms: Couldn't connect to server` }, trace: [...trace, `lab: ${why}`] });
    if (t.kind === "nothing") return { error: { code: 28, msg: `Failed to connect to ${u.hostname} port ${port} after 2000 ms: Timeout was reached` }, trace: [...trace, "lab: nothing has that address"] };
    if (u.protocol === "https:" && !(t.kind === "svc" && t.svc.metadata.name === "kubernetes")) return { error: { code: 35, msg: "TLS connect error: the lab's servers speak plain HTTP (use http://)" }, trace };
    const from = "172.18.0.1";
    switch (t.kind) {
      case "local": {
        const h = localPorts.get(port);
        if (!h) return refused(`nothing published on localhost:${port} (docker run -d -p ${port}:PORT IMAGE)`);
        trace.push(`lab: localhost:${port} -> container ${h.name} (docker run -p ${port}:${h.port})`);
        return { res: await h.serve(req), trace };
      }
      case "registry": return { res: registryApi(u), trace: [...trace, `lab: the lab registry (${REGISTRY})`] };
      case "svc": case "lb": {
        if (t.svc.metadata.name === "kubernetes" && t.svc.metadata.namespace === "default") return { res: apiserver(u), trace: [...trace, "lab: the API server (page JavaScript)"] };
        const sp = t.svc.spec.ports.find((p) => p.port === port);
        if (!sp) return refused(`service ${t.svc.metadata.namespace}/${t.svc.metadata.name} has no port ${port} (ports: ${t.svc.spec.ports.map((p) => p.port).join(", ")})`);
        if (t.kind === "lb" && t.svc.spec.type !== "LoadBalancer") return refused("not a LoadBalancer service");
        return toService(t.svc, sp, req, trace, refused);
      }
      case "node": {
        const s = cluster.list("Service").find((x) => x.spec.ports.some((p) => p.nodePort === port));
        if (!s) return refused(`no NodePort service on port ${port}`);
        trace.push(`lab: NodePort ${port} on ${t.node.metadata.name} -> service ${s.metadata.namespace}/${s.metadata.name}`);
        return toService(s, s.spec.ports.find((p) => p.nodePort === port), req, trace, refused);
      }
      case "pod": {
        const r = await cluster.serveAt(t.pod, port, req, from);
        if (r.refused) return refused(`pod ${t.pod.metadata.name} has no running container listening on port ${port}`);
        trace.push(`lab: pod ${t.pod.metadata.namespace}/${t.pod.metadata.name} on ${t.pod.spec.nodeName}, one task: ${r.res.ms.toFixed(0)} ms`);
        return { res: r.res, trace };
      }
      case "gw": return toGateway(t.gw, port, req, trace, refused, hops);
    }
    return refused("unknown target");
  }

  async function toService(svc, sp, req, trace, refused) {
    const ep = cluster.get("Endpoints", svc.metadata.namespace, svc.metadata.name);
    const addrs = (ep?.subsets ?? []).flatMap((s) => s.addresses ?? []);
    if (!addrs.length) return refused(`service ${svc.metadata.namespace}/${svc.metadata.name} has no ready endpoints${svc.spec.selector ? ` (selector ${Object.entries(svc.spec.selector).map(([k, v]) => `${k}=${v}`).join(",")})` : ""}`);
    const k = svc.metadata.uid;
    const i = rr.get(k) ?? 0;
    rr.set(k, i + 1);
    const a = addrs[i % addrs.length];
    const pod = cluster.get("Pod", svc.metadata.namespace, a.targetRef.name);
    if (!pod) return refused("endpoint went away");
    let tp = sp.targetPort;
    if (typeof tp === "string" && !/^\d+$/.test(tp)) {
      const named = pod.spec.containers.flatMap((c) => c.ports ?? []).find((p) => p.name === tp);
      if (!named) return refused(`pod ${pod.metadata.name} has no port named "${tp}"`);
      tp = named.containerPort;
    }
    tp = +tp;
    const r = await cluster.serveAt(pod, tp, req, "10.244.0.1");
    trace.push(`lab: service ${svc.metadata.namespace}/${svc.metadata.name}:${sp.port} -> pod ${pod.metadata.name} (${a.ip}:${tp}) on ${pod.spec.nodeName}, endpoint ${(i % addrs.length) + 1} of ${addrs.length}`);
    if (r.refused) return refused(`pod ${pod.metadata.name} has no container listening on port ${tp} (its ports: ${(cluster.container(pod)?.ports ?? []).join(", ") || "none"})`);
    trace.push(`lab: one task on ${pod.spec.nodeName}'s core: ${r.res.ms.toFixed(0)} ms`);
    return { res: r.res, trace };
  }

  async function toGateway(gw, port, req, trace, refused, hops) {
    const u = new URL(req.url);
    const ls = gw.spec.listeners.filter((l) => l.port === port && l.protocol === "HTTP");
    if (!ls.length) return refused(`gateway ${gw.metadata.namespace}/${gw.metadata.name} has no HTTP listener on port ${port}`);
    const host = (req.headers.find(([k]) => k.toLowerCase() === "host")?.[1] ?? u.hostname).replace(/:\d+$/, "").toLowerCase();
    const cands = [];
    for (const r of cluster.list("HTTPRoute")) {
      const ps = cluster.routeParents(r).filter((x) => x.gw === gw && x.ok && ls.some((l) => !x.ref.sectionName || x.ref.sectionName === l.name));
      if (!ps.length) continue;
      if (r.spec.hostnames?.length && !r.spec.hostnames.some((x) => hostMatch(x, host))) continue;
      if (ls.every((l) => l.hostname && !hostMatch(l.hostname, host))) continue;
      for (const rule of r.spec.rules ?? [{}]) {
        for (const m of rule.matches?.length ? rule.matches : [{ path: { type: "PathPrefix", value: "/" } }]) {
          const pm = m.path ?? { type: "PathPrefix", value: "/" };
          const p = u.pathname, v = pm.value ?? "/";
          const ok = pm.type === "Exact" ? p === v : pm.type === "RegularExpression" ? new RegExp(`^${v}$`).test(p) : (v === "/" || p === v || p.startsWith(v.replace(/\/$/, "") + "/"));
          if (!ok) continue;
          if (m.method && m.method !== req.method) continue;
          if ((m.headers ?? []).some((h) => req.headers.find(([k]) => k.toLowerCase() === h.name.toLowerCase())?.[1] !== h.value)) continue;
          if ((m.queryParams ?? []).some((q) => u.searchParams.get(q.name) !== q.value)) continue;
          cands.push({ r, rule, pm, score: [pm.type === "Exact" ? 1 : 0, v.length, m.method ? 1 : 0, (m.headers ?? []).length] });
        }
      }
    }
    if (!cands.length) {
      trace.push(`lab: gateway ${gw.metadata.namespace}/${gw.metadata.name}: no HTTPRoute matches host "${host}" and path "${u.pathname}"`);
      return { res: { status: 404, headers: [["content-type", "text/plain"]], body: enc.encode("route not found\n") }, trace };
    }
    cands.sort((a, b) => { for (let i = 0; i < 4; i++) if (a.score[i] !== b.score[i]) return b.score[i] - a.score[i]; return 0; });
    const { r, rule, pm } = cands[0];
    trace.push(`lab: gateway ${gw.metadata.namespace}/${gw.metadata.name} -> HTTPRoute ${r.metadata.namespace}/${r.metadata.name} (${pm.type ?? "PathPrefix"} ${pm.value ?? "/"})`);
    let url = new URL(req.url);
    let headers = [...req.headers];
    const resHdr = [];
    for (const f of rule.filters ?? []) {
      if (f.type === "RequestRedirect") {
        const rd = f.requestRedirect ?? {};
        const to = new URL(req.url);
        if (rd.scheme) to.protocol = rd.scheme + ":";
        if (rd.hostname) to.hostname = rd.hostname;
        if (rd.port) to.port = String(rd.port);
        if (rd.path?.type === "ReplaceFullPath") to.pathname = rd.path.replaceFullPath;
        if (rd.path?.type === "ReplacePrefixMatch") to.pathname = rd.path.replacePrefixMatch.replace(/\/$/, "") + to.pathname.slice((pm.value ?? "/").replace(/\/$/, "").length);
        return { res: { status: rd.statusCode ?? 302, headers: [["location", to.href]], body: new Uint8Array() }, trace };
      }
      if (f.type === "URLRewrite") {
        const w = f.urlRewrite ?? {};
        if (w.hostname) headers = [...headers.filter(([k]) => k.toLowerCase() !== "host"), ["host", w.hostname]];
        if (w.path?.type === "ReplaceFullPath") url.pathname = w.path.replaceFullPath;
        if (w.path?.type === "ReplacePrefixMatch") url.pathname = (w.path.replacePrefixMatch.replace(/\/$/, "") + url.pathname.slice((pm.value ?? "/").replace(/\/$/, "").length)) || "/";
        trace.push(`lab: URLRewrite -> ${url.pathname}`);
      }
      if (f.type === "RequestHeaderModifier") {
        const m = f.requestHeaderModifier ?? {};
        for (const h of m.set ?? []) headers = [...headers.filter(([k]) => k.toLowerCase() !== h.name.toLowerCase()), [h.name, h.value]];
        for (const h of m.add ?? []) headers.push([h.name, h.value]);
        for (const n of m.remove ?? []) headers = headers.filter(([k]) => k.toLowerCase() !== n.toLowerCase());
      }
      if (f.type === "ResponseHeaderModifier") {
        const m = f.responseHeaderModifier ?? {};
        for (const h of [...(m.set ?? []), ...(m.add ?? [])]) resHdr.push([h.name.toLowerCase(), h.value]);
      }
    }
    const backs = (rule.backendRefs ?? []).filter((b) => (b.weight ?? 1) > 0);
    if (!backs.length) return { res: { status: 500, headers: [["content-type", "text/plain"]], body: enc.encode("no backends\n") }, trace };
    let x = Math.random() * backs.reduce((a, b) => a + (b.weight ?? 1), 0), b = backs[0];
    for (const c of backs) { x -= c.weight ?? 1; if (x < 0) { b = c; break; } }
    const svc = cluster.get("Service", b.namespace ?? r.metadata.namespace, b.name);
    if (!svc) return { res: { status: 500, headers: [["content-type", "text/plain"]], body: enc.encode(`backend service "${b.name}" not found\n`) }, trace };
    const sp = svc.spec.ports.find((p) => p.port === (b.port ?? svc.spec.ports[0].port));
    if (!sp) return { res: { status: 500, headers: [["content-type", "text/plain"]], body: enc.encode(`service "${b.name}" has no port ${b.port}\n`) }, trace };
    const fwd = { ...req, url: url.href, headers: [...headers, ["x-forwarded-for", "172.18.0.1"], ["x-forwarded-proto", "http"]] };
    const out = await toService(svc, sp, fwd, trace, (why) => ({ error: true, why }));
    if (out.error) { trace.push(`lab: ${out.why}`); return { res: { status: 503, headers: [["content-type", "text/plain"]], body: enc.encode("no healthy upstream\n") }, trace }; }
    out.res = { ...out.res, headers: [...out.res.headers, ...resHdr] };
    return out;
  }

  function registryApi(u) {
    const p = u.pathname;
    if (p === "/v2/" || p === "/v2") return json(200, {}, [["docker-distribution-api-version", "registry/2.0"]]);
    if (p === "/v2/_catalog") return json(200, { repositories: engine.catalog() });
    let m = /^\/v2\/(.+)\/tags\/list$/.exec(p);
    if (m) { const t = engine.registry.get(`${REGISTRY}/${m[1]}`); return t ? json(200, { name: m[1], tags: [...t.keys()].sort() }) : json(404, { errors: [{ code: "NAME_UNKNOWN", message: "repository name not known to registry" }] }); }
    m = /^\/v2\/(.+)\/manifests\/([\w.-]+)$/.exec(p);
    if (m) {
      const img = engine.registry.get(`${REGISTRY}/${m[1]}`)?.get(m[2]);
      if (!img) return json(404, { errors: [{ code: "MANIFEST_UNKNOWN", message: "manifest unknown" }] });
      return json(200, { schemaVersion: 2, mediaType: "application/vnd.lab.image.manifest.v1+json", config: { digest: img.id, ...img.config }, layers: [{ mediaType: "application/vnd.lab.core.disk-image", size: img.disk?.length ?? 0 }], history: img.history.map((h) => h.created_by) }, [["docker-content-digest", img.id]]);
    }
    return json(404, { errors: [{ code: "NOT_FOUND", message: "the lab registry serves /v2/, /v2/_catalog, /v2/NAME/tags/list and /v2/NAME/manifests/TAG" }] });
  }
  function apiserver(u) {
    if (u.pathname === "/version") return json(200, { major: "1", minor: "34", gitVersion: "v1.34.0-lab", platform: "wasm32/browser" });
    if (u.pathname === "/healthz" || u.pathname === "/livez" || u.pathname === "/readyz") return { status: 200, headers: [["content-type", "text/plain"]], body: enc.encode("ok") };
    return json(403, { kind: "Status", apiVersion: "v1", status: "Failure", message: `forbidden: User "system:anonymous" cannot get path "${u.pathname}"`, reason: "Forbidden", code: 403 });
  }

  return { resolve, request };
}

export function hostMatch(pattern, host) {
  const p = pattern.toLowerCase();
  if (p.startsWith("*.")) return host.endsWith(p.slice(1)) && host.length > p.length - 1;
  return p === host;
}
export { matches };
