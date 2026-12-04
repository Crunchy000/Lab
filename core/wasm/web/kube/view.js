// The live view of the lab cluster: nodes with their pods, deployments,
// services, gateways and routes, and the registry, filtered by namespace.
// Redrawn from the object store whenever it changes. Page JavaScript.
import { podPhase, age } from "./kubectl.js";
import { WORKERS } from "./cluster.js";

const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
const tone = (st) => (/Running/.test(st) ? "ok" : /Pending|ContainerCreating|Terminating/.test(st) ? "wait" : /Completed|Succeeded/.test(st) ? "done" : "bad");

export function makeClusterView(root, lab, { run, open = null, logsRoot = null }) {
  const { cluster, engine } = lab;
  root.innerHTML = `
    <div class="kv-bar">
      <label>Namespace <select id="kv-ns"></select></label>
      <span id="kv-sum" class="kv-sum"></span>
    </div>
    <div class="kv-nodes" id="kv-nodes"></div>
    <div class="kv-grid">
      <section><h3>Deployments</h3><div id="kv-deploy"></div></section>
      <section><h3>Services</h3><div id="kv-svc"></div></section>
      <section><h3>Gateways and routes</h3><div id="kv-gw"></div></section>
      <section><h3>Registry <code>registry.lab</code></h3><div id="kv-reg"></div></section>
    </div>`;
  const LOGS = `<section class="kv-logs">
      <div class="kv-lh"><h3>Pod logs</h3><label><span class="sr">Pod</span><select id="kv-logpod"></select></label><span class="kv-sum">what the containers write to stderr, as <code>kubectl logs</code> shows it; the Cluster tab's namespace filter applies</span></div>
      <pre id="kv-log" tabindex="0" aria-live="off"></pre>
    </section>`;
  if (logsRoot) logsRoot.innerHTML = LOGS; else root.insertAdjacentHTML("beforeend", LOGS);
  const $ = (id) => root.querySelector("#" + id) ?? logsRoot?.querySelector("#" + id);
  const nsSel = $("kv-ns");
  let ns = "";
  try { ns = localStorage.getItem("kv-ns") ?? ""; } catch {}
  nsSel.addEventListener("change", () => { ns = nsSel.value; try { localStorage.setItem("kv-ns", ns); } catch {} draw(); drawLogs(true); });
  root.addEventListener("click", (e) => {
    const o = e.target.closest("[data-open]");
    if (o && open) { e.preventDefault(); open(o.dataset.open); return; }
    const b = e.target.closest("[data-cmd]");
    if (b) run(b.dataset.cmd);
  });

  const logSel = $("kv-logpod"), logEl = $("kv-log");
  let logPod = "";
  logSel.addEventListener("change", () => { logPod = logSel.value; drawLogs(true); });

  // The log pane: one pod, or every pod in the namespace filter, merged in
  // the order the lines arrived; the last 400 lines. Follows the end unless
  // scrolled up.
  function drawLogs(jump = false) {
    const pods = cluster.list("Pod").filter(inNs).sort((a, b) => a.metadata.name.localeCompare(b.metadata.name));
    const key = (p) => `${p.metadata.namespace}/${p.metadata.name}`;
    if (logPod && !pods.some((p) => key(p) === logPod)) logPod = "";
    const opts = `<option value="">all pods${ns ? " in " + esc(ns) : ""}</option>` + pods.map((p) => `<option value="${esc(key(p))}" ${key(p) === logPod ? "selected" : ""}>${esc(ns ? p.metadata.name : key(p))}</option>`).join("");
    if (logSel.innerHTML !== opts) logSel.innerHTML = opts;
    const lines = [];
    for (const p of pods) {
      if (logPod && key(p) !== logPod) continue;
      const ks = cluster.kubelet.get(p.metadata.uid);
      for (const c of ks?.containers ?? []) for (const [t, l, n] of c.logs) lines.push([n, t, p.metadata.name, l]);
    }
    lines.sort((a, b) => a[0] - b[0]);
    const atEnd = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 8;
    const html = lines.slice(-400).map(([, t, pod, l]) => `<span class="t">${t.slice(11, 19)}</span> ${logPod ? "" : `<span class="p">${esc(pod)}</span> `}${/^\[kubelet\]/.test(l) ? `<span class="k">${esc(l)}</span>` : esc(l)}`).join("\n");
    logEl.innerHTML = html || `<span class="t">no log lines yet: curl an app, or deploy one</span>`;
    if (atEnd || jump) logEl.scrollTop = logEl.scrollHeight;
  }

  const inNs = (o) => !ns || o.metadata.namespace === ns;
  const nsFlag = (o) => (o.metadata.namespace ? ` -n ${o.metadata.namespace}` : "");
  const empty = (t) => `<p class="kv-empty">${t}</p>`;
  const tbl = (head, rows) => (rows.length ? `<table><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>` : "");

  function draw() {
    const t = Date.now();
    const nss = cluster.list("Namespace").map((n) => n.metadata.name).sort();
    if (ns && !nss.includes(ns)) ns = "";
    const user = nss.filter((n) => !n.startsWith("kube-") && n !== "lab-gateway-system");
    nsSel.innerHTML = `<option value="">all namespaces</option>` + nss.map((n) => `<option ${n === ns ? "selected" : ""} value="${esc(n)}">${esc(n)}${user.includes(n) ? "" : " (system)"}</option>`).join("");
    const pods = cluster.list("Pod").filter(inNs);
    const deps = cluster.list("Deployment").filter(inNs);
    const svcs = cluster.list("Service").filter(inNs).filter((s) => ns || !s.metadata.namespace.startsWith("kube-"));
    const gws = cluster.list("Gateway").filter(inNs), routes = cluster.list("HTTPRoute").filter(inNs);
    const running = pods.filter((p) => podPhase(p) === "Running").length;
    $("kv-sum").textContent = `${pods.length} pod${pods.length === 1 ? "" : "s"} (${running} running) · ${deps.length} deployment${deps.length === 1 ? "" : "s"} · ${svcs.length} service${svcs.length === 1 ? "" : "s"} · ${gws.length} gateway${gws.length === 1 ? "" : "s"}`;

    $("kv-nodes").innerHTML = WORKERS.map((w) => {
      const n = cluster.get("Node", null, w);
      const ps = pods.filter((p) => p.spec.nodeName === w).sort((a, b) => a.metadata.name.localeCompare(b.metadata.name));
      const chips = ps.map((p) => {
        const st = podPhase(p);
        const cs = p.status.containerStatuses?.[0];
        return `<button type="button" class="kv-pod ${tone(st)}" data-cmd="kubectl describe pod ${esc(p.metadata.name)}${nsFlag(p)}" title="${esc(p.metadata.namespace)}/${esc(p.metadata.name)} · ${esc(cs?.image ?? p.spec.containers[0].image)} · click for kubectl describe">
          <span class="kv-pn">${esc(p.metadata.name)}</span>
          <span class="kv-pm">${esc(st)}${cs?.restartCount ? ` · ${cs.restartCount} restart${cs.restartCount > 1 ? "s" : ""}` : ""} · ${esc(p.status.podIP ?? "no IP")}${ns ? "" : ` · ${esc(p.metadata.namespace)}`}</span></button>`;
      }).join("");
      // The node's state: Ready, NotReady (the control plane lost it),
      // its core stopped (docker stop), cordoned, tainted.
      const ready = n.status.conditions.find((c) => c.type === "Ready")?.status === "True";
      const isDown = cluster.isDown?.(w);
      const taints = (n.spec.taints ?? []).map((x) => `${x.key.replace(/^node\.kubernetes\.io\//, "")}:${x.effect}`);
      const state = [ready ? "Ready" : "NotReady", ...(n.spec.unschedulable ? ["cordoned"] : []), ...taints];
      const foot = isDown ? `core stopped · <code>docker start ${w}</code>${ready ? " · the control plane has not noticed yet" : ""}` : "one core in a Web Worker";
      return `<div class="kv-node${n.spec.unschedulable ? " cordoned" : ""}${ready ? "" : " notready"}${isDown ? " down" : ""}">
        <div class="kv-nh"><b>${w}</b><span>${n.status.addresses[0].address}</span></div>
        <div class="kv-ns${ready ? "" : " bad"}">${esc(state.join(" · "))}</div>
        <div class="kv-pods">${chips || `<span class="kv-empty">no pods</span>`}</div>
        <div class="kv-nf">${foot}</div></div>`;
    }).join("");
    const unsched = pods.filter((p) => !p.spec.nodeName);
    if (unsched.length) $("kv-nodes").insertAdjacentHTML("beforeend", `<div class="kv-node pending"><div class="kv-nh"><b>Pending</b><span>not scheduled</span></div><div class="kv-pods">${unsched.map((p) => `<button type="button" class="kv-pod wait" data-cmd="kubectl describe pod ${esc(p.metadata.name)}${nsFlag(p)}"><span class="kv-pn">${esc(p.metadata.name)}</span><span class="kv-pm">Pending</span></button>`).join("")}</div></div>`);

    $("kv-deploy").innerHTML = tbl(["name", "ready", "image", "age"], deps.map((d) => {
      const ok = (d.status.readyReplicas ?? 0) === d.spec.replicas;
      return `<tr data-cmd="kubectl describe deploy ${esc(d.metadata.name)}${nsFlag(d)}"><td>${ns ? "" : `<i>${esc(d.metadata.namespace)}/</i>`}${esc(d.metadata.name)}</td><td class="${ok ? "ok" : "wait"}">${d.status.readyReplicas ?? 0}/${d.spec.replicas}</td><td><code>${esc(d.spec.template.spec.containers.map((c) => c.image).join(", "))}</code></td><td>${age(d.metadata.creationTimestamp, t)}</td></tr>`;
    })) || empty("none yet: <code>kubectl apply -f k8s/manifests</code>");

    $("kv-svc").innerHTML = tbl(["name", "type", "address", "ports", "endpoints"], svcs.map((s) => {
      const ep = cluster.get("Endpoints", s.metadata.namespace, s.metadata.name);
      const n = (ep?.subsets ?? []).reduce((a, x) => a + (x.addresses?.length ?? 0), 0);
      const lb = s.status?.loadBalancer?.ingress?.[0]?.ip;
      return `<tr data-cmd="kubectl describe svc ${esc(s.metadata.name)}${nsFlag(s)}"><td>${ns ? "" : `<i>${esc(s.metadata.namespace)}/</i>`}${esc(s.metadata.name)}</td><td>${esc(s.spec.type)}</td><td><code>${esc(s.spec.clusterIP)}${lb ? " · " + esc(lb) : ""}</code></td><td><code>${s.spec.ports.map((p) => `${p.port}${p.nodePort ? ":" + p.nodePort : ""}→${p.targetPort}`).join(", ")}</code></td><td class="${n ? "ok" : s.spec.selector ? "bad" : ""}">${s.spec.selector ? n : "–"}</td></tr>`;
    })) || empty("none");

    const gwRows = gws.map((g) => {
      const prog = g.status?.conditions?.find((c) => c.type === "Programmed")?.status === "True";
      return `<tr data-cmd="kubectl describe gateway ${esc(g.metadata.name)}${nsFlag(g)}"><td>${ns ? "" : `<i>${esc(g.metadata.namespace)}/</i>`}<b>${esc(g.metadata.name)}</b></td><td><code>${esc(g.status?.addresses?.[0]?.value ?? "–")}</code></td><td colspan="2" class="${prog ? "ok" : "wait"}">${g.spec.listeners.map((l) => `${esc(l.name)} ${esc(l.protocol)}:${l.port}`).join(", ")} · ${prog ? "programmed" : "pending"}</td></tr>`;
    });
    const rRows = routes.map((r) => {
      const acc = r.status?.parents?.every((p) => p.conditions.every((c) => c.status === "True"));
      const rules = (r.spec.rules ?? []).map((ru) => `${esc((ru.matches ?? [{ path: { value: "/" } }]).map((m) => m.path?.value ?? "/").join(" "))} → ${esc((ru.backendRefs ?? []).map((b) => b.name).join(", "))}`).join("<br>");
      return `<tr data-cmd="kubectl describe httproute ${esc(r.metadata.name)}${nsFlag(r)}"><td>${ns ? "" : `<i>${esc(r.metadata.namespace)}/</i>`}${esc(r.metadata.name)}</td><td>${(r.spec.hostnames ?? ["*"]).map((h) => (open && !h.includes("*") ? `<a href="http://${esc(h)}/" data-open="http://${esc(h)}/" title="open in the Browser tab"><code>${esc(h)}</code></a>` : `<code>${esc(h)}</code>`)).join(", ")}</td><td>${rules}</td><td class="${acc ? "ok" : "bad"}">${acc ? "accepted" : esc(r.status?.parents?.flatMap((p) => p.conditions.filter((c) => c.status !== "True").map((c) => c.reason)).join(", ") || "pending")}</td></tr>`;
    });
    $("kv-gw").innerHTML = tbl(["name", "address / hosts", "rules", "status"], [...gwRows, ...rRows]) || empty("none");

    const repos = [...engine.registry].map(([k, tags]) => `<tr><td><code>${esc(k.replace(/^registry\.lab\//, ""))}</code></td><td>${[...tags.keys()].sort().map((x) => `<code>${esc(x)}</code>`).join(" ")}</td></tr>`);
    $("kv-reg").innerHTML = tbl(["repository", "tags"], repos) || empty("empty: <code>docker push registry.lab/NAME:TAG</code>");
  }

  let raf = 0;
  const later = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; draw(); drawLogs(); }); };
  cluster.onChange(later);
  cluster.onLog(later);
  lab.onEngineChange(later);
  setInterval(later, 5000);
  draw();
  drawLogs();
  return { draw };
}
