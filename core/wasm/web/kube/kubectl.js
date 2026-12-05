// kubectl for the lab cluster, written from the kubectl reference
// (https://kubernetes.io/docs/reference/kubectl/): the common commands and
// flags, and output shaped like the real one. Page JavaScript, not verified.
import { loadAll, dump } from "../yaml.js";
import { KINDS, kindOf, resourceName, matches, WORKERS, toB64, fromB64, podRequests, cpuMilli, quantity } from "./cluster.js";

const enc = new TextEncoder(), dec = new TextDecoder();

export function age(fromIso, now = Date.now()) {
  const s = Math.max(0, Math.floor((now - Date.parse(fromIso)) / 1000));
  if (s < 120) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 10) return `${m}m${s % 60 ? (s % 60) + "s" : ""}`;
  if (m < 180) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}
export function table(rows) {
  if (!rows.length) return "";
  const w = rows[0].map((_, i) => Math.max(...rows.map((r) => String(r[i] ?? "").length)));
  return rows.map((r) => r.map((c, i) => (i === r.length - 1 ? String(c ?? "") : String(c ?? "").padEnd(w[i] + 3))).join("").trimEnd()).join("\n") + "\n";
}

// The STATUS column of `kubectl get pods`.
export function podPhase(p) {
  if (p.metadata.deletionTimestamp) return "Terminating";
  const cs = p.status.containerStatuses ?? [];
  for (const c of cs) if (c.state?.waiting && c.state.waiting.reason !== "ContainerCreating") return c.state.waiting.reason;
  for (const c of cs) if (c.state?.terminated) return c.state.terminated.reason ?? "Error";
  if (cs.some((c) => c.state?.waiting?.reason === "ContainerCreating")) return "ContainerCreating";
  if (p.status.phase === "Pending" && !p.spec.nodeName) return "Pending";
  return p.status.phase ?? "Pending";
}
const podReady = (p) => `${(p.status.containerStatuses ?? []).filter((c) => c.ready).length}/${p.spec.containers.length}`;
const restarts = (p, now) => {
  const cs = p.status.containerStatuses ?? [];
  const n = cs.reduce((a, c) => a + (c.restartCount ?? 0), 0);
  const last = cs.map((c) => c.lastState?.terminated?.finishedAt).filter(Boolean).sort().pop();
  return n && last ? `${n} (${age(last, now)} ago)` : String(n);
};
const svcPorts = (s) => s.spec.ports.map((p) => `${p.port}${p.nodePort ? ":" + p.nodePort : ""}/${p.protocol ?? "TCP"}`).join(",");
const sel = (o) => Object.entries(o ?? {}).map(([k, v]) => `${k}=${v}`).join(",");
const modes = (m) => (m ?? []).map((a) => ({ ReadWriteOnce: "RWO", ReadOnlyMany: "ROX", ReadWriteMany: "RWX", ReadWriteOncePod: "RWOP" }[a] ?? a)).join(",");
const cond = (o, t) => o.status?.conditions?.find((c) => c.type === t)?.status ?? "Unknown";

// Columns per kind: (o, wide, now) -> [header, row].
const COLS = {
  Pod: (o, w, now) => [["NAME", "READY", "STATUS", "RESTARTS", "AGE", ...(w ? ["IP", "NODE", "NOMINATED NODE", "READINESS GATES"] : [])], [o.metadata.name, podReady(o), podPhase(o), restarts(o, now), age(o.metadata.creationTimestamp, now), ...(w ? [o.status.podIP ?? "<none>", o.spec.nodeName ?? "<none>", "<none>", "<none>"] : [])]],
  Deployment: (o, w, now) => [["NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE", ...(w ? ["CONTAINERS", "IMAGES", "SELECTOR"] : [])], [o.metadata.name, `${o.status.readyReplicas ?? 0}/${o.spec.replicas}`, o.status.updatedReplicas ?? 0, o.status.availableReplicas ?? 0, age(o.metadata.creationTimestamp, now), ...(w ? [o.spec.template.spec.containers.map((c) => c.name).join(","), o.spec.template.spec.containers.map((c) => c.image).join(","), sel(o.spec.selector.matchLabels)] : [])]],
  ReplicaSet: (o, w, now) => [["NAME", "DESIRED", "CURRENT", "READY", "AGE", ...(w ? ["CONTAINERS", "IMAGES", "SELECTOR"] : [])], [o.metadata.name, o.spec.replicas, o.status.replicas ?? 0, o.status.readyReplicas ?? 0, age(o.metadata.creationTimestamp, now), ...(w ? [o.spec.template.spec.containers.map((c) => c.name).join(","), o.spec.template.spec.containers.map((c) => c.image).join(","), sel(o.spec.selector.matchLabels)] : [])]],
  Service: (o, w, now) => [["NAME", "TYPE", "CLUSTER-IP", "EXTERNAL-IP", "PORT(S)", "AGE", ...(w ? ["SELECTOR"] : [])], [o.metadata.name, o.spec.type, o.spec.clusterIP, o.status?.loadBalancer?.ingress?.[0]?.ip ?? "<none>", svcPorts(o), age(o.metadata.creationTimestamp, now), ...(w ? [sel(o.spec.selector) || "<none>"] : [])]],
  Endpoints: (o, w, now) => [["NAME", "ENDPOINTS", "AGE"], [o.metadata.name, (o.subsets ?? []).flatMap((s) => (s.addresses ?? []).flatMap((a) => s.ports.map((p) => `${a.ip}:${p.port}`))).join(",") || "<none>", age(o.metadata.creationTimestamp, now)]],
  Namespace: (o, w, now) => [["NAME", "STATUS", "AGE"], [o.metadata.name, o.status.phase, age(o.metadata.creationTimestamp, now)]],
  Node: (o, w, now) => [["NAME", "STATUS", "ROLES", "AGE", "VERSION", ...(w ? ["INTERNAL-IP", "EXTERNAL-IP", "OS-IMAGE", "KERNEL-VERSION", "CONTAINER-RUNTIME"] : [])], [o.metadata.name, (cond(o, "Ready") === "True" ? "Ready" : "NotReady") + (o.spec.unschedulable ? ",SchedulingDisabled" : ""), "node-role.kubernetes.io/control-plane" in (o.metadata.labels ?? {}) ? "control-plane" : "<none>", age(o.metadata.creationTimestamp, now), o.status.nodeInfo.kubeletVersion, ...(w ? [o.status.addresses[0].address, "<none>", o.status.nodeInfo.osImage, "wasm32", o.status.nodeInfo.containerRuntimeVersion] : [])]],
  ConfigMap: (o, w, now) => [["NAME", "DATA", "AGE"], [o.metadata.name, Object.keys(o.data ?? {}).length, age(o.metadata.creationTimestamp, now)]],
  Secret: (o, w, now) => [["NAME", "TYPE", "DATA", "AGE"], [o.metadata.name, o.type, Object.keys(o.data ?? {}).length, age(o.metadata.creationTimestamp, now)]],
  PersistentVolumeClaim: (o, w, now) => [["NAME", "STATUS", "VOLUME", "CAPACITY", "ACCESS MODES", "STORAGECLASS", "VOLUMEATTRIBUTESCLASS", "AGE", ...(w ? ["VOLUMEMODE"] : [])], [o.metadata.name, o.metadata.deletionTimestamp ? "Terminating" : o.status.phase, o.spec.volumeName ?? "", o.status.capacity?.storage ?? "", modes(o.status.accessModes), o.spec.storageClassName ?? "", "<unset>", age(o.metadata.creationTimestamp, now), ...(w ? [o.spec.volumeMode] : [])]],
  PersistentVolume: (o, w, now) => [["NAME", "CAPACITY", "ACCESS MODES", "RECLAIM POLICY", "STATUS", "CLAIM", "STORAGECLASS", "VOLUMEATTRIBUTESCLASS", "REASON", "AGE", ...(w ? ["VOLUMEMODE"] : [])], [o.metadata.name, o.spec.capacity.storage, modes(o.spec.accessModes), o.spec.persistentVolumeReclaimPolicy, o.metadata.deletionTimestamp ? "Terminating" : o.status.phase, o.spec.claimRef ? `${o.spec.claimRef.namespace}/${o.spec.claimRef.name}` : "", o.spec.storageClassName ?? "", "<unset>", "", age(o.metadata.creationTimestamp, now), ...(w ? [o.spec.volumeMode] : [])]],
  StorageClass: (o, w, now) => [["NAME", "PROVISIONER", "RECLAIMPOLICY", "VOLUMEBINDINGMODE", "ALLOWVOLUMEEXPANSION", "AGE"], [o.metadata.name + (o.metadata.annotations?.["storageclass.kubernetes.io/is-default-class"] === "true" ? " (default)" : ""), o.provisioner, o.reclaimPolicy, o.volumeBindingMode, String(!!o.allowVolumeExpansion), age(o.metadata.creationTimestamp, now)]],
  DaemonSet: (o, w, now) => [["NAME", "DESIRED", "CURRENT", "READY", "UP-TO-DATE", "AVAILABLE", "NODE SELECTOR", "AGE", ...(w ? ["CONTAINERS", "IMAGES", "SELECTOR"] : [])], [o.metadata.name, o.status?.desiredNumberScheduled ?? 0, o.status?.currentNumberScheduled ?? 0, o.status?.numberReady ?? 0, o.status?.updatedNumberScheduled ?? 0, o.status?.numberAvailable ?? 0, sel(o.spec.template.spec.nodeSelector) || "<none>", age(o.metadata.creationTimestamp, now), ...(w ? [o.spec.template.spec.containers.map((c) => c.name).join(","), o.spec.template.spec.containers.map((c) => c.image).join(","), sel(o.spec.selector.matchLabels)] : [])]],
  Job: (o, w, now) => {
    const c = (t) => o.status?.conditions?.some((x) => x.type === t && x.status === "True");
    const st = c("Complete") ? "Complete" : c("Failed") ? "Failed" : o.spec.suspend ? "Suspended" : "Running";
    const end = o.status?.completionTime ? Date.parse(o.status.completionTime) : now;
    const dur = o.status?.startTime ? age(new Date(Date.parse(o.status.startTime) - (end - now)).toISOString(), now) : "";
    return [["NAME", "STATUS", "COMPLETIONS", "DURATION", "AGE", ...(w ? ["CONTAINERS", "IMAGES", "SELECTOR"] : [])], [o.metadata.name, st, `${o.status?.succeeded ?? 0}/${o.spec.completions}`, dur, age(o.metadata.creationTimestamp, now), ...(w ? [o.spec.template.spec.containers.map((x) => x.name).join(","), o.spec.template.spec.containers.map((x) => x.image).join(","), sel(o.spec.selector?.matchLabels)] : [])]];
  },
  CronJob: (o, w, now) => [["NAME", "SCHEDULE", "TIMEZONE", "SUSPEND", "ACTIVE", "LAST SCHEDULE", "AGE"], [o.metadata.name, o.spec.schedule, o.spec.timeZone ?? "<none>", o.spec.suspend ? "True" : "False", o.status?.active?.length ?? 0, o.status?.lastScheduleTime ? age(o.status.lastScheduleTime, now) : "<none>", age(o.metadata.creationTimestamp, now)]],
  PodDisruptionBudget: (o, w, now) => [["NAME", "MIN AVAILABLE", "MAX UNAVAILABLE", "ALLOWED DISRUPTIONS", "AGE"], [o.metadata.name, o.spec.minAvailable ?? "N/A", o.spec.maxUnavailable ?? "N/A", o.status?.disruptionsAllowed ?? 0, age(o.metadata.creationTimestamp, now)]],
  Event: (o, w, now) => [["LAST SEEN", "TYPE", "REASON", "OBJECT", "MESSAGE"], [age(o.lastTimestamp, now), o.type, o.reason, `${o.involvedObject.kind.toLowerCase()}/${o.involvedObject.name}`, o.message]],
  GatewayClass: (o, w, now) => [["NAME", "CONTROLLER", "ACCEPTED", "AGE"], [o.metadata.name, o.spec.controllerName, "True", age(o.metadata.creationTimestamp, now)]],
  Gateway: (o, w, now) => [["NAME", "CLASS", "ADDRESS", "PROGRAMMED", "AGE"], [o.metadata.name, o.spec.gatewayClassName, o.status?.addresses?.[0]?.value ?? "", cond(o, "Programmed"), age(o.metadata.creationTimestamp, now)]],
  HTTPRoute: (o, w, now) => [["NAME", "HOSTNAMES", "AGE"], [o.metadata.name, JSON.stringify(o.spec.hostnames ?? []), age(o.metadata.creationTimestamp, now)]],
};

// A minimal JSONPath: {.a.b}, {.items[0].x}, {.items[*].metadata.name}, text between.
function jsonpath(o, tmpl) {
  return tmpl.replace(/\{([^}]*)\}/g, (_, p) => {
    if (p === "\\n" ) return "\n";
    let cur = [o];
    for (const part of p.replace(/^\./, "").split(/\.(?![^[]*\])/).filter(Boolean)) {
      const m = /^([^[]*)(?:\[(\*|\d+)\])?$/.exec(part);
      if (!m) return "";
      cur = cur.map((x) => (m[1] ? x?.[m[1]] : x)).filter((x) => x !== undefined);
      if (m[2] === "*") cur = cur.flatMap((x) => (Array.isArray(x) ? x : []));
      else if (m[2] !== undefined) cur = cur.map((x) => x?.[+m[2]]).filter((x) => x !== undefined);
    }
    return cur.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(" ");
  }).replace(/\\n/g, "\n");
}

// Parse flags: { _: positional, f: { name: value | true | [values] }, dash: args after -- }.
const VALUE_FLAGS = new Set(["n", "namespace", "o", "output", "f", "filename", "l", "selector", "c", "container", "image", "replicas", "port", "target-port", "type", "name", "tail", "env", "labels", "restart", "timeout", "for", "from-literal", "from-file", "from-env-file", "to-revision", "protocol", "grace-period", "schedule", "from", "context", "cluster", "user", "field-selector", "since"]);
// `stopAfter`: positional arguments after which the rest is taken as is
// (docker run IMAGE CMD...: flags after the image belong to the command).
export function flags(args, valueFlags = VALUE_FLAGS, stopAfter = Infinity) {
  const f = {}, _ = [];
  let dash = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { dash = args.slice(i + 1); break; }
    if (_.length >= stopAfter) { _.push(...args.slice(i)); break; }
    let m = /^--([\w-]+)(?:=(.*))?$/.exec(a) ?? (/^-([a-zA-Z])(?:=?(.+))?$/.exec(a));
    if (m) {
      let [, k, v] = m;
      if (v === undefined && valueFlags.has(k) && i + 1 < args.length) v = args[++i];
      if (v === undefined) v = true;
      if (f[k] !== undefined && (k === "f" || k === "filename" || k === "env" || k === "from-literal" || k === "from-file" || k === "from-env-file" || k === "e" || k === "t" || k === "tag" || k === "build-arg")) f[k] = [].concat(f[k], v);
      else f[k] = v;
      continue;
    }
    // Combined short boolean flags: -it, -A.
    if (/^-[a-zA-Z]{2,}$/.test(a)) { for (const c of a.slice(1)) f[c] = true; continue; }
    _.push(a);
  }
  return { _, f, dash };
}

export function makeKubectl({ cluster, io, now = () => Date.now(), config }) {
  const out = []; const err = [];
  let code = 0;
  const o = (s) => out.push(s), e = (s) => { err.push(s); code = 1; };
  const nsOf = (f) => f.n ?? f.namespace ?? config.namespace;

  async function readManifests(f, stdin) {
    const files = [].concat(f.f ?? f.filename ?? []);
    if (!files.length) throw new Error("error: must specify one of -f and -k");
    const docs = [];
    for (const name of files) {
      let texts = [];
      if (name === "-") texts.push(["<stdin>", dec.decode(stdin)]);
      else {
        const entries = await io.list(name);
        if (entries === null) {
          const d = await io.read(name);
          if (!d) throw new Error(`error: the path "${name}" does not exist`);
          texts.push([name, dec.decode(d)]);
        } else {
          for (const x of entries.filter((x) => !x.dir && /\.(ya?ml|json)$/.test(x.path)).sort((a, b) => a.path.localeCompare(b.path))) texts.push([x.path, dec.decode(await io.read(x.path))]);
        }
      }
      for (const [src, t] of texts) {
        let ds;
        try { ds = loadAll(t); } catch (x) { throw new Error(`error: error parsing ${src}: ${x.message.split("\n")[0]}`); }
        for (const d of ds) {
          if (!d) continue;
          if (d.kind === "List" && Array.isArray(d.items)) docs.push(...d.items.map((x) => [src, x])); else docs.push([src, d]);
        }
      }
    }
    return docs;
  }

  const objName = (x) => `${resourceName(x.kind).replace(/^(\w+?)s(\.|$)/, (m, a, b) => a + (a.endsWith("s") ? "" : "") + b).replace(/^endpoint(\.|$)/, "endpoints$1")}/${x.metadata.name}`;
  // kubectl's "deployment.apps/hello" form.
  const ref = (x) => {
    const sing = { Namespace: "namespace", Node: "node", Pod: "pod", Service: "service", Endpoints: "endpoints", ConfigMap: "configmap", Secret: "secret", PersistentVolumeClaim: "persistentvolumeclaim", PersistentVolume: "persistentvolume", StorageClass: "storageclass.storage.k8s.io", PodDisruptionBudget: "poddisruptionbudget.policy", Event: "event", Deployment: "deployment.apps", ReplicaSet: "replicaset.apps", DaemonSet: "daemonset.apps", Job: "job.batch", CronJob: "cronjob.batch", GatewayClass: "gatewayclass.gateway.networking.k8s.io", Gateway: "gateway.gateway.networking.k8s.io", HTTPRoute: "httproute.gateway.networking.k8s.io" }[x.kind];
    return `${sing}/${x.metadata.name}`;
  };

  // Resolve "TYPE NAME..." / "TYPE/NAME" / "TYPE,TYPE" -> [{ kind, name|null }].
  function targets(pos) {
    const t = [];
    if (pos[0]?.includes("/")) {
      for (const p of pos) {
        const [k, n] = p.split("/");
        const kind = kindOf(k);
        if (!kind) throw new Error(`error: the server doesn't have a resource type "${k}"`);
        t.push({ kind, name: n });
      }
      return t;
    }
    if (!pos.length) throw new Error("error: you must specify the type of resource to get. Use \"kubectl api-resources\" for a complete list of supported resources.");
    const kinds = pos[0].split(",").flatMap((k) => (k === "all" ? ["Pod", "Service", "Deployment", "ReplicaSet"] : [kindOf(k) ?? (() => { throw new Error(`error: the server doesn't have a resource type "${k}"`); })()]));
    if (pos.length > 1) for (const n of pos.slice(1)) for (const k of kinds) t.push({ kind: k, name: n });
    else for (const k of kinds) t.push({ kind: k, name: null });
    return t;
  }
  function labelSel(s) {
    if (!s || s === true) return () => true;
    const terms = String(s).split(",").map((x) => {
      let m;
      if ((m = /^([\w./-]+)\s*!=\s*(.*)$/.exec(x))) return (l) => l?.[m[1]] !== m[2];
      if ((m = /^([\w./-]+)\s*==?\s*(.*)$/.exec(x))) return (l) => l?.[m[1]] === m[2];
      if ((m = /^!([\w./-]+)$/.exec(x))) return (l) => !(m[1] in (l ?? {}));
      return (l) => x in (l ?? {});
    });
    return (o) => terms.every((t) => t(o.metadata.labels));
  }
  const clean = (x) => { const c = structuredClone(x); return c; };

  async function get(pos, f) {
    const all = f.A || f["all-namespaces"];
    const ns = nsOf(f);
    const ts = targets(pos);
    const fmt = f.o ?? f.output;
    const match = labelSel(f.l ?? f.selector);
    const groups = [];
    for (const t of ts) {
      let items;
      if (t.name) {
        const x = cluster.get(t.kind, KINDS[t.kind].cluster ? null : ns, t.name);
        if (!x) { e(`Error from server (NotFound): ${resourceName(t.kind)} "${t.name}" not found`); continue; }
        items = [x];
      } else items = cluster.list(t.kind, all || KINDS[t.kind].cluster ? null : ns).filter(match).sort((a, b) => (a.metadata.namespace ?? "").localeCompare(b.metadata.namespace ?? "") || (t.kind === "Event" ? a.lastTimestamp.localeCompare(b.lastTimestamp) : a.metadata.name.localeCompare(b.metadata.name)));
      groups.push({ kind: t.kind, items, named: !!t.name });
    }
    const items = groups.flatMap((g) => g.items);
    if (fmt === "yaml" || fmt === "json") {
      const body = items.length === 1 && groups.length === 1 && groups[0].named ? clean(items[0]) : { apiVersion: "v1", kind: "List", items: items.map(clean), metadata: { resourceVersion: "" } };
      o(fmt === "yaml" ? dump(body, { noRefs: true, lineWidth: -1 }) : JSON.stringify(body, null, 4) + "\n");
      return;
    }
    if (fmt === "name") { for (const x of items) o(ref(x) + "\n"); return; }
    if (typeof fmt === "string" && fmt.startsWith("jsonpath=")) {
      const body = items.length === 1 && groups[0]?.named ? items[0] : { kind: "List", items };
      o(jsonpath(body, fmt.slice(9).replace(/^'|'$/g, "")));
      return;
    }
    if (fmt && fmt !== "wide") throw new Error(`error: unable to match a printer suitable for the output format "${fmt}", allowed formats are: json,jsonpath,name,wide,yaml`);
    if (!items.length && !err.length) {
      err.push(ts.some((t) => KINDS[t.kind].cluster) || all ? "No resources found\n" : `No resources found in ${ns} namespace.\n`);
      return;
    }
    const multi = groups.filter((g) => g.items.length).length > 1 || pos[0] === "all" || pos[0]?.includes("/");
    const parts = [];
    const t = now();
    for (const g of groups) {
      if (!g.items.length) continue;
      const rows = [];
      for (const x of g.items) {
        const [h, r] = COLS[g.kind](x, fmt === "wide", t);
        if (!rows.length) rows.push([...(all && !KINDS[g.kind].cluster ? ["NAMESPACE"] : []), ...h, ...(f["show-labels"] ? ["LABELS"] : [])]);
        if (multi) r[g.kind === "Event" ? 3 : 0] = g.kind === "Event" ? r[3] : ref(x).replace(/\.gateway\.networking\.k8s\.io|\.apps/, (m) => m);
        rows.push([...(all && !KINDS[g.kind].cluster ? [x.metadata.namespace] : []), ...r, ...(f["show-labels"] ? [sel(x.metadata.labels) || "<none>"] : [])]);
      }
      parts.push(table(rows));
    }
    o(parts.join("\n"));
  }

  function describe(pos, f) {
    const ns = nsOf(f);
    const ts = targets(pos);
    const t = now();
    for (const tg of ts) {
      const xs = tg.name ? [cluster.get(tg.kind, KINDS[tg.kind].cluster ? null : ns, tg.name)].filter(Boolean) : cluster.list(tg.kind, KINDS[tg.kind].cluster ? null : ns).filter(labelSel(f.l ?? f.selector));
      if (!xs.length) { if (tg.name) e(`Error from server (NotFound): ${resourceName(tg.kind)} "${tg.name}" not found`); else err.push(`No resources found in ${ns} namespace.\n`); continue; }
      for (const x of xs) o(describeOne(x, t) + "\n");
    }
  }
  function describeOne(x, t) {
    const L = [];
    const kv = (k, v, ind = 0) => L.push(`${" ".repeat(ind)}${(k ? k + ":" : "").padEnd(Math.max(0, 18 - ind))}${v ?? "<none>"}`);
    const labels = (k, m, ind = 0) => { const es = Object.entries(m ?? {}); if (!es.length) kv(k, "<none>", ind); else es.forEach(([a, b], i) => kv(i ? "" : k, `${a}=${b}`, ind)); };
    kv("Name", x.metadata.name);
    if (x.metadata.namespace) kv("Namespace", x.metadata.namespace);
    if (x.kind === "Pod") {
      kv("Node", x.spec.nodeName ? `${x.spec.nodeName}/${x.status.hostIP ?? ""}` : "<none>");
      kv("Start Time", x.status.startTime ? new Date(x.status.startTime).toUTCString() : "<none>");
      labels("Labels", x.metadata.labels);
      kv("Status", podPhase(x));
      kv("IP", x.status.podIP);
      const ow = x.metadata.ownerReferences?.[0];
      kv("Controlled By", ow ? `${ow.kind}/${ow.name}` : "<none>");
      L.push("Containers:");
      for (const c of x.spec.containers) {
        const s = x.status.containerStatuses?.find((y) => y.name === c.name);
        const ct = cluster.container(x, c.name);
        L.push(`  ${c.name}:`);
        kv("Image", c.image, 4);
        kv("Image ID", s?.imageID || "", 4);
        kv("Port", (ct?.ports ?? (c.ports ?? []).map((p) => p.containerPort)).map((p) => `${p}/TCP`).join(", ") || "<none>", 4);
        if (ct?.argv) kv("Command", JSON.stringify(ct.argv), 4);
        kv("Mode", ct?.ports?.length ? "server: each request runs the command as one task (CGI)" : "process: the command runs as one long task", 4);
        const st = s?.state ?? {};
        const [sk, sv] = Object.entries(st)[0] ?? ["Waiting", {}];
        kv("State", sk[0].toUpperCase() + sk.slice(1), 4);
        if (sv.reason) kv("Reason", sv.reason, 6);
        if (sv.message) kv("Message", sv.message, 6);
        if (sv.exitCode !== undefined) kv("Exit Code", sv.exitCode, 6);
        if (sv.startedAt) kv("Started", new Date(sv.startedAt).toUTCString(), 6);
        if (s?.lastState?.terminated) { kv("Last State", "Terminated", 4); kv("Reason", s.lastState.terminated.reason, 6); kv("Exit Code", s.lastState.terminated.exitCode, 6); }
        kv("Ready", s?.ready ? "True" : "False", 4);
        kv("Restart Count", s?.restartCount ?? 0, 4);
        for (const [k, m] of [["Limits", c.resources?.limits], ["Requests", c.resources?.requests]]) if (m && Object.keys(m).length) { L.push(`    ${k}:`); for (const [r, v] of Object.entries(m)) kv(r, v, 6); }
        const probe = (k, pr) => { if (!pr) return; const how = pr.httpGet ? `http-get http://:${pr.httpGet.port}${pr.httpGet.path ?? "/"}` : `exec ${JSON.stringify(pr.exec?.command ?? [])}`; kv(k, `${how} delay=${pr.initialDelaySeconds ?? 0}s timeout=${pr.timeoutSeconds ?? 1}s period=${pr.periodSeconds ?? 10}s #success=${pr.successThreshold ?? 1} #failure=${pr.failureThreshold ?? 3}`, 4); };
        probe("Liveness", c.livenessProbe); probe("Readiness", c.readinessProbe);
        const env = c.env ?? [];
        for (const ef of c.envFrom ?? []) { const r = ef.configMapRef ?? ef.secretRef; if (r) kv("Environment Variables from", "", 4), L.push(`      ${r.name}  ${ef.configMapRef ? "ConfigMap" : "Secret"}  Optional: ${!!r.optional}`); }
        const from = (v) => {
          const vf = v.valueFrom ?? {};
          if (vf.secretKeyRef) return `<set to the key '${vf.secretKeyRef.key}' in secret '${vf.secretKeyRef.name}'>  Optional: ${!!vf.secretKeyRef.optional}`;
          if (vf.configMapKeyRef) return `<set to the key '${vf.configMapKeyRef.key}' of config map '${vf.configMapKeyRef.name}'>  Optional: ${!!vf.configMapKeyRef.optional}`;
          if (vf.fieldRef) return ` (v1:${vf.fieldRef.fieldPath})`;
          return "<set>";
        };
        if (env.length) { L.push("    Environment:"); for (const v of env) L.push(`      ${v.name}:  ${"value" in v ? v.value : from(v)}`); }
        const mounts = c.volumeMounts ?? [];
        L.push(`    Mounts:${mounts.length ? "" : "            <none>"}`);
        for (const m of mounts) L.push(`      ${m.mountPath} from ${m.name} (${m.readOnly ? "ro" : "rw"}${m.subPath ? `,path="${m.subPath}"` : ""})`);
      }
      L.push("Conditions:", "  Type              Status");
      for (const c of x.status.conditions ?? []) L.push(`  ${c.type.padEnd(18)}${c.status}`);
      // QoS: Guaranteed (limits = requests for every container), BestEffort (none), else Burstable.
      const cs = x.spec.containers, has = (c, k) => Object.keys(c.resources?.[k] ?? {}).length;
      kv("QoS Class", cs.every((c) => !has(c, "requests") && !has(c, "limits")) ? "BestEffort" : cs.every((c) => ["cpu", "memory"].every((r) => c.resources?.limits?.[r] && (c.resources?.requests?.[r] ?? c.resources.limits[r]) === c.resources.limits[r])) ? "Guaranteed" : "Burstable");
      const tol = x.spec.tolerations ?? [];
      tol.forEach((t, i) => kv(i ? "" : "Tolerations", `${t.key ?? ""}${t.operator === "Exists" ? "" : "=" + (t.value ?? "")}${t.effect ? ":" + t.effect : ""}${t.operator === "Exists" && t.key ? " op=Exists" : ""}${t.tolerationSeconds != null ? ` for ${t.tolerationSeconds}s` : ""}`));
      const vols = x.spec.volumes ?? [];
      L.push(`Volumes:${vols.length ? "" : "            <none>"}`);
      for (const v of vols) {
        L.push(`  ${v.name}:`);
        if (v.configMap) { kv("Type", "ConfigMap (a volume populated by a ConfigMap)", 4); kv("Name", v.configMap.name, 4); kv("Optional", String(!!v.configMap.optional), 4); }
        else if (v.secret) { kv("Type", "Secret (a volume populated by a Secret)", 4); kv("SecretName", v.secret.secretName, 4); kv("Optional", String(!!v.secret.optional), 4); }
        else if (v.persistentVolumeClaim) { kv("Type", "PersistentVolumeClaim (a reference to a PersistentVolumeClaim in the same namespace)", 4); kv("ClaimName", v.persistentVolumeClaim.claimName, 4); kv("ReadOnly", String(!!v.persistentVolumeClaim.readOnly), 4); }
        else if (v.emptyDir) { kv("Type", "EmptyDir (a temporary directory that shares a pod's lifetime)", 4); }
      }
    } else if (x.kind === "Deployment") {
      kv("CreationTimestamp", new Date(x.metadata.creationTimestamp).toUTCString());
      labels("Labels", x.metadata.labels);
      labels("Annotations", x.metadata.annotations);
      kv("Selector", sel(x.spec.selector.matchLabels));
      kv("Replicas", `${x.spec.replicas} desired | ${x.status.updatedReplicas ?? 0} updated | ${x.status.replicas ?? 0} total | ${x.status.availableReplicas ?? 0} available | ${x.status.unavailableReplicas ?? 0} unavailable`);
      kv("StrategyType", x.spec.strategy.type);
      if (x.spec.strategy.rollingUpdate) kv("RollingUpdateStrategy", `${x.spec.strategy.rollingUpdate.maxUnavailable ?? "25%"} max unavailable, ${x.spec.strategy.rollingUpdate.maxSurge ?? "25%"} max surge`);
      L.push("Pod Template:");
      labels("  Labels", x.spec.template.metadata?.labels);
      for (const c of x.spec.template.spec.containers) { L.push(`   ${c.name}:`); kv("Image", c.image, 4); kv("Port", (c.ports ?? []).map((p) => `${p.containerPort}/TCP`).join(", ") || "<none>", 4); }
      L.push("Conditions:", "  Type           Status  Reason", "  ----           ------  ------");
      for (const c of x.status.conditions ?? []) L.push(`  ${c.type.padEnd(15)}${c.status.padEnd(8)}${c.reason}`);
      const rss = cluster.list("ReplicaSet", x.metadata.namespace).filter((r) => r.metadata.ownerReferences?.[0]?.uid === x.metadata.uid);
      const h = cluster.templateHash(x.spec.template);
      kv("OldReplicaSets", rss.filter((r) => !r.metadata.name.endsWith(h) && r.spec.replicas > 0).map((r) => `${r.metadata.name} (${r.status.replicas ?? 0}/${r.spec.replicas} replicas created)`).join(", ") || "<none>");
      kv("NewReplicaSet", rss.filter((r) => r.metadata.name.endsWith(h)).map((r) => `${r.metadata.name} (${r.status.replicas ?? 0}/${r.spec.replicas} replicas created)`).join(", ") || "<none>");
    } else if (x.kind === "Service") {
      labels("Labels", x.metadata.labels);
      kv("Selector", sel(x.spec.selector) || "<none>");
      kv("Type", x.spec.type);
      kv("IP", x.spec.clusterIP);
      if (x.status?.loadBalancer?.ingress) kv("LoadBalancer Ingress", x.status.loadBalancer.ingress[0].ip);
      for (const p of x.spec.ports) {
        kv("Port", `${p.name ?? "<unset>"}  ${p.port}/${p.protocol}`);
        kv("TargetPort", `${p.targetPort}/${p.protocol}`);
        if (p.nodePort) kv("NodePort", `${p.name ?? "<unset>"}  ${p.nodePort}/${p.protocol}`);
      }
      const ep = cluster.get("Endpoints", x.metadata.namespace, x.metadata.name);
      kv("Endpoints", (ep?.subsets ?? []).flatMap((s) => (s.addresses ?? []).flatMap((a) => s.ports.map((p) => `${a.ip}:${p.port}`))).join(",") || "<none>");
      kv("DNS name", `${x.metadata.name}.${x.metadata.namespace}.svc.cluster.local`);
    } else if (x.kind === "ConfigMap" || x.kind === "Secret") {
      labels("Labels", x.metadata.labels);
      labels("Annotations", x.metadata.annotations);
      if (x.kind === "Secret") { L.push("", `Type:  ${x.type}`, "", "Data", "===="); for (const [k, v] of Object.entries(x.data ?? {})) L.push(`${k}:  ${fromB64(v).length} bytes`); L.push(""); }
      else { L.push("", "Data", "===="); for (const [k, v] of Object.entries(x.data ?? {})) L.push(`${k}:`, "----", String(v).replace(/\n$/, ""), ""); L.push("", "BinaryData", "====", ""); }
    } else if (x.kind === "PersistentVolumeClaim") {
      kv("StorageClass", x.spec.storageClassName ?? "");
      kv("Status", x.metadata.deletionTimestamp ? "Terminating (lasts until the pods using it are gone)" : x.status.phase);
      kv("Volume", x.spec.volumeName ?? "");
      labels("Labels", x.metadata.labels);
      kv("Finalizers", "[kubernetes.io/pvc-protection]");
      kv("Capacity", x.status.capacity?.storage ?? "");
      kv("Access Modes", modes(x.status.accessModes));
      kv("VolumeMode", x.spec.volumeMode);
      const used = x.spec.volumeName && cluster.volumeUsage(x.spec.volumeName);
      if (used) kv("Data", `${used.files} file${used.files === 1 ? "" : "s"}, ${used.bytes} bytes (in the page; lost on reload)`);
      const users = cluster.list("Pod", x.metadata.namespace).filter((p) => (p.spec.volumes ?? []).some((v) => v.persistentVolumeClaim?.claimName === x.metadata.name));
      kv("Used By", users.map((p) => p.metadata.name).join(", ") || "<none>");
    } else if (x.kind === "Node") {
      const ready = x.status.conditions.find((c) => c.type === "Ready");
      kv("Roles", "node-role.kubernetes.io/control-plane" in (x.metadata.labels ?? {}) ? "control-plane" : "<none>");
      labels("Labels", x.metadata.labels);
      kv("CreationTimestamp", new Date(x.metadata.creationTimestamp).toUTCString());
      const ts = x.spec.taints ?? [];
      if (!ts.length) kv("Taints", "<none>"); else ts.forEach((tn, i) => kv(i ? "" : "Taints", `${tn.key}${tn.value ? "=" + tn.value : ""}:${tn.effect}`));
      kv("Unschedulable", String(!!x.spec.unschedulable));
      L.push("Conditions:", "  Type    Status   LastTransitionTime                Reason              Message", "  ----    ------   ------------------                ------              -------");
      L.push(`  Ready   ${ready.status.padEnd(9)}${(ready.lastTransitionTime ? new Date(ready.lastTransitionTime).toUTCString() : new Date(x.metadata.creationTimestamp).toUTCString()).padEnd(34)}${ready.reason.padEnd(20)}${ready.message}`);
      L.push("Addresses:"); for (const a of x.status.addresses) kv(a.type, a.address, 2);
      L.push("Capacity:"); for (const [k, v] of Object.entries(x.status.capacity)) kv(k, v, 2);
      L.push("System Info:"); kv("Kubelet Version", x.status.nodeInfo.kubeletVersion, 2); kv("Container Runtime Version", x.status.nodeInfo.containerRuntimeVersion, 2);
      if (cluster.isDown?.(x.metadata.name)) L.push(`Lab:               the node's core is stopped (docker start ${x.metadata.name} brings it back)`);
      L.push("Allocatable:"); for (const [k, v] of Object.entries(x.status.allocatable ?? x.status.capacity)) kv(k, v, 2);
      const pods = cluster.list("Pod").filter((p) => p.spec.nodeName === x.metadata.name);
      const running = pods.filter((p) => !p.metadata.deletionTimestamp && !["Succeeded", "Failed"].includes(p.status.phase));
      const req = running.map((p) => podRequests(p.spec)).reduce((a, b) => ({ cpu: a.cpu + b.cpu, mem: a.mem + b.mem }), { cpu: 0, mem: 0 });
      const alloc = x.status.allocatable ?? x.status.capacity;
      const mib = (b) => (b % (1 << 30) === 0 && b ? `${b / (1 << 30)}Gi` : `${Math.round(b / (1 << 20))}Mi`);
      L.push("Allocated resources:", "  (Total requests of the pods on this node; the scheduler places a pod only where its requests fit.)", "  Resource           Requests", "  --------           --------");
      L.push(`  cpu                ${req.cpu}m (${Math.round((100 * req.cpu) / cpuMilli(alloc.cpu))}%)`);
      L.push(`  memory             ${mib(req.mem)} (${Math.round((100 * req.mem) / quantity(alloc.memory))}%)`);
      L.push(`Non-terminated Pods:          (${pods.filter((p) => !p.metadata.deletionTimestamp).length} in total)`);
      if (pods.length) L.push(table([["  Namespace", "Name", "Status", "Age"], ["  ---------", "----", "------", "---"], ...pods.map((p) => ["  " + p.metadata.namespace, p.metadata.name, podPhase(p), age(p.metadata.creationTimestamp, t)])]).trimEnd());
    } else if (x.kind === "Job") {
      kv("Selector", sel(x.spec.selector?.matchLabels));
      labels("Labels", x.metadata.labels);
      kv("Controlled By", x.metadata.ownerReferences?.[0] ? `${x.metadata.ownerReferences[0].kind}/${x.metadata.ownerReferences[0].name}` : "<none>");
      kv("Parallelism", x.spec.parallelism); kv("Completions", x.spec.completions); kv("Backoff Limit", x.spec.backoffLimit);
      kv("Start Time", x.status?.startTime ? new Date(x.status.startTime).toUTCString() : "<none>");
      if (x.status?.completionTime) kv("Completed At", new Date(x.status.completionTime).toUTCString());
      kv("Pods Statuses", `${x.status?.active ?? 0} Active (${x.status?.ready ?? 0} Ready) / ${x.status?.succeeded ?? 0} Succeeded / ${x.status?.failed ?? 0} Failed`);
      L.push("Pod Template:"); for (const c of x.spec.template.spec.containers) { L.push(`   ${c.name}:`); kv("Image", c.image, 4); if (c.command) kv("Command", JSON.stringify(c.command), 4); }
      kv("Restart Policy", x.spec.template.spec.restartPolicy);
    } else if (x.kind === "DaemonSet") {
      kv("Selector", sel(x.spec.selector.matchLabels));
      kv("Node-Selector", sel(x.spec.template.spec.nodeSelector) || "<none>");
      labels("Labels", x.metadata.labels);
      kv("Desired Number of Nodes Scheduled", x.status?.desiredNumberScheduled ?? 0);
      kv("Current Number of Nodes Scheduled", x.status?.currentNumberScheduled ?? 0);
      kv("Number of Nodes Scheduled with Up-to-date Pods", x.status?.updatedNumberScheduled ?? 0);
      kv("Number of Nodes Scheduled with Available Pods", x.status?.numberAvailable ?? 0);
      kv("Number of Nodes Misscheduled", x.status?.numberMisscheduled ?? 0);
      const tol = x.spec.template.spec.tolerations ?? [];
      tol.forEach((t, i) => kv(i ? "" : "Tolerations", `${t.key ?? "<all>"}${t.operator === "Exists" ? "" : "=" + (t.value ?? "")}${t.effect ? ":" + t.effect : ""}`));
      L.push("Pod Template:"); for (const c of x.spec.template.spec.containers) { L.push(`   ${c.name}:`); kv("Image", c.image, 4); }
    } else if (x.kind === "PodDisruptionBudget") {
      if ("minAvailable" in x.spec) kv("Min available", x.spec.minAvailable); else kv("Max unavailable", x.spec.maxUnavailable);
      kv("Selector", sel(x.spec.selector.matchLabels));
      L.push("Status:");
      for (const [k, v] of [["Allowed disruptions", x.status?.disruptionsAllowed], ["Current", x.status?.currentHealthy], ["Desired", x.status?.desiredHealthy], ["Total", x.status?.expectedPods]]) L.push(`    ${(k + ":").padEnd(22)}${v ?? 0}`);
    } else if (x.kind === "PersistentVolume") {
      labels("Labels", x.metadata.labels);
      labels("Annotations", x.metadata.annotations);
      kv("Finalizers", "[kubernetes.io/pv-protection]");
      kv("StorageClass", x.spec.storageClassName ?? "");
      kv("Status", x.status.phase);
      kv("Claim", x.spec.claimRef ? `${x.spec.claimRef.namespace}/${x.spec.claimRef.name}` : "");
      kv("Reclaim Policy", x.spec.persistentVolumeReclaimPolicy);
      kv("Access Modes", modes(x.spec.accessModes));
      kv("VolumeMode", x.spec.volumeMode);
      kv("Capacity", x.spec.capacity.storage);
      const used = cluster.volumeUsage(x.metadata.name);
      if (used) kv("Data", `${used.files} file${used.files === 1 ? "" : "s"}, ${used.bytes} bytes (in the page; lost on reload)`);
    } else {
      labels("Labels", x.metadata.labels);
      labels("Annotations", x.metadata.annotations);
      kv("API Version", x.apiVersion);
      kv("Kind", x.kind);
      const body = { ...(x.spec && Object.keys(x.spec).length ? { Spec: x.spec } : {}), ...(x.status && Object.keys(x.status).length ? { Status: x.status } : {}), ...(x.data ? { Data: x.data } : {}) };
      L.push(dump(body, { lineWidth: -1 }).trimEnd());
    }
    const evs = cluster.list("Event", x.metadata.namespace ?? "default").filter((v) => v.involvedObject.uid === x.metadata.uid).sort((a, b) => a.lastTimestamp.localeCompare(b.lastTimestamp));
    if (!evs.length) L.push("Events:            <none>");
    else { L.push("Events:"); L.push(table([["  Type", "Reason", "Age", "From", "Message"], ["  ----", "------", "----", "----", "-------"], ...evs.map((v) => ["  " + v.type, v.reason, v.count > 1 ? `${age(v.lastTimestamp, t)} (x${v.count} over ${age(v.firstTimestamp, t)})` : age(v.lastTimestamp, t), v.source.component, v.message])]).trimEnd()); }
    return L.join("\n");
  }

  async function waitRollout(d, timeoutMs) {
    const end = now() + timeoutMs;
    const lines = [];
    let last = "";
    for (;;) {
      await cluster.settle(Math.max(100, Math.min(2000, end - now())));
      const x = cluster.get("Deployment", d.metadata.namespace, d.metadata.name);
      if (!x) return { lines, ok: false };
      const s = x.status, want = x.spec.replicas;
      let msg = null;
      if ((s.updatedReplicas ?? 0) < want) msg = `Waiting for deployment "${x.metadata.name}" rollout to finish: ${s.updatedReplicas ?? 0} out of ${want} new replicas have been updated...`;
      else if ((s.replicas ?? 0) > (s.updatedReplicas ?? 0)) msg = `Waiting for deployment "${x.metadata.name}" rollout to finish: ${(s.replicas ?? 0) - (s.updatedReplicas ?? 0)} old replicas are pending termination...`;
      else if ((s.availableReplicas ?? 0) < want) msg = `Waiting for deployment "${x.metadata.name}" rollout to finish: ${s.availableReplicas ?? 0} of ${want} updated replicas are available...`;
      if (!msg) { lines.push(`deployment "${x.metadata.name}" successfully rolled out`); return { lines, ok: true }; }
      if (msg !== last) { lines.push(msg); last = msg; }
      if (now() > end) return { lines: [...lines, `error: timed out waiting for the condition`], ok: false };
      await new Promise((r) => setTimeout(r, 150));
    }
  }

  function podsFor(target, ns) {
    const [k, n] = target.includes("/") ? target.split("/") : ["pod", target];
    const kind = kindOf(k);
    if (kind === "Pod") { const p = cluster.get("Pod", ns, n); return p ? [p] : []; }
    const x = kind && cluster.get(kind, ns, n);
    if (!x) return null;
    const s = x.spec.selector?.matchLabels ?? x.spec.selector;
    return cluster.list("Pod", ns).filter((p) => matches(s, p.metadata.labels) && !p.metadata.deletionTimestamp).sort((a, b) => a.metadata.name.localeCompare(b.metadata.name));
  }

  const MAIN = {
    async get(a, f) { await get(a, f); },
    describe(a, f) { describe(a, f); },
    async apply(a, f, stdin) {
      const docs = await readManifests(f, stdin);
      for (const [, d] of docs) {
        if (f.n || f.namespace) Object.defineProperty(d, "__nsFlag", { value: true, enumerable: false });
        const r = cluster.apply(d, { namespace: nsOf(f) });
        if (r.error) e(`Error from server: ${r.error}`); else o(`${ref(r.obj)} ${r.action}${f["dry-run"] ? " (dry run)" : ""}\n`);
      }
    },
    async create(a, f, stdin, dash) {
      if (f.f || f.filename) {
        for (const [, d] of await readManifests(f, stdin)) { const r = cluster.apply(d, { namespace: nsOf(f), mode: "create" }); if (r.error) e(`Error from server (AlreadyExists): ${r.error}`); else o(`${ref(r.obj)} created\n`); }
        return;
      }
      const [what, name] = a;
      const k = kindOf(what ?? "");
      if (k === "Namespace") return result(cluster.apply({ apiVersion: "v1", kind: "Namespace", metadata: { name } }, { mode: "create" }));
      if (k === "Deployment") {
        if (!f.image) throw new Error("error: required flag(s) \"image\" not set");
        const c = { name: String(f.image).split("/").pop().split(":")[0].replace(/[^a-z0-9-]/g, "-"), image: f.image, ...(f.port ? { ports: [{ containerPort: +f.port }] } : {}), ...(dash ? { command: dash } : {}) };
        return result(cluster.apply({ apiVersion: "apps/v1", kind: "Deployment", metadata: { name, labels: { app: name } }, spec: { replicas: +(f.replicas ?? 1), selector: { matchLabels: { app: name } }, template: { metadata: { labels: { app: name } }, spec: { containers: [c] } } } }, { namespace: nsOf(f), mode: "create" }));
      }
      if (k === "ConfigMap" || k === "Secret") {
        let nm = name;
        if (k === "Secret") {
          if (a[1] !== "generic") throw new Error(`error: the lab's "kubectl create secret" makes generic secrets: kubectl create secret generic NAME --from-literal=KEY=VALUE [--from-file=[KEY=]PATH]`);
          nm = a[2];
        }
        if (!nm) throw new Error(`error: exactly one NAME is required`);
        const data = {};
        for (const l of [].concat(f["from-literal"] ?? [])) { const i = l.indexOf("="); if (i < 1) throw new Error(`error: invalid literal source ${l}, expected key=value`); data[l.slice(0, i)] = enc.encode(l.slice(i + 1)); }
        for (const src of [].concat(f["from-file"] ?? [])) {
          const i = src.indexOf("=");
          const [key, path] = i > 0 ? [src.slice(0, i), src.slice(i + 1)] : [String(src).split("/").pop(), src];
          const entries = await io.list(path);
          const files = entries === null ? [[key, path]] : entries.filter((x) => !x.dir && !x.path.slice(path.replace(/\/$/, "").length + 1).includes("/")).map((x) => [x.path.split("/").pop(), x.path]);
          for (const [kk, pth] of files) { const d = await io.read(pth); if (d == null) throw new Error(`error: error reading ${pth}: no such file or directory`); data[kk] = d; }
        }
        for (const src of [].concat(f["from-env-file"] ?? [])) {
          const d = await io.read(src);
          if (d == null) throw new Error(`error: error reading ${src}: no such file or directory`);
          for (const l of dec.decode(d).split("\n")) { const t = l.trim(); if (!t || t.startsWith("#")) continue; const i = t.indexOf("="); if (i > 0) data[t.slice(0, i)] = enc.encode(t.slice(i + 1)); }
        }
        for (const kk of Object.keys(data)) if (!/^[-._a-zA-Z0-9]+$/.test(kk)) throw new Error(`error: "${kk}" is not a valid key name for a ${k}: a valid key must consist of alphanumeric characters, '-', '_' or '.'`);
        const body = k === "Secret"
          ? { apiVersion: "v1", kind: "Secret", metadata: { name: nm }, type: f.type ?? "Opaque", data: Object.fromEntries(Object.entries(data).map(([kk, v]) => [kk, toB64(v)])) }
          : { apiVersion: "v1", kind: "ConfigMap", metadata: { name: nm }, data: Object.fromEntries(Object.entries(data).map(([kk, v]) => [kk, dec.decode(v)])) };
        if (f["dry-run"]) { o((f.o ?? f.output) === "yaml" ? dump(body, { lineWidth: -1 }) : `${ref(body)} created (dry run)\n`); return; }
        return result(cluster.apply(body, { namespace: nsOf(f), mode: "create" }));
      }
      if (k === "Job" || k === "CronJob") {
        if (!name) throw new Error("error: exactly one NAME is required");
        let spec;
        if (k === "Job" && f.from) {
          const [fk, fn] = String(f.from).split("/");
          const cj = kindOf(fk) === "CronJob" && cluster.get("CronJob", nsOf(f), fn);
          if (!cj) throw new Error(`error: from must be an existing cronjob: cronjobs.batch "${fn}" not found`);
          const r = cluster.apply({ apiVersion: "batch/v1", kind: "Job", metadata: { name, labels: cj.spec.jobTemplate.metadata?.labels, annotations: { "cronjob.kubernetes.io/instantiate": "manual" } }, spec: structuredClone(cj.spec.jobTemplate.spec) }, { namespace: nsOf(f), mode: "create" });
          if (r.obj) { r.obj.metadata.ownerReferences = [{ apiVersion: "batch/v1", kind: "CronJob", name: cj.metadata.name, uid: cj.metadata.uid, controller: true }]; cluster.save(r.obj); }
          return result(r);
        }
        if (!f.image) throw new Error("error: required flag(s) \"image\" not set");
        const pod = { spec: { containers: [{ name, image: f.image, ...(dash ? { command: dash } : {}) }], restartPolicy: f.restart ?? (k === "Job" ? "Never" : "OnFailure") } };
        if (k === "Job") spec = { template: pod };
        else { if (!f.schedule) throw new Error("error: required flag(s) \"schedule\" not set"); spec = { schedule: f.schedule, jobTemplate: { metadata: { name }, spec: { template: pod } } }; }
        return result(cluster.apply({ apiVersion: "batch/v1", kind: k, metadata: { name }, spec }, { namespace: nsOf(f), mode: "create" }));
      }
      throw new Error(`error: the lab's "kubectl create" makes namespace, deployment, job, cronjob, configmap and secret generic (or use -f FILE)`);
    },
    run(a, f, stdin, dash) {
      const name = a[0];
      if (!name || !f.image) throw new Error("error: NAME and --image are required: kubectl run NAME --image=IMAGE [--port=PORT] [-- ARGS...]");
      const env = [].concat(f.env ?? []).map((x) => { const i = x.indexOf("="); return { name: x.slice(0, i), value: x.slice(i + 1) }; });
      const labels = f.labels ? Object.fromEntries(String(f.labels).split(",").map((x) => x.split("="))) : { run: name };
      const c = { name, image: f.image, ...(f.port ? { ports: [{ containerPort: +f.port }] } : {}), ...(env.length ? { env } : {}), ...(dash ? (f.command ? { command: dash } : { args: dash }) : {}) };
      result(cluster.apply({ apiVersion: "v1", kind: "Pod", metadata: { name, labels }, spec: { containers: [c], restartPolicy: f.restart ?? "Always" } }, { namespace: nsOf(f), mode: "create" }));
    },
    expose(a, f) {
      const [t] = targets(a);
      const x = cluster.get(t.kind, nsOf(f), t.name);
      if (!x) throw new Error(`Error from server (NotFound): ${resourceName(t.kind)} "${t.name}" not found`);
      const selector = x.kind === "Pod" ? x.metadata.labels : x.spec.selector?.matchLabels ?? x.spec.selector;
      const cport = (x.kind === "Pod" ? x.spec : x.spec.template?.spec)?.containers?.[0]?.ports?.[0]?.containerPort;
      const port = +(f.port ?? cport ?? 0);
      if (!port) throw new Error("error: couldn't find port via --port flag or introspection");
      result(cluster.apply({ apiVersion: "v1", kind: "Service", metadata: { name: f.name ?? t.name, labels: x.metadata.labels }, spec: { type: f.type ?? "ClusterIP", selector, ports: [{ port, targetPort: +(f["target-port"] ?? cport ?? port), protocol: "TCP" }] } }, { namespace: nsOf(f), mode: "create" }), "exposed");
    },
    delete(a, f, stdin) {
      return (async () => {
        if (f.f || f.filename) {
          for (const [, d] of await readManifests(f, stdin)) {
            const k = kindOf(d.kind);
            const r = k ? cluster.del(k, d.metadata?.namespace ?? nsOf(f), d.metadata?.name) : { error: `unknown kind ${d.kind}` };
            if (r.error) e(`Error from server (NotFound): ${r.error}`); else o(`${ref(r.obj)} deleted\n`);
          }
          return;
        }
        const ts = targets(a);
        const ns = nsOf(f);
        for (const t of ts) {
          const xs = t.name ? [{ kind: t.kind, name: t.name }] : (f.all || f.l || f.selector) ? cluster.list(t.kind, KINDS[t.kind].cluster ? null : ns).filter(labelSel(f.l ?? f.selector)).map((x) => ({ kind: t.kind, name: x.metadata.name })) : (() => { throw new Error("error: resource(s) were provided, but no name was specified"); })();
          const force = !!f.force && x0Pod(t.kind);
          if (force) err.push("Warning: Immediate deletion does not wait for confirmation that the running resource has been terminated. The resource may continue to run on the cluster indefinitely.\n");
          for (const x of xs) { const r = cluster.del(x.kind, ns, x.name, { force }); if (r.error) e(`Error from server (NotFound): ${r.error}`); else o(`${ref(r.obj)} deleted\n`); }
          if (!xs.length) err.push(`No resources found\n`);
        }
        if (!f.wait || f.wait !== "false") await cluster.settle(5000);
      })();
    },
    scale(a, f) {
      const [t] = targets(a);
      const x = cluster.get(t.kind, nsOf(f), t.name);
      if (!x || !["Deployment", "ReplicaSet"].includes(t.kind)) throw new Error(`Error from server (NotFound): ${resourceName(t.kind)} "${t.name}" not found`);
      if (f.replicas === undefined) throw new Error("error: required flag(s) \"replicas\" not set");
      x.spec.replicas = +f.replicas; x.metadata.generation++; cluster.save(x);
      o(`${ref(x)} scaled\n`);
    },
    set(a, f) {
      if (a[0] !== "image") throw new Error("error: the lab's \"kubectl set\" does \"set image\"");
      const [t] = targets([a[1]]);
      const x = cluster.get(t.kind, nsOf(f), t.name);
      if (!x) throw new Error(`Error from server (NotFound): ${resourceName(t.kind)} "${t.name}" not found`);
      const spec = x.kind === "Pod" ? x.spec : x.spec.template.spec;
      for (const kv of a.slice(2)) {
        const [cn, img] = kv.split("=");
        const c = spec.containers.find((y) => y.name === cn || cn === "*");
        if (!c) throw new Error(`error: unable to find container named "${cn}"`);
        c.image = img;
      }
      x.metadata.generation++; cluster.save(x);
      o(`${ref(x)} image updated\n`);
    },
    async rollout(a, f) {
      const [sub, ...rest] = a;
      const [t] = targets(rest);
      const d = cluster.get(t.kind, nsOf(f), t.name);
      if (!d || t.kind !== "Deployment") throw new Error(`Error from server (NotFound): deployments.apps "${t.name}" not found`);
      if (sub === "status") {
        const ms = f.timeout ? parseFloat(f.timeout) * (String(f.timeout).endsWith("m") ? 60000 : 1000) : 120_000;
        const r = await waitRollout(d, ms);
        for (const l of r.lines) o(l + "\n");
        if (!r.ok) code = 1;
      } else if (sub === "restart") {
        d.spec.template.metadata = { ...d.spec.template.metadata, annotations: { ...d.spec.template.metadata?.annotations, "kubectl.kubernetes.io/restartedAt": new Date(now()).toISOString() } };
        d.metadata.generation++; cluster.save(d);
        o(`${ref(d)} restarted\n`);
      } else if (sub === "history" || sub === "undo") {
        const rss = cluster.list("ReplicaSet", d.metadata.namespace).filter((r) => r.metadata.ownerReferences?.[0]?.uid === d.metadata.uid).sort((x, y) => +x.metadata.annotations["deployment.kubernetes.io/revision"] - +y.metadata.annotations["deployment.kubernetes.io/revision"]);
        if (sub === "history") { o(`${ref(d)}\n` + table([["REVISION", "CHANGE-CAUSE"], ...rss.map((r) => [r.metadata.annotations["deployment.kubernetes.io/revision"], r.spec.template.spec.containers.map((c) => c.image).join(",")])])); return; }
        const curH = cluster.templateHash(d.spec.template);
        const cur = rss.findIndex((r) => r.metadata.labels["pod-template-hash"] === curH);
        const want = f["to-revision"] ? rss.find((r) => r.metadata.annotations["deployment.kubernetes.io/revision"] === String(f["to-revision"])) : rss[cur - 1] ?? rss.filter((_, i) => i !== cur).pop();
        if (!want) throw new Error(`error: no rollout history found for ${ref(d)}`);
        const tm = structuredClone(want.spec.template);
        delete tm.metadata.labels["pod-template-hash"];
        d.spec.template = tm; d.metadata.generation++; cluster.save(d);
        o(`${ref(d)} rolled back\n`);
      } else throw new Error(`error: the lab's "kubectl rollout" does status, restart, history, undo`);
    },
    logs(a, f) {
      const ns = nsOf(f);
      const pods = f.l || f.selector ? cluster.list("Pod", ns).filter(labelSel(f.l ?? f.selector)) : (podsFor(a[0] ?? "", ns) ?? []).slice(0, 1);
      if (!pods.length) throw new Error(`error: ${a[0] ? `pods "${a[0]}" not found` : "expected POD or -l"}`);
      for (const p of pods) {
        const name = f.c ?? f.container ?? a[1];
        if (!name && p.spec.containers.length > 1) e(`Defaulted container "${p.spec.containers[0].name}" out of: ${p.spec.containers.map((c) => c.name).join(", ")}`);
        let lines = cluster.logs(p, name ?? p.spec.containers[0].name);
        if (!lines) { e(`Error from server (BadRequest): container ${name ?? ""} in pod "${p.metadata.name}" is waiting to start: ContainerCreating`); continue; }
        if (f.tail !== undefined && +f.tail >= 0) lines = lines.slice(-(+f.tail) || lines.length);
        for (const [ts, l] of lines) o(`${pods.length > 1 || f.prefix ? `[pod/${p.metadata.name}/${p.spec.containers[0].name}] ` : ""}${f.timestamps ? ts + " " : ""}${l}\n`);
      }
      if (f.f === true || f.follow) err.push("(the lab's kubectl logs does not follow yet: run it again)\n");
    },
    async exec(a, f, stdin, dash) {
      const ns = nsOf(f);
      const pods = podsFor(a[0] ?? "", ns);
      if (!pods?.length) throw new Error(`Error from server (NotFound): pods "${a[0]}" not found`);
      if (!dash?.length) throw new Error("error: you must specify at least one command for the container (kubectl exec POD -- COMMAND)");
      const c = cluster.container(pods[0], f.c ?? f.container);
      if (!c?.ct || !c.state.running) throw new Error(`error: unable to upgrade connection: container not found ("${c?.spec.name ?? a[0]}")`);
      const r = await c.ct.exec(dash, stdin, { timeMs: 10_000 });
      out.push(dec.decode(r.stdout)); err.push(dec.decode(r.stderr));
      if (r.code) { err.push(`command terminated with exit code ${r.code}\n`); code = r.code; }
    },
    async wait(a, f) {
      const ns = nsOf(f);
      const cnd = String(f.for ?? "").replace(/^condition=/, "");
      if (!cnd) throw new Error("error: --for is required (for example --for=condition=Ready)");
      const ms = f.timeout ? parseFloat(f.timeout) * (String(f.timeout).endsWith("m") ? 60000 : 1000) : 30_000;
      const end = now() + ms;
      const ts = targets(a);
      for (;;) {
        await cluster.settle(Math.max(100, Math.min(1000, end - now())));
        const xs = ts.flatMap((t) => (t.name ? [cluster.get(t.kind, ns, t.name)].filter(Boolean) : cluster.list(t.kind, ns).filter(labelSel(f.l ?? f.selector))));
        const ok = xs.length && xs.every((x) => (cnd === "delete" ? false : x.status?.conditions?.some((c) => c.type.toLowerCase() === cnd.toLowerCase() && c.status === "True")));
        if (ok) { for (const x of xs) o(`${ref(x)} condition met\n`); return; }
        if (now() > end) throw new Error(`error: timed out waiting for the condition on ${ts.map((t) => resourceName(t.kind)).join(",")}`);
        await new Promise((r) => setTimeout(r, 200));
      }
    },
    label(a, f) {
      const [t] = targets(a.slice(0, a[0]?.includes("/") ? 1 : 2));
      const x = cluster.get(t.kind, nsOf(f), t.name);
      if (!x) throw new Error(`Error from server (NotFound): ${resourceName(t.kind)} "${t.name}" not found`);
      for (const kv of a.slice(a[0].includes("/") ? 1 : 2)) {
        if (kv.endsWith("-")) delete (x.metadata.labels ??= {})[kv.slice(0, -1)];
        else { const [k, v] = kv.split("="); if (x.metadata.labels?.[k] !== undefined && !f.overwrite) throw new Error(`error: '${k}' already has a value (${x.metadata.labels[k]}), and --overwrite is false`); (x.metadata.labels ??= {})[k] = v; }
      }
      cluster.save(x);
      o(`${ref(x)} labeled\n`);
    },
    cordon(a) { node(a[0], true); o(`node/${a[0]} cordoned\n`); },
    uncordon(a) { node(a[0], false); o(`node/${a[0]} uncordoned\n`); },
    // Cordon, then evict the node's pods through the Eviction API, which a
    // PodDisruptionBudget can refuse: a refused eviction is retried every 5 s
    // (as kubectl does) until the budget allows it or --timeout passes.
    async drain(a, f) {
      const n = a[0];
      if (!n) throw new Error("error: USAGE: kubectl drain NODE [--ignore-daemonsets] [--delete-emptydir-data] [--force] [--timeout=60s]");
      const x = cluster.get("Node", null, n);
      if (!x) throw new Error(`Error from server (NotFound): nodes "${n}" not found`);
      if (x.spec.unschedulable) o(`node/${n} already cordoned\n`); else { node(n, true); o(`node/${n} cordoned\n`); }
      const timeout = f.timeout ?? "60s", end = now() + dur(timeout);
      const id = (p) => `${p.metadata.namespace}/${p.metadata.name}`;
      const all = cluster.list("Pod").filter((p) => p.spec.nodeName === n && !p.metadata.deletionTimestamp);
      const daemons = all.filter((p) => p.metadata.ownerReferences?.[0]?.kind === "DaemonSet");
      const pods = all.filter((p) => !daemons.includes(p) && !["Succeeded", "Failed"].includes(p.status.phase));
      const bad = [];
      if (daemons.length && !f["ignore-daemonsets"]) bad.push(`cannot delete DaemonSet-managed Pods (use --ignore-daemonsets to ignore): ${daemons.map(id).join(", ")}`);
      const unmanaged = pods.filter((p) => !p.metadata.ownerReferences);
      const local = pods.filter((p) => (p.spec.volumes ?? []).some((v) => v.emptyDir));
      if (unmanaged.length && !f.force) bad.push(`cannot delete Pods that declare no controller (use --force to override): ${unmanaged.map(id).join(", ")}`);
      if (local.length && !f["delete-emptydir-data"]) bad.push(`cannot delete Pods with local storage (use --delete-emptydir-data to override): ${local.map(id).join(", ")}`);
      if (bad.length) { e(`error: unable to drain node "${n}" due to error: [${bad.join(", ")}], continuing command...\nThere are pending nodes to be drained:\n ${n}\n${bad.join("\n")}`); return; }
      if (daemons.length) err.push(`Warning: ignoring DaemonSet-managed Pods: ${daemons.map(id).join(", ")}\n`);
      if (unmanaged.length) err.push(`Warning: deleting Pods that declare no controller: ${unmanaged.map(id).join(", ")}\n`);
      if (local.length) err.push(`Warning: deleting Pods with local storage (emptyDir; its data goes with the pod): ${local.map(id).join(", ")}\n`);
      const left = new Set(pods), evicted = [];
      while (left.size) {
        for (const p of [...left]) {
          o(`evicting pod ${id(p)}\n`);
          const r = cluster.evict(p.metadata.namespace, p.metadata.name);
          if (r.budget) err.push(`error when evicting pods/"${p.metadata.name}" -n "${p.metadata.namespace}" (will retry after 5s): ${r.error}\n`);
          else { left.delete(p); if (!r.error) evicted.push(p); }
        }
        if (!left.size) break;
        if (now() + 5000 > end) { e(`error: unable to drain node "${n}" due to error: error when evicting pods/"${[...left][0].metadata.name}" -n "${[...left][0].metadata.namespace}": global timeout reached: ${timeout}, continuing command...\nThere are pending nodes to be drained:\n ${n}`); return; }
        await new Promise((r) => setTimeout(r, 5000));
      }
      // Wait for the evicted pods to be gone.
      for (const p of evicted) {
        while (cluster.get("Pod", p.metadata.namespace, p.metadata.name)?.metadata.uid === p.metadata.uid && now() < end) await new Promise((r) => setTimeout(r, 200));
        if (cluster.get("Pod", p.metadata.namespace, p.metadata.name)?.metadata.uid === p.metadata.uid) { e(`error: unable to drain node "${n}": pod ${id(p)} is still terminating (is its node down?): global timeout reached: ${timeout}`); return; }
        o(`pod/${p.metadata.name} evicted\n`);
      }
      o(`node/${n} drained\n`);
    },
    // kubectl taint nodes NAME KEY[=VALUE]:EFFECT[-]
    taint(a) {
      const [k, n, ...specs] = a;
      if (kindOf(k ?? "") !== "Node" || !n || !specs.length) throw new Error("error: USAGE: kubectl taint nodes NODE KEY[=VALUE]:EFFECT (a trailing - removes it)");
      const x = cluster.get("Node", null, n);
      if (!x) throw new Error(`Error from server (NotFound): nodes "${n}" not found`);
      let ts = [...(x.spec.taints ?? [])];
      for (const t of specs) {
        const m = /^([\w./-]+)(?:=([\w.-]*))?(?::(NoSchedule|PreferNoSchedule|NoExecute))?(-)?$/.exec(t);
        if (!m || (!m[3] && !m[4])) throw new Error(`error: invalid taint spec: ${t} (KEY[=VALUE]:NoSchedule|PreferNoSchedule|NoExecute)`);
        const [, key, value, effect, rm] = m;
        if (rm) {
          const before = ts.length;
          ts = ts.filter((x) => !(x.key === key && (!effect || x.effect === effect)));
          if (ts.length === before) throw new Error(`error: taint "${key}${effect ? ":" + effect : ""}" not found`);
        } else {
          if (ts.some((x) => x.key === key && x.effect === effect)) throw new Error(`error: node ${n} already has ${key} taint(s) with same effect(s) and --overwrite is false`);
          ts.push({ key, ...(value ? { value } : {}), effect, ...(effect === "NoExecute" ? { timeAdded: new Date(now()).toISOString().replace(/\.\d+Z$/, "Z") } : {}) });
        }
      }
      if (ts.length) x.spec.taints = ts; else delete x.spec.taints;
      cluster.save(x);
      o(`node/${n} ${specs.every((t) => t.endsWith("-")) ? "untainted" : "tainted"}\n`);
    },
    config(a, f) {
      const sub = a[0];
      if (sub === "current-context") o("kind-lab\n");
      else if (sub === "get-contexts") o(table([["CURRENT", "NAME", "CLUSTER", "AUTHINFO", "NAMESPACE"], ["*", "kind-lab", "kind-lab", "kind-lab", config.namespace]]));
      else if (sub === "set-context") {
        const ns = f.namespace ?? f.n;
        if (!ns) throw new Error("error: the lab's \"kubectl config set-context\" takes --current --namespace=NAME");
        config.namespace = ns;
        o(`Context "kind-lab" modified.\n`);
      } else if (sub === "view") o(dump({ apiVersion: "v1", kind: "Config", clusters: [{ name: "kind-lab", cluster: { server: "https://lab-control-plane:6443 (page JavaScript)" } }], contexts: [{ name: "kind-lab", context: { cluster: "kind-lab", user: "kind-lab", namespace: config.namespace } }], "current-context": "kind-lab", users: [{ name: "kind-lab", user: {} }] }));
      else throw new Error("error: the lab's \"kubectl config\" does current-context, get-contexts, set-context --current --namespace=NS, view");
    },
    version() { o("Client Version: v1.34.0-lab\nServer Version: v1.34.0-lab (page JavaScript; containers are wasm tasks on the verified core)\n"); },
    "cluster-info"() { o("Kubernetes control plane is running at https://lab-control-plane:6443 (page JavaScript)\nCoreDNS is running at kube-dns.kube-system (page JavaScript)\n\nNodes: " + WORKERS.join(", ") + ", each a core in its own Web Worker.\n"); },
    "api-resources"() {
      o(table([["NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND"], ...Object.entries(KINDS).map(([k, v]) => [v.plural, v.short.filter((s) => s !== k.toLowerCase()).join(","), v.api[0], v.cluster ? "false" : "true", k])]));
    },
  };
  const x0Pod = (k) => k === "Pod";
  const dur = (v) => { const m = /^(\d+)(ms|s|m|h)?$/.exec(String(v)); return m ? +m[1] * { ms: 1, s: 1000, m: 60_000, h: 3_600_000 }[m[2] ?? "s"] : 60_000; };
  function node(n, on) {
    const x = cluster.get("Node", null, n);
    if (!x) throw new Error(`Error from server (NotFound): nodes "${n}" not found`);
    if (on) x.spec.unschedulable = true; else delete x.spec.unschedulable;
    cluster.save(x);
  }
  function result(r, verb = "created") { if (r.error) e(`error: failed to create: ${r.error}`); else o(`${ref(r.obj)} ${verb}\n`); }

  const HELP = `kubectl controls the lab cluster (3 workers, each a verified core in a Web Worker).

Basic: create, expose, run, set image, get, describe, delete
Deploy: apply -f FILE|DIR|-, rollout status|restart|undo|history, scale, wait
Debug: logs [-f] [--tail N], exec POD -- CMD, label
Cluster: cordon, uncordon, drain [--delete-emptydir-data] [--force] [--timeout=60s], taint nodes N K=V:EFFECT[-], config set-context --current --namespace=NS, api-resources, version
Flags: -n NS, -A, -o wide|yaml|json|name|jsonpath=..., -l k=v, --show-labels
Config: create configmap|secret generic NAME --from-literal=K=V --from-file=[K=]PATH --from-env-file=F
Kinds: ${Object.values(KINDS).map((v) => v.plural).join(", ")}
`;

  return async function kubectl(args, stdin = new Uint8Array()) {
    out.length = 0; err.length = 0; code = 0;
    const { _, f, dash } = flags(args);
    const [cmd, ...rest] = _;
    try {
      if (!cmd || f.h || f.help) o(HELP);
      else if (!MAIN[cmd]) throw new Error(`error: unknown command "${cmd}" for "kubectl"\nRun 'kubectl --help' for usage.`);
      else await MAIN[cmd](rest, f, stdin, dash);
    } catch (x) { e(x.message.endsWith("\n") ? x.message.slice(0, -1) : x.message); }
    return { code, stdout: enc.encode(out.join("")), stderr: enc.encode(err.map((s) => (s.endsWith("\n") ? s : s + "\n")).join("")) };
  };
}
