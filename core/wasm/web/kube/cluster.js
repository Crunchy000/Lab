// The lab cluster's control plane: an object store with the Kubernetes API
// shapes (apiVersion, kind, metadata, spec, status), and the controllers
// that act on it: deployments, replica sets, the scheduler, endpoints,
// Gateway API, and a kubelet per worker node that runs pods' containers as
// tasks on that node's core. Page JavaScript, not verified, and much
// smaller than the real control plane (no etcd, no watches over HTTP, no
// admission). Containers are real: each process is a wasm task on a core.
//
// Two kinds of container. A container with a port (the pod's containerPort
// or the image's EXPOSE) is a server: the kubelet checks it once at start
// (an HTTP GET of the readiness probe's path, or "/"), and then every
// request to it runs its command as one task, CGI style (runtime.js). A
// container without a port is a process: its command runs as one long task
// (a service task, no time limit), and its output reaches `kubectl logs`
// when it ends (tasks get their output at exit for now).
import { makeContainer, cgiRequest } from "./runtime.js";

const enc = new TextEncoder(), dec = new TextDecoder();

export const KINDS = {
  Namespace: { plural: "namespaces", short: ["ns", "namespace"], cluster: true, api: ["v1"] },
  Node: { plural: "nodes", short: ["no", "node"], cluster: true, api: ["v1"] },
  Pod: { plural: "pods", short: ["po", "pod"], api: ["v1"] },
  Service: { plural: "services", short: ["svc", "service"], api: ["v1"] },
  Endpoints: { plural: "endpoints", short: ["ep"], api: ["v1"] },
  ConfigMap: { plural: "configmaps", short: ["cm", "configmap"], api: ["v1"] },
  Secret: { plural: "secrets", short: ["secret"], api: ["v1"] },
  PersistentVolumeClaim: { plural: "persistentvolumeclaims", short: ["pvc", "persistentvolumeclaim"], api: ["v1"] },
  PersistentVolume: { plural: "persistentvolumes", short: ["pv", "persistentvolume"], cluster: true, api: ["v1"] },
  StorageClass: { plural: "storageclasses", short: ["sc", "storageclass"], cluster: true, api: ["storage.k8s.io/v1"] },
  Event: { plural: "events", short: ["ev", "event"], api: ["v1"] },
  PodDisruptionBudget: { plural: "poddisruptionbudgets", short: ["pdb", "poddisruptionbudget"], api: ["policy/v1"] },
  Deployment: { plural: "deployments", short: ["deploy", "deployment"], api: ["apps/v1"] },
  ReplicaSet: { plural: "replicasets", short: ["rs", "replicaset"], api: ["apps/v1"] },
  DaemonSet: { plural: "daemonsets", short: ["ds", "daemonset"], api: ["apps/v1"] },
  Job: { plural: "jobs", short: ["job"], api: ["batch/v1"] },
  CronJob: { plural: "cronjobs", short: ["cj", "cronjob"], api: ["batch/v1"] },
  GatewayClass: { plural: "gatewayclasses", short: ["gc", "gatewayclass"], cluster: true, api: ["gateway.networking.k8s.io/v1", "gateway.networking.k8s.io/v1beta1"] },
  Gateway: { plural: "gateways", short: ["gtw", "gateway"], api: ["gateway.networking.k8s.io/v1", "gateway.networking.k8s.io/v1beta1"] },
  HTTPRoute: { plural: "httproutes", short: ["httproute"], api: ["gateway.networking.k8s.io/v1", "gateway.networking.k8s.io/v1beta1"] },
};
const GROUP = (k) => { const a = KINDS[k].api[0]; return a.includes("/") ? a.split("/")[0] : ""; };
export const resourceName = (kind) => KINDS[kind].plural + (GROUP(kind) ? "." + GROUP(kind) : "");
export function kindOf(word) {
  const w = String(word).toLowerCase().replace(/\.(apps|batch|policy|gateway\.networking\.k8s\.io|storage\.k8s\.io)$/, "");
  for (const [k, v] of Object.entries(KINDS)) if (v.plural === w || v.short.includes(w) || k.toLowerCase() === w) return k;
  return null;
}

const DNS1123 = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const rand = (n) => { const a = "bcdfghjklmnpqrstvwxz2456789"; let s = ""; for (let i = 0; i < n; i++) s += a[Math.floor(Math.random() * a.length)]; return s; };
const uid = () => crypto.randomUUID();
function hash(s) { let h = 5381; for (let i = 0; i < s.length; i++) h = ((h * 33) ^ s.charCodeAt(i)) >>> 0; return h.toString(16).padStart(8, "0").slice(0, 10); }
export const matches = (sel, labels) => !!sel && Object.keys(sel).length > 0 && Object.entries(sel).every(([k, v]) => labels?.[k] === v);
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");

// Kinds that hold data, not a spec.
const DATA_KINDS = new Set(["ConfigMap", "Secret"]);
// "1Gi", "500Mi", "2G" -> bytes (NaN if not a quantity).
export function quantity(q) {
  const m = /^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|k|M|G|T)?$/.exec(String(q ?? "").trim());
  if (!m) return NaN;
  return +m[1] * ({ Ki: 2 ** 10, Mi: 2 ** 20, Gi: 2 ** 30, Ti: 2 ** 40, k: 1e3, M: 1e6, G: 1e9, T: 1e12 }[m[2]] ?? 1);
}
const b64ok = (v) => typeof v === "string" && /^[A-Za-z0-9+/]*={0,2}$/.test(v.replace(/\s+/g, "")) && v.replace(/\s+/g, "").length % 4 === 0;
export const fromB64 = (v) => Uint8Array.from(atob(String(v).replace(/\s+/g, "")), (c) => c.charCodeAt(0));
export const toB64 = (s) => { const b = typeof s === "string" ? enc.encode(s) : s; let t = ""; for (let i = 0; i < b.length; i += 0x8000) t += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(t); };
// The volumes of a pod's spec that name a claim.
const claimsOf = (p) => (p.spec.volumes ?? []).filter((v) => v.persistentVolumeClaim?.claimName).map((v) => v.persistentVolumeClaim.claimName);

export const WORKERS = ["lab-worker", "lab-worker2", "lab-worker3"];
// Node failure timings, shorter than a real cluster's so a lesson fits in a
// minute: a node that stops posting status is NotReady (Unknown) after
// NODE_GRACE_MS (node-monitor-grace-period, 40 s in Kubernetes); a pod
// tolerates node.kubernetes.io/unreachable for DEFAULT_TOLERATION_S before
// it is evicted (the DefaultTolerationSeconds admission plugin: 300 s); a
// ReadWriteOnce volume is force-detached from a lost node DETACH_MS after its
// pod was deleted (the attach/detach controller's maxWaitForUnmountDuration:
// 6 minutes).
export const NODE_GRACE_MS = 8000, DEFAULT_TOLERATION_S = 20, DETACH_MS = 15000;
const UNREACHABLE = "node.kubernetes.io/unreachable", NOT_READY = "node.kubernetes.io/not-ready", OUT_OF_SERVICE = "node.kubernetes.io/out-of-service";
// Does the pod tolerate the taint?
export function tolerates(p, taint) {
  return (p.spec.tolerations ?? []).some((t) => (t.operator === "Exists" ? !t.key || t.key === taint.key : t.key === taint.key && (t.value ?? "") === (taint.value ?? "")) && (!t.effect || t.effect === taint.effect));
}
const kindHasPods = (k) => ["Pod", "Deployment", "ReplicaSet", "DaemonSet", "Job", "CronJob"].includes(k);
// "50%" of n (rounded up) or a number.
// A pod template's spec, wherever the kind keeps it.
export const podSpecOf = (kind, o) => (kind === "Pod" ? o.spec : kind === "CronJob" ? o.spec?.jobTemplate?.spec?.template?.spec : ["Deployment", "ReplicaSet", "DaemonSet", "Job"].includes(kind) ? o.spec?.template?.spec : null);
// Resource quantities: cpu in millicores ("250m", "0.5", 1), memory in bytes.
export const cpuMilli = (v) => { if (v == null) return 0; const m = /^(\d+(?:\.\d+)?)(m)?$/.exec(String(v).trim()); return m ? (m[2] ? +m[1] : +m[1] * 1000) : NaN; };
// A pod's requests: the sum over its containers.
export function podRequests(spec) {
  let cpu = 0, mem = 0;
  for (const c of spec?.containers ?? []) { const r = c.resources?.requests ?? c.resources?.limits ?? {}; cpu += cpuMilli(r.cpu) || 0; mem += quantity(r.memory) || 0; }
  return { cpu, mem };
}
// Cron: "m h dom mon dow" (numbers, *, */n, a-b, a,b) or @hourly and friends.
const CRON_AT = { "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *" };
export function cronParse(expr) {
  const f = (CRON_AT[String(expr).trim()] ?? String(expr ?? "")).trim().split(/\s+/);
  if (f.length !== 5) return null;
  const R = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
  const sets = [];
  for (let i = 0; i < 5; i++) {
    const set = new Set();
    for (const part of f[i].split(",")) {
      const m = /^(\*|\d+)(?:-(\d+))?(?:\/(\d+))?$/.exec(part);
      if (!m) return null;
      const lo = m[1] === "*" ? R[i][0] : +m[1], hi = m[2] ? +m[2] : m[1] === "*" || m[3] ? R[i][1] : lo, step = m[3] ? +m[3] : 1;
      if (lo < R[i][0] || hi > R[i][1] || lo > hi || step < 1) return null;
      for (let v = lo; v <= hi; v += step) set.add(i === 4 && v === 7 ? 0 : v);
    }
    sets.push(set);
  }
  return (d) => sets[0].has(d.getUTCMinutes()) && sets[1].has(d.getUTCHours()) && sets[2].has(d.getUTCDate()) && sets[3].has(d.getUTCMonth() + 1) && sets[4].has(d.getUTCDay());
}
const intOrPct = (v, n) => (typeof v === "string" && v.endsWith("%") ? Math.ceil((n * parseInt(v, 10)) / 100) : Number(v));
export const CONTROL_PLANE = "lab-control-plane";

// `runners`: { [workerName]: node runner (node.js) }. `forkRunner(name)`
// gives a process container its own runner (its own worker in the page), so
// deleting the pod can stop it; null runs it on the node's runner.
export function makeCluster({ engine, runners, forkRunner = null, now = () => Date.now() }) {
  const objs = new Map();
  const listeners = new Set();
  const kubelet = new Map();     // pod uid -> kubelet state
  const ops = new Set();         // in-flight kubelet work (for settle)
  let rv = 1, dirty = false, timer = null, svcIp = 10, gwIp = 200, nodePort = 30000;
  const podIp = {};
  // Volume contents: "pv:NAME" (a persistent volume) or "empty:POD-UID:NAME"
  // (an emptyDir) -> Map(path -> bytes, or null for a directory).
  const volumes = new Map();
  // Worker nodes that are down: name -> { since, marked } (marked: when the
  // node controller saw it stop posting status). `carry`: a pod's restart
  // counts kept across its node's restart.
  const down = new Map(), carry = new Map();
  // Controller bookkeeping kept out of objects' status: a Job's next retry
  // time, the jobs a CronJob has seen finish.
  const retryAt = new Map(), cronSeen = new Map();

  const key = (kind, ns, name) => `${kind}/${KINDS[kind].cluster ? "" : ns}/${name}`;
  const get = (kind, ns, name) => objs.get(key(kind, ns, name)) ?? null;
  const list = (kind, ns = null) => [...objs.values()].filter((o) => o.kind === kind && (ns === null || KINDS[kind].cluster || o.metadata.namespace === ns));
  function save(o) {
    o.metadata.resourceVersion = String(++rv);
    objs.set(key(o.kind, o.metadata.namespace, o.metadata.name), o);
    poke();
    return o;
  }
  function remove(o) { objs.delete(key(o.kind, o.metadata.namespace, o.metadata.name)); poke(); }
  function poke() {
    dirty = true;
    if (!timer) timer = setTimeout(() => { timer = null; reconcile(); }, 0);
    for (const f of listeners) f();
  }
  function meta(name, ns, extra = {}) {
    const m = { name, uid: uid(), creationTimestamp: iso(now()), ...extra };
    if (ns !== null) m.namespace = ns;
    return m;
  }
  function obj(kind, name, ns, spec = {}, extra = {}) {
    return { apiVersion: KINDS[kind].api[0], kind, metadata: meta(name, KINDS[kind].cluster ? null : ns, extra), spec, status: {} };
  }

  // ------------------------------------------------------------ events --
  function event(o, type, reason, message, from = null) {
    const ns = o.metadata.namespace ?? "default";
    const name = `${o.metadata.name}.${hash(reason + message + o.metadata.uid)}`;
    const t = iso(now());
    const ev = get("Event", ns, name);
    if (ev) { ev.count++; ev.lastTimestamp = t; save(ev); return; }
    const e = obj("Event", name, ns);
    delete e.spec; delete e.status;
    Object.assign(e, { involvedObject: { kind: o.kind, name: o.metadata.name, namespace: o.metadata.namespace, uid: o.metadata.uid }, type, reason, message, count: 1, firstTimestamp: t, lastTimestamp: t, source: { component: from ?? (reason === "Scheduled" ? "default-scheduler" : o.kind === "Pod" ? "kubelet" : `${o.kind.toLowerCase()}-controller`) } });
    save(e);
    const evs = list("Event");
    if (evs.length > 400) for (const x of evs.slice(0, evs.length - 400)) objs.delete(key("Event", x.metadata.namespace, x.metadata.name));
  }

  // -------------------------------------------------------------- boot --
  function boot() {
    for (const ns of ["default", "kube-system", "kube-public", "kube-node-lease", "lab-gateway-system"]) {
      const o = obj("Namespace", ns, null); o.status = { phase: "Active" }; o.metadata.labels = { "kubernetes.io/metadata.name": ns }; save(o);
    }
    [CONTROL_PLANE, ...WORKERS].forEach((n, i) => {
      const cp = n === CONTROL_PLANE;
      const o = obj("Node", n, null, cp ? { taints: [{ key: "node-role.kubernetes.io/control-plane", effect: "NoSchedule" }] } : { podCIDR: `10.244.${i}.0/24` });
      o.metadata.labels = { "kubernetes.io/hostname": n, "kubernetes.io/os": "wasi", "kubernetes.io/arch": "wasm32", ...(cp ? { "node-role.kubernetes.io/control-plane": "" } : {}) };
      o.status = {
        addresses: [{ type: "InternalIP", address: `172.18.0.${i + 2}` }, { type: "Hostname", address: n }],
        conditions: [{ type: "Ready", status: "True", reason: "KubeletReady", message: cp ? "control plane (page JavaScript)" : "kubelet is posting ready status; one core in a Web Worker" }],
        capacity: { cpu: "2", memory: "2Gi", pods: "110" },
        allocatable: { cpu: "2", memory: "2Gi", pods: "110" },
        nodeInfo: { kubeletVersion: "v1.34.0-lab", containerRuntimeVersion: "lab://tasks-on-the-verified-core", operatingSystem: "wasi", architecture: "wasm32", osImage: "Lab wasm core" },
      };
      save(o);
      podIp[n] = 2;
    });
    const k = obj("Service", "kubernetes", "default", { type: "ClusterIP", clusterIP: "10.96.0.1", ports: [{ name: "https", port: 443, protocol: "TCP", targetPort: 6443 }] });
    k.metadata.labels = { component: "apiserver", provider: "kubernetes" };
    save(k);
    const dns = obj("Service", "kube-dns", "kube-system", { type: "ClusterIP", clusterIP: "10.96.0.10", ports: [{ name: "dns", port: 53, protocol: "UDP", targetPort: 53 }] });
    dns.metadata.labels = { "k8s-app": "kube-dns" };
    save(dns);
    const sc = obj("StorageClass", "standard", null);
    delete sc.spec; delete sc.status;
    Object.assign(sc, { provisioner: "disk.lab.dev", reclaimPolicy: "Delete", volumeBindingMode: "Immediate", allowVolumeExpansion: true });
    sc.metadata.annotations = { "storageclass.kubernetes.io/is-default-class": "true" };
    save(sc);
    const gc = obj("GatewayClass", "lab", null, { controllerName: "lab.dev/gateway-controller", description: "The lab's Gateway API implementation (page JavaScript)" });
    save(gc);
  }

  // -------------------------------------------------------- validation --
  function validate(o) {
    const kind = o?.kind;
    if (!o || typeof o !== "object") return "the object is not a mapping";
    if (!KINDS[kind]) return `no matches for kind "${kind}" in version "${o.apiVersion}" (the lab knows ${Object.keys(KINDS).filter((k) => !["Event", "Endpoints", "Node"].includes(k)).join(", ")})`;
    if (!KINDS[kind].api.includes(o.apiVersion)) return `no matches for kind "${kind}" in version "${o.apiVersion}" (use apiVersion: ${KINDS[kind].api[0]})`;
    const name = o.metadata?.name;
    if (!name) return `${kind}: metadata.name: Required value`;
    if (!DNS1123.test(name) || name.length > 63) return `${kind} "${name}" is invalid: metadata.name: a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and end with an alphanumeric character`;
    if (kind === "CronJob") {
      if (!o.spec?.schedule || !cronParse(o.spec.schedule)) return `CronJob.batch "${name}" is invalid: spec.schedule: Invalid value: ${JSON.stringify(o.spec?.schedule ?? "")}: a cron schedule is 5 fields, minute hour day-of-month month day-of-week (such as "*/1 * * * *")`;
      if (!o.spec.jobTemplate?.spec?.template) return `CronJob.batch "${name}" is invalid: spec.jobTemplate.spec.template: Required value`;
    }
    const containers = kindHasPods(kind) ? podSpecOf(kind, o)?.containers ?? null : null;
    if (kindHasPods(kind)) {
      const where = kind === "Pod" ? "spec" : kind === "CronJob" ? "spec.jobTemplate.spec.template.spec" : "spec.template.spec";
      if (!Array.isArray(containers) || !containers.length) return `${kind} "${name}" is invalid: ${where}.containers: Required value`;
      if ((kind === "Job" || kind === "CronJob") && !["Never", "OnFailure"].includes(podSpecOf(kind, o).restartPolicy)) return `${kind}.batch "${name}" is invalid: ${where}.restartPolicy: Required value: valid values: "OnFailure", "Never"`;
      for (const c of containers) for (const [k, v] of Object.entries({ ...c.resources?.requests, ...c.resources?.limits })) if ((k === "cpu" && !(cpuMilli(v) >= 0)) || (k === "memory" && !(quantity(v) >= 0))) return `${kind} "${name}" is invalid: ${where}.containers[${c.name}].resources: Invalid value: ${JSON.stringify(v)}: ${k === "cpu" ? "cpu is cores (0.5) or millicores (500m)" : "memory is a size such as 128Mi"}`;
      for (const c of containers) for (const k of ["livenessProbe", "readinessProbe", "startupProbe"]) if (c[k] && !c[k].httpGet && !c[k].exec) return `${kind} "${name}" is invalid: ${where}.containers[${c.name}].${k}: Invalid value: the lab's probes are httpGet or exec`;
      for (const c of containers) {
        if (!c.name) return `${kind} "${name}" is invalid: containers.name: Required value`;
        if (!c.image) return `${kind} "${name}" is invalid: containers[${c.name}].image: Required value`;
      }
    }
    if (kind === "Deployment" || kind === "ReplicaSet" || kind === "DaemonSet") {
      const sel = o.spec?.selector?.matchLabels;
      if (!sel) return `${kind}.apps "${name}" is invalid: spec.selector: Required value`;
      if (!matches(sel, o.spec.template?.metadata?.labels)) return `${kind}.apps "${name}" is invalid: spec.template.metadata.labels: Invalid value: ${JSON.stringify(o.spec.template?.metadata?.labels ?? {})}: \`selector\` does not match template \`labels\``;
    }
    if (kind === "Service") {
      if (!Array.isArray(o.spec?.ports) || !o.spec.ports.length) return `Service "${name}" is invalid: spec.ports: Required value`;
      for (const p of o.spec.ports) if (!(p.port > 0 && p.port < 65536)) return `Service "${name}" is invalid: spec.ports.port: Invalid value: ${p.port}`;
      if (o.spec.type && !["ClusterIP", "NodePort", "LoadBalancer"].includes(o.spec.type)) return `Service "${name}" is invalid: spec.type: Unsupported value: "${o.spec.type}" (the lab has ClusterIP, NodePort, LoadBalancer)`;
    }
    const podSpec = podSpecOf(kind, o);
    if (podSpec) {
      const vols = new Map();
      for (const v of podSpec.volumes ?? []) {
        if (!v?.name) return `${kind} "${name}" is invalid: spec.volumes.name: Required value`;
        if (vols.has(v.name)) return `${kind} "${name}" is invalid: spec.volumes[${v.name}].name: Duplicate value: "${v.name}"`;
        const src = ["configMap", "secret", "persistentVolumeClaim", "emptyDir"].filter((k) => k in v);
        if (src.length !== 1) return `${kind} "${name}" is invalid: spec.volumes[${v.name}]: ${src.length ? "may not specify more than 1 volume type" : "must specify a volume type (the lab has configMap, secret, persistentVolumeClaim, emptyDir)"}`;
        if (v.persistentVolumeClaim && !v.persistentVolumeClaim.claimName) return `${kind} "${name}" is invalid: spec.volumes[${v.name}].persistentVolumeClaim.claimName: Required value`;
        if (v.secret && !v.secret.secretName) return `${kind} "${name}" is invalid: spec.volumes[${v.name}].secret.secretName: Required value`;
        if (v.configMap && !v.configMap.name) return `${kind} "${name}" is invalid: spec.volumes[${v.name}].configMap.name: Required value`;
        vols.set(v.name, v);
      }
      for (const c of podSpec.containers ?? []) {
        const paths = new Set();
        for (const m of c.volumeMounts ?? []) {
          if (!vols.has(m?.name)) return `${kind} "${name}" is invalid: spec.containers[${c.name}].volumeMounts[${m?.name}].name: Not found: "${m?.name}"`;
          if (!m.mountPath?.startsWith?.("/")) return `${kind} "${name}" is invalid: spec.containers[${c.name}].volumeMounts[${m.name}].mountPath: Invalid value: ${JSON.stringify(m.mountPath)}: must be an absolute path`;
          if (paths.has(m.mountPath)) return `${kind} "${name}" is invalid: spec.containers[${c.name}].volumeMounts[${m.name}].mountPath: Invalid value: "${m.mountPath}": must be unique`;
          paths.add(m.mountPath);
        }
      }
    }
    if (kind === "Secret") {
      for (const [k, v] of Object.entries(o.data ?? {})) if (!b64ok(v)) return `Secret "${name}" is invalid: data[${k}]: Invalid value: the value is not base64 (put plain text under stringData instead)`;
      for (const [k, v] of Object.entries(o.stringData ?? {})) if (typeof v !== "string") return `Secret "${name}" is invalid: stringData[${k}]: Invalid value: must be a string`;
    }
    if (kind === "ConfigMap") for (const [k, v] of Object.entries(o.data ?? {})) if (typeof v !== "string") return `ConfigMap "${name}" is invalid: data[${k}]: Invalid value: must be a string (quote ${JSON.stringify(v)})`;
    if (kind === "PersistentVolumeClaim") {
      if (!o.spec?.accessModes?.length) return `PersistentVolumeClaim "${name}" is invalid: spec.accessModes: Required value: at least 1 access mode is required`;
      for (const a of o.spec.accessModes) if (!["ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod"].includes(a)) return `PersistentVolumeClaim "${name}" is invalid: spec.accessModes: Unsupported value: "${a}"`;
      if (!(quantity(o.spec.resources?.requests?.storage) > 0)) return `PersistentVolumeClaim "${name}" is invalid: spec.resources[storage]: Required value (a size such as 1Gi)`;
    }
    if (kind === "PersistentVolume") {
      if (!(quantity(o.spec?.capacity?.storage) > 0)) return `PersistentVolume "${name}" is invalid: spec.capacity: Required value (storage, such as 1Gi)`;
      if (!o.spec.accessModes?.length) return `PersistentVolume "${name}" is invalid: spec.accessModes: Required value`;
    }
    if (kind === "PodDisruptionBudget") {
      const sp = o.spec ?? {};
      if (!sp.selector?.matchLabels || !Object.keys(sp.selector.matchLabels).length) return `PodDisruptionBudget.policy "${name}" is invalid: spec.selector: Required value (the lab takes matchLabels)`;
      if (("minAvailable" in sp) === ("maxUnavailable" in sp)) return `PodDisruptionBudget.policy "${name}" is invalid: spec: Invalid value: ${"minAvailable" in sp ? "minAvailable and maxUnavailable cannot be both set" : "one of minAvailable or maxUnavailable is required"}`;
      const v = sp.minAvailable ?? sp.maxUnavailable, f = "minAvailable" in sp ? "minAvailable" : "maxUnavailable";
      if (!(Number.isInteger(v) && v >= 0) && !(typeof v === "string" && /^(\d|[1-9]\d|100)%$/.test(v))) return `PodDisruptionBudget.policy "${name}" is invalid: spec.${f}: Invalid value: ${JSON.stringify(v)}: must be a non-negative integer or a percentage like "50%"`;
    }
    if (kind === "Gateway" && !o.spec?.gatewayClassName) return `Gateway "${name}" is invalid: spec.gatewayClassName: Required value`;
    if (kind === "Gateway" && !(o.spec?.listeners?.length)) return `Gateway "${name}" is invalid: spec.listeners: Required value`;
    return null;
  }

  // Create or update from a manifest. Returns { action, obj } or { error }.
  // `mode`: "apply" (create or update), "create" (fail if it exists), "replace".
  function apply(input, { namespace = "default", mode = "apply" } = {}) {
    const o = structuredClone(input);
    const err = validate(o);
    if (err) return { error: err };
    const kind = o.kind;
    const ns = KINDS[kind].cluster ? null : (o.metadata.namespace ?? namespace);
    if (ns !== null && o.metadata.namespace && namespace && o.metadata.namespace !== namespace && input.__nsFlag) return { error: `the namespace from the provided object "${o.metadata.namespace}" does not match the namespace "${namespace}". You must pass '--namespace=${o.metadata.namespace}' to perform this operation.` };
    if (ns !== null && !get("Namespace", null, ns)) return { error: `namespaces "${ns}" not found` };
    if (ns !== null && get("Namespace", null, ns).metadata.deletionTimestamp) return { error: `${resourceName(kind)} "${o.metadata.name}" is forbidden: unable to create new content in namespace ${ns} because it is being terminated` };
    const cur = get(kind, ns, o.metadata.name);
    if (cur && mode === "create") return { error: `${resourceName(kind)} "${o.metadata.name}" already exists` };
    if (cur) {
      if (kind === "Pod" && JSON.stringify(stripPod(defaults("Pod", o.spec))) !== JSON.stringify(stripPod(cur.spec))) return { error: `Pod "${cur.metadata.name}" is invalid: spec: Forbidden: pod updates may not change fields other than spec.containers[*].image (delete and re-create the pod)` };
      if (kind === "Secret" && o.type && o.type !== cur.type) return { error: `Secret "${cur.metadata.name}" is invalid: type: Invalid value: "${o.type}": field is immutable` };
      if (kind === "PersistentVolumeClaim") {
        const want = { ...cur.spec, resources: o.spec.resources };
        const was = defaults(kind, o.spec);
        if (JSON.stringify({ ...was, resources: null, volumeName: null }) !== JSON.stringify({ ...cur.spec, resources: null, volumeName: null })) return { error: `PersistentVolumeClaim "${cur.metadata.name}" is invalid: spec: Forbidden: spec is immutable after creation except resources.requests (to grow it)` };
        if (quantity(o.spec.resources.requests.storage) < quantity(cur.spec.resources.requests.storage)) return { error: `PersistentVolumeClaim "${cur.metadata.name}" is invalid: spec.resources.requests.storage: Forbidden: field can not be less than status.capacity` };
        o.spec = want;
      }
      const before = JSON.stringify([cur.spec, cur.metadata.labels ?? {}, cur.metadata.annotations ?? {}, cur.data ?? null]);
      if (o.metadata.labels) cur.metadata.labels = o.metadata.labels;
      if (o.metadata.annotations) cur.metadata.annotations = { ...cur.metadata.annotations, ...o.metadata.annotations };
      if (kind === "Service") o.spec = { ...o.spec, clusterIP: cur.spec.clusterIP, ports: o.spec.ports.map((p, i) => ({ ...p, nodePort: p.nodePort ?? cur.spec.ports[i]?.nodePort })) };
      if (kind === "ConfigMap") cur.data = o.data ?? {};
      else if (kind === "Secret") cur.data = secretData(o);
      else if (kind === "StorageClass") Object.assign(cur, { provisioner: o.provisioner, reclaimPolicy: o.reclaimPolicy ?? "Delete", volumeBindingMode: o.volumeBindingMode ?? "Immediate", allowVolumeExpansion: !!o.allowVolumeExpansion });
      else if (kind === "Job") { if (JSON.stringify(o.spec.template?.spec) !== JSON.stringify(cur.spec.template.spec)) return { error: `Job.batch "${cur.metadata.name}" is invalid: spec.template: Invalid value: field is immutable` }; cur.spec = { ...defaults(kind, o.spec), selector: cur.spec.selector, template: cur.spec.template }; }
      else if (o.spec) cur.spec = defaults(kind, o.spec);
      const after = JSON.stringify([cur.spec, cur.metadata.labels ?? {}, cur.metadata.annotations ?? {}, cur.data ?? null]);
      if (before === after) return { action: "unchanged", obj: cur };
      cur.metadata.generation = (cur.metadata.generation ?? 1) + 1;
      save(cur);
      return { action: "configured", obj: cur };
    }
    const n = { apiVersion: o.apiVersion, kind, metadata: meta(o.metadata.name, ns, { generation: 1 }), spec: defaults(kind, o.spec ?? {}), status: {} };
    if (o.metadata.labels) n.metadata.labels = o.metadata.labels;
    if (o.metadata.annotations) n.metadata.annotations = o.metadata.annotations;
    if (kind === "ConfigMap") { delete n.spec; delete n.status; n.data = o.data ?? {}; }
    if (kind === "Secret") { delete n.spec; delete n.status; n.type = o.type ?? "Opaque"; n.data = secretData(o); }
    if (kind === "StorageClass") { delete n.spec; delete n.status; Object.assign(n, { provisioner: o.provisioner ?? "disk.lab.dev", reclaimPolicy: o.reclaimPolicy ?? "Delete", volumeBindingMode: o.volumeBindingMode ?? "Immediate", allowVolumeExpansion: !!o.allowVolumeExpansion }); }
    if (kind === "PersistentVolumeClaim") n.status = { phase: "Pending" };
    if (kind === "PersistentVolume") n.status = { phase: "Available" };
    if (kind === "Namespace") { n.status = { phase: "Active" }; n.metadata.labels = { ...n.metadata.labels, "kubernetes.io/metadata.name": n.metadata.name }; }
    if (kind === "Service") {
      n.spec.clusterIP = `10.96.${Math.floor(svcIp / 250)}.${(svcIp++ % 250) + 2}`;
      if (n.spec.type === "NodePort" || n.spec.type === "LoadBalancer") for (const p of n.spec.ports) p.nodePort ??= nodePort++;
      if (n.spec.type === "LoadBalancer") n.status = { loadBalancer: { ingress: [{ ip: `172.18.255.${gwIp++}` }] } };
    }
    if (kind === "Pod") n.status = { phase: "Pending", conditions: [] };
    if (kind === "Job") jobSelector(n);
    save(n);
    return { action: "created", obj: n };
  }
  // A Job selects its pods by its uid, as the API server sets it.
  function jobSelector(j) {
    const u = j.metadata.uid;
    j.spec.selector = { matchLabels: { "batch.kubernetes.io/controller-uid": u } };
    j.spec.template = { ...j.spec.template, metadata: { ...j.spec.template.metadata, labels: { ...j.spec.template.metadata?.labels, "batch.kubernetes.io/controller-uid": u, "batch.kubernetes.io/job-name": j.metadata.name, "controller-uid": u, "job-name": j.metadata.name } } };
  }
  // A Secret's data: base64 strings; stringData (plain text) is folded in.
  function secretData(o) {
    const d = {};
    for (const [k, v] of Object.entries(o.data ?? {})) d[k] = String(v).replace(/\s+/g, "");
    for (const [k, v] of Object.entries(o.stringData ?? {})) d[k] = toB64(v);
    return d;
  }
  const stripPod = (s) => ({ ...s, containers: (s.containers ?? []).map((c) => ({ ...c, image: "" })), nodeName: undefined });
  function defaults(kind, spec) {
    const s = structuredClone(spec);
    if (kind === "Deployment") {
      s.replicas ??= 1;
      s.strategy ??= { type: "RollingUpdate", rollingUpdate: { maxSurge: "25%", maxUnavailable: "25%" } };
      s.revisionHistoryLimit ??= 10;
    }
    if (kind === "Job") {
      s.completions ??= 1; s.parallelism ??= 1; s.backoffLimit ??= 6; s.completionMode ??= "NonIndexed";
    }
    if (kind === "CronJob") {
      s.concurrencyPolicy ??= "Allow"; s.suspend ??= false; s.successfulJobsHistoryLimit ??= 3; s.failedJobsHistoryLimit ??= 1;
    }
    if (kind === "DaemonSet") s.updateStrategy ??= { type: "RollingUpdate", rollingUpdate: { maxUnavailable: 1, maxSurge: 0 } };
    if (kind === "Service") {
      s.type ??= "ClusterIP";
      s.ports = s.ports.map((p) => ({ protocol: "TCP", ...p, targetPort: p.targetPort ?? p.port }));
    }
    if (kind === "Pod") {
      s.restartPolicy ??= "Always";
      // DefaultTolerationSeconds: how long the pod stays bound to a node
      // that is NotReady or unreachable before it is evicted.
      const tol = (s.tolerations ??= []);
      for (const k of [NOT_READY, UNREACHABLE]) if (!tol.some((t) => (t.key === k || (!t.key && t.operator === "Exists")) && (!t.effect || t.effect === "NoExecute"))) tol.push({ key: k, operator: "Exists", effect: "NoExecute", tolerationSeconds: DEFAULT_TOLERATION_S });
    }
    if (kind === "PersistentVolumeClaim") {
      if (s.storageClassName === undefined) { const d = list("StorageClass").find((c) => c.metadata.annotations?.["storageclass.kubernetes.io/is-default-class"] === "true"); if (d) s.storageClassName = d.metadata.name; }
      s.volumeMode ??= "Filesystem";
    }
    if (kind === "PersistentVolume") { s.persistentVolumeReclaimPolicy ??= "Retain"; s.volumeMode ??= "Filesystem"; s.storageClassName ??= ""; }
    return s;
  }

  // Delete: returns { error } or { obj }. Pods go through Terminating;
  // deleting a namespace deletes everything in it.
  function del(kind, ns, name, { force = false } = {}) {
    const o = get(kind, KINDS[kind].cluster ? null : ns, name);
    if (!o) return { error: `${resourceName(kind)} "${name}" not found` };
    if (kind === "Node") return { error: `the lab's nodes cannot be deleted (cordon or drain them instead)` };
    if (kind === "Namespace" && ["default", "kube-system", "kube-public", "kube-node-lease"].includes(name)) return { error: `namespaces "${name}" is forbidden: this namespace may not be deleted` };
    // In use: kept (Terminating) until nothing uses it, as the
    // kubernetes.io/pvc-protection and pv-protection finalizers do.
    if (kind === "PersistentVolumeClaim" || kind === "PersistentVolume") {
      if (!o.metadata.deletionTimestamp) {
        o.metadata.deletionTimestamp = iso(now());
        o.metadata.finalizers = [kind === "PersistentVolumeClaim" ? "kubernetes.io/pvc-protection" : "kubernetes.io/pv-protection"];
        save(o);
        releaseStorage();
      }
      return { obj: o };
    }
    // --force --grace-period=0: gone from the API at once, whether or not
    // its node confirmed (the containers of a lost node may still run).
    if (kind === "Pod" && force) {
      stopPod(o);
      forget(o);
      return { obj: o };
    }
    if (kind === "Pod" || kind === "Namespace") {
      if (!o.metadata.deletionTimestamp) {
        o.metadata.deletionTimestamp = iso(now());
        o.metadata.deletionGracePeriodSeconds = 1;
        if (kind === "Namespace") { o.status.phase = "Terminating"; for (const x of [...objs.values()]) if (x.metadata.namespace === name) del(x.kind, name, x.metadata.name); }
        if (kind === "Pod" && down.has(o.spec.nodeName)) o.metadata.deletionGracePeriodSeconds = 30;
        else if (kind === "Pod") { stopPod(o); event(o, "Normal", "Killing", `Stopping container${o.spec.containers.length > 1 ? "s" : ""} ${o.spec.containers.map((c) => c.name).join(", ")}`); }
        save(o);
      }
      return { obj: o };
    }
    remove(o);
    // Garbage collection: what this object owns goes with it.
    for (const x of [...objs.values()]) if (x.metadata.ownerReferences?.some((r) => r.uid === o.metadata.uid)) del(x.kind, x.metadata.namespace, x.metadata.name);
    return { obj: o };
  }

  // --------------------------------------------------------- reconcile --
  function reconcile() {
    for (let i = 0; i < 20 && dirty; i++) {
      dirty = false;
      const before = rv;
      for (const d of list("Deployment")) syncDeployment(d);
      for (const rs of list("ReplicaSet")) syncReplicaSet(rs);
      for (const ds of list("DaemonSet")) syncDaemonSet(ds);
      for (const j of list("Job")) syncJob(j);
      for (const c of list("PersistentVolumeClaim")) bindClaim(c);
      for (const p of list("Pod")) schedule(p);
      for (const p of list("Pod")) if (p.spec.nodeName && !p.metadata.deletionTimestamp && !kubelet.has(p.metadata.uid) && !down.has(p.spec.nodeName)) startPod(p);
      for (const b of list("PodDisruptionBudget")) pdbStatus(b);
      for (const s of list("Service")) syncEndpoints(s);
      for (const g of list("Gateway")) syncGateway(g);
      for (const r of list("HTTPRoute")) syncRoute(r);
      for (const d of list("Deployment")) deploymentStatus(d);
      if (rv !== before) dirty = true;
    }
  }
  // Timed work: terminating pods and namespaces, back-off restarts.
  const tick = setInterval(() => {
    const t = now();
    // A pod on a lost node stays Terminating: no kubelet confirms it stopped.
    for (const p of list("Pod")) if (p.metadata.deletionTimestamp && !down.has(p.spec.nodeName) && t - Date.parse(p.metadata.deletionTimestamp) >= 1000) forget(p);
    nodeController(t);
    for (const n of list("Namespace")) if (n.metadata.deletionTimestamp && ![...objs.values()].some((x) => x.metadata.namespace === n.metadata.name && x.kind !== "Event")) {
      for (const e of list("Event", n.metadata.name)) objs.delete(key("Event", e.metadata.namespace, e.metadata.name));
      remove(n);
    }
    for (const [u, ks] of kubelet) for (const c of ks.containers) if (c.backoffUntil && t >= c.backoffUntil) { c.backoffUntil = 0; track(runContainer(ks, c)); }
    for (const ks of kubelet.values()) if (!ks.stopped) for (const c of ks.containers) if (c.probeAt && t >= c.probeAt && !c.probing && c.state.running && c.ct) track(probe(ks, c));
    for (const cj of list("CronJob")) syncCronJob(cj, t);
    for (const [u, at] of retryAt) if (t >= at) { retryAt.delete(u); poke(); }
    releaseStorage();
  }, 250);

  function forget(p) {
    remove(p); kubelet.delete(p.metadata.uid); carry.delete(p.metadata.uid);
    for (const k of [...volumes.keys()]) if (k.startsWith(`empty:${p.metadata.uid}:`)) volumes.delete(k);
  }

  // ------------------------------------------------------------- nodes --
  // A worker going down (the lab's `docker stop lab-worker2`, as with kind):
  // its core's worker is terminated and its containers stop with it. The
  // control plane only learns of it when the node stops posting status.
  function nodeDown(n) {
    const node = WORKERS.includes(n) && get("Node", null, n);
    if (!node) return { error: `${n} is not a worker node (the lab's are ${WORKERS.join(", ")})` };
    if (down.has(n)) return { error: `${n} is not running` };
    down.set(n, { since: now(), marked: 0 });
    for (const ks of kubelet.values()) if (ks.node === n && !ks.stopped) {
      ks.stopped = true;
      for (const c of ks.containers) { if (c.proc && c.proc !== ks.runner) c.proc.terminate(); addLogs(c, enc.encode(`[lab] node ${n} went down; this container stopped with it\n`)); }
    }
    runners[n]?.terminate?.();
    poke();
    return { obj: node };
  }
  // A worker coming back: its kubelet posts Ready again, finishes deleting
  // the pods that were deleted while it was away, and restarts the others'
  // containers (in a new sandbox: new pod IP, restart count + 1).
  function nodeUp(n) {
    const node = WORKERS.includes(n) && get("Node", null, n);
    if (!node) return { error: `${n} is not a worker node (the lab's are ${WORKERS.join(", ")})` };
    if (!down.has(n)) return { error: `${n} is already running` };
    down.delete(n);
    node.status.conditions = [{ type: "Ready", status: "True", reason: "KubeletReady", message: "kubelet is posting ready status; one core in a Web Worker", lastTransitionTime: iso(now()) }];
    node.spec.taints = (node.spec.taints ?? []).filter((x) => x.key !== UNREACHABLE && x.key !== NOT_READY);
    if (!node.spec.taints.length) delete node.spec.taints;
    save(node);
    event(node, "Normal", "Starting", "Starting kubelet.", "kubelet");
    event(node, "Normal", "NodeReady", `Node ${n} status is now: NodeReady`, "kubelet");
    for (const p of list("Pod").filter((x) => x.spec.nodeName === n)) {
      const ks = kubelet.get(p.metadata.uid);
      if (p.metadata.deletionTimestamp) { forget(p); continue; }
      if (ks) { carry.set(p.metadata.uid, ks.containers.map((c) => c.restarts + 1)); kubelet.delete(p.metadata.uid); event(p, "Normal", "SandboxChanged", "Pod sandbox changed, it will be killed and re-created."); }
    }
    poke();
    return { obj: node };
  }
  // The node lifecycle controller and the taint eviction controller.
  function nodeController(t) {
    for (const [n, d] of down) {
      if (d.marked || t - d.since < NODE_GRACE_MS) continue;
      d.marked = t;
      const node = get("Node", null, n);
      node.status.conditions = [{ type: "Ready", status: "Unknown", reason: "NodeStatusUnknown", message: "Kubelet stopped posting node status.", lastTransitionTime: iso(t) }];
      node.spec.taints = [...(node.spec.taints ?? []).filter((x) => x.key !== UNREACHABLE), { key: UNREACHABLE, effect: "NoSchedule", timeAdded: iso(t) }, { key: UNREACHABLE, effect: "NoExecute", timeAdded: iso(t) }];
      save(node);
      event(node, "Normal", "NodeNotReady", `Node ${n} status is now: NodeNotReady`, "node-controller");
      for (const p of list("Pod").filter((x) => x.spec.nodeName === n && live(x))) {
        p.status.conditions = (p.status.conditions ?? []).map((c) => (c.type === "Ready" || c.type === "ContainersReady" ? { ...c, status: "False" } : c));
        for (const c of p.status.containerStatuses ?? []) c.ready = false;
        save(p);
        event(p, "Warning", "NodeNotReady", "Node is not ready", "node-controller");
      }
    }
    // NoExecute taints evict the pods that do not tolerate them (for as long
    // as their tolerationSeconds, if they say).
    for (const n of WORKERS) {
      const node = get("Node", null, n);
      for (const taint of (node.spec.taints ?? []).filter((x) => x.effect === "NoExecute")) {
        const added = Date.parse(taint.timeAdded ?? node.metadata.creationTimestamp);
        for (const p of list("Pod").filter((x) => x.spec.nodeName === n)) {
          // out-of-service on a lost node: its pods are force-deleted.
          if (taint.key === OUT_OF_SERVICE && down.has(n)) { if (!tolerates(p, taint)) { event(p, "Normal", "TaintManagerEviction", `Deleting Pod ${p.metadata.namespace}/${p.metadata.name}: node ${n} is out of service`, "taint-eviction-controller"); forget(p); } continue; }
          if (!live(p)) continue;
          const tol = (p.spec.tolerations ?? []).find((x) => tolerates({ spec: { tolerations: [x] } }, taint));
          if (tol && tol.tolerationSeconds === undefined) continue;
          if (tol && t - added < tol.tolerationSeconds * 1000) continue;
          event(p, "Normal", "TaintManagerEviction", `Marking for deletion Pod ${p.metadata.namespace}/${p.metadata.name}`, "taint-eviction-controller");
          p.status.conditions = [...(p.status.conditions ?? []).filter((c) => c.type !== "DisruptionTarget"), { type: "DisruptionTarget", status: "True", reason: "DeletionByTaintManager", message: `Taint manager: deleting due to NoExecute taint ${taint.key}` }];
          del("Pod", p.metadata.namespace, p.metadata.name);
        }
      }
    }
  }

  // ------------------------------------------------- disruption budgets --
  function pdbStatus(b) {
    const pods = list("Pod", b.metadata.namespace).filter((p) => matches(b.spec.selector.matchLabels, p.metadata.labels) && live(p));
    // Expected pods: the replicas their controllers want.
    const owners = new Map();
    let expected = 0;
    for (const p of pods) {
      const r = p.metadata.ownerReferences?.[0];
      const rs = r && get(r.kind, p.metadata.namespace, r.name);
      if (rs) owners.set(rs.metadata.uid, rs.spec.replicas); else expected++;
    }
    for (const n of owners.values()) expected += n;
    const healthy = pods.filter(isReady).length;
    const desired = "minAvailable" in b.spec ? intOrPct(b.spec.minAvailable, expected) : Math.max(0, expected - intOrPct(b.spec.maxUnavailable, expected));
    const allowed = Math.max(0, healthy - desired);
    const s = { observedGeneration: b.metadata.generation ?? 1, currentHealthy: healthy, desiredHealthy: desired, expectedPods: expected, disruptionsAllowed: allowed, conditions: [{ type: "DisruptionAllowed", status: allowed > 0 ? "True" : "False", reason: allowed > 0 ? "SufficientPods" : "InsufficientPods" }] };
    if (JSON.stringify(s) !== JSON.stringify(b.status)) { b.status = s; save(b); }
    return s;
  }
  // The Eviction API (what kubectl drain uses): a delete that a
  // PodDisruptionBudget can refuse. { obj } or { error, budget }.
  function evict(ns, name) {
    const p = get("Pod", ns, name);
    if (!p) return { error: `pods "${name}" not found` };
    if (p.metadata.deletionTimestamp) return { obj: p };
    for (const b of list("PodDisruptionBudget", ns).filter((x) => matches(x.spec.selector.matchLabels, p.metadata.labels))) {
      const s = pdbStatus(b);
      // A pod that is not ready may go while the budget is met.
      if (isReady(p) ? s.disruptionsAllowed < 1 : s.currentHealthy < s.desiredHealthy) {
        event(b, "Warning", "CannotEvict", `Cannot evict pod ${name}: it would violate the disruption budget (${s.currentHealthy} healthy, ${s.desiredHealthy} needed)`, "eviction");
        return { error: "Cannot evict pod as it would violate the pod's disruption budget.", budget: b };
      }
    }
    event(p, "Normal", "Evicted", "Evicted by the Eviction API (kubectl drain)", "eviction");
    del("Pod", ns, name);
    for (const b of list("PodDisruptionBudget", ns)) pdbStatus(b);
    return { obj: p };
  }

  // A ReadWriteOnce volume still attached to a lost node: the pod waits
  // (Multi-Attach) until its old pod is gone or DETACH_MS after it was
  // deleted, when the volume is force-detached.
  function attachBlock(p) {
    for (const name of claimsOf(p)) {
      const c = get("PersistentVolumeClaim", p.metadata.namespace, name);
      if (!c?.status.accessModes?.some((a) => a === "ReadWriteOnce" || a === "ReadWriteOncePod")) continue;
      const old = list("Pod", p.metadata.namespace).find((x) => x !== p && x.spec.nodeName && x.spec.nodeName !== p.spec.nodeName && down.has(x.spec.nodeName) && claimsOf(x).includes(name));
      if (!old) continue;
      if (old.metadata.deletionTimestamp && now() - Date.parse(old.metadata.deletionTimestamp) >= DETACH_MS) continue;
      return { claim: c, msg: `Multi-Attach error for volume "${c.spec.volumeName}" Volume is already exclusively attached to one node (${old.spec.nodeName}, pod ${old.metadata.name}) and can't be attached to another` };
    }
    return null;
  }

  const owned = (kind, owner) => list(kind, owner.metadata.namespace).filter((x) => x.metadata.ownerReferences?.some((r) => r.uid === owner.metadata.uid));
  const ownerRef = (o) => [{ apiVersion: o.apiVersion, kind: o.kind, name: o.metadata.name, uid: o.metadata.uid, controller: true, blockOwnerDeletion: true }];
  const live = (p) => !p.metadata.deletionTimestamp;
  const isReady = (p) => live(p) && p.status.conditions?.some((c) => c.type === "Ready" && c.status === "True");
  const pct = (v, n, up) => { if (typeof v === "number") return v; const m = /^(\d+)%$/.exec(String(v ?? "25%")); const x = (m ? +m[1] : 25) * n / 100; return up ? Math.ceil(x) : Math.floor(x); };

  function syncDeployment(d) {
    if (d.spec.paused) return;
    const tmpl = d.spec.template;
    const h = hash(JSON.stringify(tmpl));
    const rss = owned("ReplicaSet", d);
    let cur = rss.find((r) => r.metadata.labels?.["pod-template-hash"] === h);
    const desired = d.spec.replicas;
    if (!cur) {
      const revs = rss.map((r) => +(r.metadata.annotations?.["deployment.kubernetes.io/revision"] ?? 0));
      const rev = String(Math.max(0, ...revs) + 1);
      const labels = { ...tmpl.metadata?.labels, "pod-template-hash": h };
      cur = obj("ReplicaSet", `${d.metadata.name}-${h}`, d.metadata.namespace, {
        replicas: 0, selector: { matchLabels: { ...d.spec.selector.matchLabels, "pod-template-hash": h } },
        template: { metadata: { ...structuredClone(tmpl.metadata ?? {}), labels }, spec: structuredClone(tmpl.spec) },
      });
      cur.metadata.labels = labels;
      cur.metadata.annotations = { "deployment.kubernetes.io/revision": rev, "deployment.kubernetes.io/desired-replicas": String(desired) };
      cur.metadata.ownerReferences = ownerRef(d);
      save(cur);
      d.metadata.annotations = { ...d.metadata.annotations, "deployment.kubernetes.io/revision": rev };
      save(d);
      event(d, "Normal", "ScalingReplicaSet", `Scaled up replica set ${cur.metadata.name} from 0 to ${rss.some((r) => r.spec.replicas > 0) ? 1 : desired}`);
    }
    const old = rss.filter((r) => r !== cur && r.spec.replicas > 0);
    const setReplicas = (rs, n) => {
      if (rs.spec.replicas === n) return;
      event(d, "Normal", "ScalingReplicaSet", `Scaled ${n > rs.spec.replicas ? "up" : "down"} replica set ${rs.metadata.name} from ${rs.spec.replicas} to ${n}`);
      rs.spec.replicas = n; save(rs);
    };
    if (!old.length) { setReplicas(cur, desired); return; }
    if (d.spec.strategy?.type === "Recreate") {
      for (const r of old) setReplicas(r, 0);
      if (!old.some((r) => owned("Pod", r).length)) setReplicas(cur, desired);
      return;
    }
    const ru = d.spec.strategy?.rollingUpdate ?? {};
    const surge = pct(ru.maxSurge, desired, true), unavail = pct(ru.maxUnavailable, desired, false);
    const total = [cur, ...old].reduce((a, r) => a + r.spec.replicas, 0);
    const room = Math.max(0, desired + Math.max(surge, unavail ? 0 : 1) - total);
    setReplicas(cur, Math.min(desired, cur.spec.replicas + room));
    const ready = [cur, ...old].flatMap((r) => owned("Pod", r)).filter(isReady).length;
    let canRemove = ready - (desired - unavail);
    // Old pods that are not ready can always go.
    for (const r of old) {
      const notReady = owned("Pod", r).filter((p) => !isReady(p)).length;
      const n = Math.min(r.spec.replicas, Math.max(0, canRemove) + notReady);
      if (n > 0) { setReplicas(r, r.spec.replicas - n); canRemove -= Math.max(0, n - notReady); }
    }
  }
  function deploymentStatus(d) {
    const rss = owned("ReplicaSet", d);
    const h = hash(JSON.stringify(d.spec.template));
    const pods = rss.flatMap((r) => owned("Pod", r)).filter(live);
    const upd = pods.filter((p) => p.metadata.labels?.["pod-template-hash"] === h);
    const ready = pods.filter(isReady).length;
    const s = { observedGeneration: d.metadata.generation, replicas: pods.length, updatedReplicas: upd.length, readyReplicas: ready, availableReplicas: ready, unavailableReplicas: Math.max(0, d.spec.replicas - ready) };
    const avail = ready >= d.spec.replicas - pct(d.spec.strategy?.rollingUpdate?.maxUnavailable, d.spec.replicas, false);
    const done = upd.length === d.spec.replicas && pods.length === d.spec.replicas && upd.filter(isReady).length === d.spec.replicas;
    s.conditions = [
      { type: "Available", status: avail ? "True" : "False", reason: avail ? "MinimumReplicasAvailable" : "MinimumReplicasUnavailable", message: avail ? "Deployment has minimum availability." : "Deployment does not have minimum availability." },
      { type: "Progressing", status: "True", reason: done ? "NewReplicaSetAvailable" : "ReplicaSetUpdated", message: `ReplicaSet "${d.metadata.name}-${h}" ${done ? "has successfully progressed" : "is progressing"}.` },
    ];
    if (JSON.stringify(s) !== JSON.stringify(d.status)) { d.status = s; save(d); }
  }

  // ----------------------------------------------------- daemon sets --
  // One pod per worker that the pods may run on (nodeSelector, taints).
  // Its pods tolerate what a node's trouble brings (not-ready, unreachable,
  // unschedulable), so a cordoned or drained node keeps them.
  const DS_TOLERATIONS = [NOT_READY, UNREACHABLE].map((key) => ({ key, operator: "Exists", effect: "NoExecute" })).concat([{ key: "node.kubernetes.io/unschedulable", operator: "Exists", effect: "NoSchedule" }]);
  function syncDaemonSet(ds) {
    const tmpl = { ...ds.spec.template.spec, tolerations: [...(ds.spec.template.spec.tolerations ?? []), ...DS_TOLERATIONS] };
    const hashNow = hash(JSON.stringify(ds.spec.template));
    const fits = (n) => (!tmpl.nodeSelector || matches(tmpl.nodeSelector, n.metadata.labels)) && !(n.spec.taints ?? []).some((x) => (x.effect === "NoSchedule" || x.effect === "NoExecute") && !tolerates({ spec: tmpl }, x));
    const nodes = WORKERS.map((w) => get("Node", null, w)).filter(fits).map((n) => n.metadata.name);
    const pods = owned("Pod", ds).filter(live);
    let unavailable = pods.filter((p) => !isReady(p)).length;
    for (const n of nodes) {
      const mine = pods.filter((p) => p.spec.nodeName === n);
      if (!mine.length) {
        const p = obj("Pod", `${ds.metadata.name}-${rand(5)}`, ds.metadata.namespace, defaults("Pod", structuredClone(tmpl)));
        p.spec.nodeName = n;
        p.metadata.labels = { ...ds.spec.template.metadata?.labels, "controller-revision-hash": hashNow };
        p.metadata.ownerReferences = ownerRef(ds);
        p.status = { phase: "Pending", conditions: [{ type: "PodScheduled", status: "True" }] };
        save(p);
        event(ds, "Normal", "SuccessfulCreate", `Created pod: ${p.metadata.name}`);
        continue;
      }
      // A rolling update: replace an outdated pod while few enough are down.
      const old = mine.find((p) => p.metadata.labels?.["controller-revision-hash"] !== hashNow);
      if (old && unavailable < intOrPct(ds.spec.updateStrategy?.rollingUpdate?.maxUnavailable ?? 1, nodes.length) && ds.spec.updateStrategy?.type !== "OnDelete") {
        unavailable++;
        del("Pod", old.metadata.namespace, old.metadata.name);
        event(ds, "Normal", "SuccessfulDelete", `Deleted pod: ${old.metadata.name}`);
      }
    }
    for (const p of pods.filter((x) => !nodes.includes(x.spec.nodeName))) { del("Pod", p.metadata.namespace, p.metadata.name); event(ds, "Normal", "SuccessfulDelete", `Deleted pod: ${p.metadata.name} (it no longer fits its node)`); }
    const all = owned("Pod", ds).filter(live);
    const s = { desiredNumberScheduled: nodes.length, currentNumberScheduled: all.filter((p) => nodes.includes(p.spec.nodeName)).length, numberMisscheduled: all.filter((p) => !nodes.includes(p.spec.nodeName)).length, numberReady: all.filter(isReady).length, updatedNumberScheduled: all.filter((p) => p.metadata.labels?.["controller-revision-hash"] === hashNow).length, numberAvailable: all.filter(isReady).length, observedGeneration: ds.metadata.generation ?? 1 };
    s.numberUnavailable = Math.max(0, s.desiredNumberScheduled - s.numberAvailable);
    if (JSON.stringify(s) !== JSON.stringify(ds.status)) { ds.status = s; save(ds); }
  }

  // -------------------------------------------------------------- jobs --
  // Run pods to completion: `completions` successes, `parallelism` at a
  // time; more than `backoffLimit` failures (failed pods, or restarts with
  // OnFailure) fails the Job. A failed pod is retried after a back-off.
  function syncJob(j) {
    const cond = (t) => j.status?.conditions?.some((c) => c.type === t && c.status === "True");
    const pods = owned("Pod", j);
    const succeeded = pods.filter((p) => p.status.phase === "Succeeded").length;
    const failed = pods.filter((p) => p.status.phase === "Failed").length + pods.reduce((a, p) => a + (p.spec.restartPolicy === "OnFailure" ? (p.status.containerStatuses ?? []).reduce((x, c) => x + (c.restartCount ?? 0), 0) : 0), 0);
    const active = pods.filter((p) => live(p) && !["Succeeded", "Failed"].includes(p.status.phase));
    const s = { ...(j.status ?? {}) };
    s.startTime ??= iso(now());
    if (!cond("Complete") && !cond("Failed")) {
      if (failed > j.spec.backoffLimit) {
        s.conditions = [{ type: "FailureTarget", status: "True", reason: "BackoffLimitExceeded", message: "Job has reached the specified backoff limit" }, { type: "Failed", status: "True", reason: "BackoffLimitExceeded", message: "Job has reached the specified backoff limit", lastTransitionTime: iso(now()) }];
        for (const p of active) del("Pod", p.metadata.namespace, p.metadata.name);
        event(j, "Warning", "BackoffLimitExceeded", "Job has reached the specified backoff limit", "job-controller");
      } else if (succeeded >= j.spec.completions) {
        s.conditions = [{ type: "SuccessCriteriaMet", status: "True", reason: "CompletionsReached", message: "Reached expected number of succeeded pods" }, { type: "Complete", status: "True", reason: "CompletionsReached", message: "Reached expected number of succeeded pods", lastTransitionTime: iso(now()) }];
        s.completionTime = iso(now());
        event(j, "Normal", "Completed", "Job completed", "job-controller");
      } else if (!j.spec.suspend && !retryAt.has(j.metadata.uid)) {
        const want = Math.min(j.spec.parallelism, j.spec.completions - succeeded) - active.length;
        // A failure since the last pod: wait before the next (10 s, doubling, in a real cluster; 1 s here).
        if (want > 0 && failed > (s.failed ?? 0)) retryAt.set(j.metadata.uid, now() + Math.min(8000, 1000 * 2 ** Math.max(0, failed - 1)));
        else for (let i = 0; i < want; i++) {
          const p = obj("Pod", `${j.metadata.name}-${rand(5)}`, j.metadata.namespace, defaults("Pod", structuredClone(j.spec.template.spec)));
          p.metadata.labels = { ...j.spec.template.metadata?.labels };
          p.metadata.ownerReferences = ownerRef(j);
          p.status = { phase: "Pending", conditions: [] };
          save(p);
          event(j, "Normal", "SuccessfulCreate", `Created pod: ${p.metadata.name}`, "job-controller");
        }
      }
    }
    const nowActive = owned("Pod", j).filter((p) => live(p) && !["Succeeded", "Failed"].includes(p.status.phase));
    Object.assign(s, { active: nowActive.length, ready: nowActive.filter(isReady).length, succeeded, failed, terminating: owned("Pod", j).filter((p) => !live(p)).length });
    if (!s.active) delete s.active;
    if (JSON.stringify(s) !== JSON.stringify(j.status)) { j.status = s; save(j); }
  }
  // CronJobs: a Job at each scheduled minute (UTC), checked every tick.
  function syncCronJob(cj, t) {
    const match = cronParse(cj.spec.schedule);
    if (!match) return;
    const jobs = owned("Job", cj);
    const finished = (j) => j.status?.conditions?.find((c) => (c.type === "Complete" || c.type === "Failed") && c.status === "True")?.type;
    const active = jobs.filter((j) => !finished(j));
    const minute = Math.floor(t / 60000) * 60000;
    const last = Date.parse(cj.status?.lastScheduleTime ?? cj.metadata.creationTimestamp);
    let due = null;
    for (let m = minute; m > last && m > minute - 100 * 60000; m -= 60000) if (match(new Date(m))) { due = m; break; }
    const s = { ...(cj.status ?? {}) };
    const seen = cronSeen.get(cj.metadata.uid) ?? new Set();
    cronSeen.set(cj.metadata.uid, seen);
    for (const j of jobs) if (finished(j) && !seen.has(j.metadata.uid)) {
      event(cj, "Normal", "SawCompletedJob", `Saw completed job: ${j.metadata.name}, condition: ${finished(j)}`, "cronjob-controller");
      seen.add(j.metadata.uid);
      if (finished(j) === "Complete") s.lastSuccessfulTime = j.status.completionTime;
    }
    if (due !== null && !cj.spec.suspend && (cj.spec.startingDeadlineSeconds == null || t - due <= cj.spec.startingDeadlineSeconds * 1000)) {
      s.lastScheduleTime = iso(due);
      if (cj.spec.concurrencyPolicy === "Forbid" && active.length) event(cj, "Normal", "JobAlreadyActive", "Not starting job because prior execution is running and concurrency policy is Forbid", "cronjob-controller");
      else {
        if (cj.spec.concurrencyPolicy === "Replace") for (const j of active) { del("Job", j.metadata.namespace, j.metadata.name); event(cj, "Normal", "SuccessfulDelete", `Deleted job ${j.metadata.name}`, "cronjob-controller"); }
        const name = `${cj.metadata.name}-${Math.floor(due / 60000)}`;
        if (!get("Job", cj.metadata.namespace, name)) {
          const r = apply({ apiVersion: "batch/v1", kind: "Job", metadata: { name, namespace: cj.metadata.namespace, labels: cj.spec.jobTemplate.metadata?.labels, annotations: { "cronjob.kubernetes.io/instantiate": "", "batch.kubernetes.io/cronjob-scheduled-timestamp": iso(due) } }, spec: structuredClone(cj.spec.jobTemplate.spec) }, { namespace: cj.metadata.namespace, mode: "create" });
          if (r.obj) { r.obj.metadata.ownerReferences = ownerRef(cj); save(r.obj); event(cj, "Normal", "SuccessfulCreate", `Created job ${name}`, "cronjob-controller"); }
        }
      }
    }
    // History limits.
    for (const [type, keep] of [["Complete", cj.spec.successfulJobsHistoryLimit], ["Failed", cj.spec.failedJobsHistoryLimit]]) {
      const done = owned("Job", cj).filter((j) => finished(j) === type).sort((a, b) => a.metadata.creationTimestamp.localeCompare(b.metadata.creationTimestamp));
      for (const j of done.slice(0, Math.max(0, done.length - keep))) { del("Job", j.metadata.namespace, j.metadata.name); event(cj, "Normal", "SuccessfulDelete", `Deleted job ${j.metadata.name}`, "cronjob-controller"); }
    }
    s.active = owned("Job", cj).filter((j) => !finished(j)).map((j) => ({ kind: "Job", namespace: j.metadata.namespace, name: j.metadata.name, uid: j.metadata.uid }));
    if (!s.active.length) delete s.active;
    if (JSON.stringify(s) !== JSON.stringify(cj.status)) { cj.status = s; save(cj); }
  }

  function syncReplicaSet(rs) {
    // A pod relabelled out of the selector is let go: it keeps running,
    // without an owner, and a replacement starts.
    for (const p of owned("Pod", rs)) if (!matches(rs.spec.selector?.matchLabels ?? {}, p.metadata.labels)) {
      p.metadata.ownerReferences = p.metadata.ownerReferences.filter((r) => r.uid !== rs.metadata.uid);
      if (!p.metadata.ownerReferences.length) delete p.metadata.ownerReferences;
      save(p);
    }
    const pods = owned("Pod", rs).filter(live);
    const want = rs.spec.replicas ?? 1;
    for (let i = pods.length; i < want; i++) {
      const p = obj("Pod", `${rs.metadata.name}-${rand(5)}`, rs.metadata.namespace, defaults("Pod", structuredClone(rs.spec.template.spec)));
      p.metadata.labels = { ...rs.spec.template.metadata?.labels };
      p.metadata.ownerReferences = ownerRef(rs);
      p.status = { phase: "Pending", conditions: [] };
      save(p);
      event(rs, "Normal", "SuccessfulCreate", `Created pod: ${p.metadata.name}`);
    }
    if (pods.length > want) {
      const order = [...pods].sort((a, b) => (isReady(a) - isReady(b)) || (Date.parse(b.metadata.creationTimestamp) - Date.parse(a.metadata.creationTimestamp)));
      for (const p of order.slice(0, pods.length - want)) { del("Pod", p.metadata.namespace, p.metadata.name); event(rs, "Normal", "SuccessfulDelete", `Deleted pod: ${p.metadata.name}`); }
    }
    const all = owned("Pod", rs).filter(live);
    const s = { replicas: all.length, readyReplicas: all.filter(isReady).length, availableReplicas: all.filter(isReady).length, observedGeneration: rs.metadata.generation ?? 1 };
    if (JSON.stringify(s) !== JSON.stringify(rs.status)) { rs.status = s; save(rs); }
  }

  // ------------------------------------------------------------ storage --
  // A claim binds to an Available volume that fits (same class, enough
  // space, its access modes), or the class's provisioner makes one.
  function bindClaim(c) {
    if (c.status.phase === "Bound" || c.metadata.deletionTimestamp) return;
    const want = quantity(c.spec.resources.requests.storage), cls = c.spec.storageClassName ?? "";
    const fits = (v) => !v.metadata.deletionTimestamp && v.status.phase === "Available" && (v.spec.storageClassName ?? "") === cls && quantity(v.spec.capacity.storage) >= want && c.spec.accessModes.every((a) => v.spec.accessModes.includes(a)) && (!v.spec.claimRef || (v.spec.claimRef.name === c.metadata.name && v.spec.claimRef.namespace === c.metadata.namespace));
    let pv = c.spec.volumeName ? get("PersistentVolume", null, c.spec.volumeName) : list("PersistentVolume").filter(fits).sort((a, b) => quantity(a.spec.capacity.storage) - quantity(b.spec.capacity.storage))[0];
    if (c.spec.volumeName && pv && !fits(pv)) pv = null;
    if (!pv) {
      const sc = cls ? get("StorageClass", null, cls) : null;
      if (!sc) {
        const why = cls ? `storageclass.storage.k8s.io "${cls}" not found` : "no persistent volumes available for this claim and no storage class is set";
        if (c.status.message !== why) { c.status.message = why; save(c); event(c, "Warning", cls ? "ProvisioningFailed" : "FailedBinding", why); }
        return;
      }
      pv = obj("PersistentVolume", `pvc-${c.metadata.uid}`, null, { capacity: { storage: c.spec.resources.requests.storage }, accessModes: [...c.spec.accessModes], persistentVolumeReclaimPolicy: sc.reclaimPolicy ?? "Delete", storageClassName: cls, volumeMode: "Filesystem", csi: { driver: sc.provisioner, volumeHandle: `vol-${c.metadata.uid.slice(0, 8)}` } });
      pv.metadata.annotations = { "pv.kubernetes.io/provisioned-by": sc.provisioner };
      pv.status = { phase: "Available" };
      save(pv);
      event(c, "Normal", "ProvisioningSucceeded", `Successfully provisioned volume ${pv.metadata.name}`);
    }
    pv.spec.claimRef = { kind: "PersistentVolumeClaim", namespace: c.metadata.namespace, name: c.metadata.name, uid: c.metadata.uid };
    pv.status = { phase: "Bound" };
    save(pv);
    if (!volumes.has(`pv:${pv.metadata.name}`)) volumes.set(`pv:${pv.metadata.name}`, new Map());
    c.spec.volumeName = pv.metadata.name;
    c.status = { phase: "Bound", accessModes: [...pv.spec.accessModes], capacity: { storage: pv.spec.capacity.storage } };
    save(c);
  }
  // Claims and volumes being deleted go once nothing uses them; a released
  // volume is deleted (with its data) or kept, as its reclaim policy says.
  function releaseStorage() {
    for (const c of list("PersistentVolumeClaim")) {
      if (!c.metadata.deletionTimestamp) continue;
      if (list("Pod", c.metadata.namespace).some((p) => claimsOf(p).includes(c.metadata.name) && kubelet.has(p.metadata.uid))) continue;
      remove(c);
      const pv = c.spec.volumeName && get("PersistentVolume", null, c.spec.volumeName);
      if (!pv) continue;
      if (pv.spec.persistentVolumeReclaimPolicy === "Delete") { remove(pv); volumes.delete(`pv:${pv.metadata.name}`); }
      else { pv.status = { phase: "Released" }; save(pv); }
    }
    for (const pv of list("PersistentVolume")) {
      if (!pv.metadata.deletionTimestamp) continue;
      const c = pv.spec.claimRef && get("PersistentVolumeClaim", pv.spec.claimRef.namespace, pv.spec.claimRef.name);
      if (c && pv.status.phase === "Bound") continue;
      remove(pv); volumes.delete(`pv:${pv.metadata.name}`);
    }
  }

  // ---------------------------------------------------------- scheduler --
  function schedule(p) {
    if (p.spec.nodeName || !live(p)) return;
    // Its claims must exist and be bound; a ReadWriteOnce volume in use by
    // a pod ties this one to that pod's node.
    let only = null;
    for (const name of claimsOf(p)) {
      const c = get("PersistentVolumeClaim", p.metadata.namespace, name);
      const why = !c ? `persistentvolumeclaim "${name}" not found` : c.metadata.deletionTimestamp ? `persistentvolumeclaim "${name}" is being deleted` : c.status.phase !== "Bound" ? "pod has unbound immediate PersistentVolumeClaims" : null;
      if (why) {
        const msg = `0/${WORKERS.length + 1} nodes are available: ${why}. preemption: 0/${WORKERS.length + 1} nodes are available: ${WORKERS.length + 1} Preemption is not helpful for scheduling.`;
        if (p.status.conditions?.[0]?.message !== msg) { p.status.conditions = [{ type: "PodScheduled", status: "False", reason: "Unschedulable", message: msg }]; save(p); event(p, "Warning", "FailedScheduling", msg); }
        return;
      }
      if (c.status.accessModes?.some((a) => a === "ReadWriteOnce" || a === "ReadWriteOncePod")) {
        const user = list("Pod", p.metadata.namespace).find((x) => x !== p && live(x) && x.spec.nodeName && !down.has(x.spec.nodeName) && claimsOf(x).includes(name));
        if (user) only = user.spec.nodeName;
      }
    }
    // Why each worker can't take the pod (null: it can).
    const whyNot = (n) => {
      if (n.spec.unschedulable) return "were unschedulable";
      if (p.spec.nodeSelector && !matches(p.spec.nodeSelector, n.metadata.labels)) return "didn't match Pod's node affinity/selector";
      const taint = (n.spec.taints ?? []).find((x) => (x.effect === "NoSchedule" || x.effect === "NoExecute") && !tolerates(p, x));
      if (taint) return `had untolerated taint {${taint.key}: ${taint.value ?? ""}}`;
      // Requests must fit what the node has left.
      const want = podRequests(p.spec);
      if (want.cpu || want.mem) {
        const used = list("Pod").filter((x) => x !== p && x.spec.nodeName === n.metadata.name && live(x) && !["Succeeded", "Failed"].includes(x.status.phase)).map((x) => podRequests(x.spec)).reduce((a, b) => ({ cpu: a.cpu + b.cpu, mem: a.mem + b.mem }), { cpu: 0, mem: 0 });
        if (want.cpu && used.cpu + want.cpu > cpuMilli(n.status.allocatable.cpu)) return "Insufficient cpu";
        if (want.mem && used.mem + want.mem > quantity(n.status.allocatable.memory)) return "Insufficient memory";
      }
      if (only && n.metadata.name !== only) return "had volume node affinity conflict";
      return null;
    };
    const workers = WORKERS.map((n) => get("Node", null, n));
    const nodes = workers.filter((n) => !whyNot(n));
    if (!nodes.length) {
      const counts = new Map([["had untolerated taint {node-role.kubernetes.io/control-plane: }", 1]]);
      for (const n of workers) counts.set(whyNot(n), (counts.get(whyNot(n)) ?? 0) + 1);
      const why = `0/${WORKERS.length + 1} nodes are available: ${[...counts].map(([r, k]) => (r.startsWith("Insufficient") ? `${k} ${r}` : `${k} node(s) ${r}`)).join(", ")}. preemption: 0/${WORKERS.length + 1} nodes are available: ${WORKERS.length + 1} Preemption is not helpful for scheduling.`;
      if (p.status.conditions?.find((c) => c.type === "PodScheduled")?.message !== why) { p.status.conditions = [{ type: "PodScheduled", status: "False", reason: "Unschedulable", message: why }]; save(p); event(p, "Warning", "FailedScheduling", why); }
      return;
    }
    const load = (n) => list("Pod").filter((x) => x.spec.nodeName === n.metadata.name && live(x)).length;
    // Fewest pods first; then spread a deployment's pods across nodes.
    const sib = (n) => list("Pod", p.metadata.namespace).filter((x) => x.spec.nodeName === n.metadata.name && live(x) && x.metadata.ownerReferences?.[0]?.uid === p.metadata.ownerReferences?.[0]?.uid).length;
    const best = [...nodes].sort((a, b) => (sib(a) - sib(b)) || (load(a) - load(b)))[0];
    p.spec.nodeName = best.metadata.name;
    p.status.conditions = [{ type: "PodScheduled", status: "True" }];
    save(p);
    event(p, "Normal", "Scheduled", `Successfully assigned ${p.metadata.namespace}/${p.metadata.name} to ${best.metadata.name}`);
  }

  // ------------------------------------------------------------ kubelet --
  const track = (pr) => { ops.add(pr); pr.finally(() => ops.delete(pr)); return pr; };
  function startPod(p) {
    const node = p.spec.nodeName;
    const i = WORKERS.indexOf(node) + 1;
    p.status.hostIP = `172.18.0.${i + 2}`;
    p.status.podIP = `10.244.${i}.${podIp[node]++}`;
    p.status.podIPs = [{ ip: p.status.podIP }];
    p.status.startTime = iso(now());
    const kept = carry.get(p.metadata.uid) ?? [];
    carry.delete(p.metadata.uid);
    const ks = { pod: p, node, runner: runners[node], containers: p.spec.containers.map((c, i) => ({ spec: c, state: { waiting: { reason: "ContainerCreating" } }, restarts: kept[i] ?? 0, ready: false, logs: [], ports: [] })), stopped: false };
    kubelet.set(p.metadata.uid, ks);
    podStatus(ks);
    for (const c of ks.containers) track(pullAndRun(ks, c));
  }
  async function pullAndRun(ks, c) {
    const p = ks.pod;
    event(p, "Normal", "Pulling", `Pulling image "${c.spec.image}"`);
    const t0 = performance.now();
    const r = await engine.pull(c.spec.image);
    if (ks.stopped) return;
    if (r.error) {
      c.pullFails = (c.pullFails ?? 0) + 1;
      c.state = { waiting: { reason: c.pullFails > 1 ? "ImagePullBackOff" : "ErrImagePull", message: r.error } };
      event(p, "Warning", "Failed", `Failed to pull image "${c.spec.image}": ${r.error}`);
      if (c.pullFails > 1) event(p, "Normal", "BackOff", `Back-off pulling image "${c.spec.image}"`);
      podStatus(ks);
      setTimeout(() => { if (!ks.stopped) track(pullAndRun(ks, c)); }, Math.min(20_000, 2000 * c.pullFails));
      return;
    }
    c.image = r.image;
    event(p, "Normal", "Pulled", `Successfully pulled image "${c.spec.image}" in ${Math.round(performance.now() - t0)}ms. Image size: ${r.image.disk?.length ?? 0} bytes.`);
    await runContainer(ks, c);
  }

  function containerEnv(p, spec) {
    const env = {};
    const ns = p.metadata.namespace;
    // A ConfigMap's or Secret's keys as strings (a Secret's are base64).
    const source = (kind, name, optional) => {
      const x = get(kind, ns, name);
      if (!x) { if (optional) return null; throw new Error(`${kind.toLowerCase()} "${name}" not found`); }
      return kind === "Secret" ? Object.fromEntries(Object.entries(x.data ?? {}).map(([k, v]) => [k, dec.decode(fromB64(v))])) : x.data ?? {};
    };
    for (const ef of spec.envFrom ?? []) {
      const r = ef.configMapRef ?? ef.secretRef;
      if (!r) continue;
      const d = source(ef.configMapRef ? "ConfigMap" : "Secret", r.name, r.optional);
      for (const [k, v] of Object.entries(d ?? {})) env[(ef.prefix ?? "") + k] = String(v);
    }
    for (const e of spec.env ?? []) {
      if ("value" in e) env[e.name] = String(e.value).replace(/\$\((\w+)\)/g, (m, k) => env[k] ?? m);
      else if (e.valueFrom?.configMapKeyRef || e.valueFrom?.secretKeyRef) {
        const kind = e.valueFrom.configMapKeyRef ? "ConfigMap" : "Secret", r = e.valueFrom.configMapKeyRef ?? e.valueFrom.secretKeyRef;
        const d = source(kind, r.name, r.optional);
        if (d && !(r.key in d) && !r.optional) throw new Error(`couldn't find key ${r.key} in ${kind} ${ns}/${r.name}`);
        if (d && r.key in d) env[e.name] = String(d[r.key]);
      } else if (e.valueFrom?.fieldRef) {
        const f = e.valueFrom.fieldRef.fieldPath;
        env[e.name] = { "metadata.name": p.metadata.name, "metadata.namespace": p.metadata.namespace, "status.podIP": p.status.podIP, "spec.nodeName": p.spec.nodeName, "status.hostIP": p.status.hostIP }[f] ?? "";
      }
    }
    // Service links, as the kubelet sets them.
    for (const s of list("Service", p.metadata.namespace)) {
      const n = s.metadata.name.toUpperCase().replace(/-/g, "_");
      env[`${n}_SERVICE_HOST`] ??= s.spec.clusterIP;
      env[`${n}_SERVICE_PORT`] ??= String(s.spec.ports[0].port);
    }
    return env;
  }

  // A container's mounts (see runtime.js): the volume's files are read at
  // each task, so a ConfigMap or Secret change reaches mounted files (not
  // env, and not a subPath mount, which is copied once, as in Kubernetes).
  function mountsFor(p, spec) {
    const ns = p.metadata.namespace;
    const out = [];
    for (const m of spec.volumeMounts ?? []) {
      const v = (p.spec.volumes ?? []).find((x) => x.name === m.name);
      const sub = (m.subPath ?? "").replace(/^\/+|\/+$/g, "");
      let load, save = null;
      if (v.configMap || v.secret) {
        const kind = v.configMap ? "ConfigMap" : "Secret", name = v.configMap?.name ?? v.secret.secretName, r = v.configMap ?? v.secret;
        const files = () => {
          const x = get(kind, ns, name);
          if (!x) { if (r.optional) return new Map(); throw new Error(`MountVolume.SetUp failed for volume "${v.name}" : ${kind.toLowerCase()} "${name}" not found`); }
          const val = (k) => (kind === "Secret" ? fromB64(x.data[k]) : enc.encode(x.data[k]));
          const keys = r.items ? r.items : Object.keys(x.data ?? {}).map((k) => ({ key: k, path: k }));
          const f = new Map();
          for (const it of keys) {
            if (!(it.key in (x.data ?? {}))) { if (r.optional) continue; throw new Error(`MountVolume.SetUp failed for volume "${v.name}" : configmap references non-existent config key: ${it.key}`); }
            f.set(it.path, val(it.key));
          }
          return f;
        };
        files();
        if (sub) {
          const once = files().get(sub);
          if (!once) throw new Error(`failed to prepare subPath for volumeMount "${m.name}" of container "${spec.name}": no key "${sub}" in ${kind.toLowerCase()} "${name}"`);
          out.push({ path: m.mountPath, file: true, load: () => once });
          continue;
        }
        load = files;
      } else {
        let key;
        if (v.emptyDir) key = `empty:${p.metadata.uid}:${v.name}`;
        else {
          const c = get("PersistentVolumeClaim", ns, v.persistentVolumeClaim.claimName);
          if (!c?.spec.volumeName) throw new Error(`persistentvolumeclaim "${v.persistentVolumeClaim.claimName}" is not bound`);
          key = `pv:${c.spec.volumeName}`;
        }
        if (!volumes.has(key)) volumes.set(key, new Map());
        const vol = volumes.get(key), pre = sub ? sub + "/" : "";
        load = () => { const f = new Map(); for (const [k, d] of vol) if (k.startsWith(pre)) f.set(k.slice(pre.length), d); return f; };
        if (!m.readOnly && !v.persistentVolumeClaim?.readOnly) save = ({ put, del }) => { for (const k of del) vol.delete(pre + k); for (const [k, d] of put) vol.set(pre + k, d); };
      }
      out.push({ path: m.mountPath, load, save });
    }
    return out;
  }

  async function runContainer(ks, c) {
    const p = ks.pod;
    if (ks.stopped) return;
    let env, mounts;
    try { env = containerEnv(p, c.spec); } catch (e) {
      c.state = { waiting: { reason: "CreateContainerConfigError", message: e.message } };
      event(p, "Warning", "Failed", `Error: ${e.message}`);
      podStatus(ks);
      c.backoffUntil = now() + 5000;
      return;
    }
    const blocked = attachBlock(p);
    if (blocked) {
      c.state = { waiting: { reason: "ContainerCreating" } };
      if (!ks.attachFailed) event(p, "Warning", "FailedAttachVolume", blocked.msg, "attachdetach-controller");
      ks.attachFailed = blocked.claim.spec.volumeName;
      podStatus(ks);
      c.backoffUntil = now() + 1000;
      return;
    }
    if (ks.attachFailed) { event(p, "Normal", "SuccessfulAttachVolume", `AttachVolume.Attach succeeded for volume "${ks.attachFailed}"`, "attachdetach-controller"); ks.attachFailed = null; }
    try { mounts = mountsFor(p, c.spec); } catch (e) {
      c.state = { waiting: { reason: "ContainerCreating" } };
      event(p, "Warning", "FailedMount", e.message);
      podStatus(ks);
      c.backoffUntil = now() + 3000;
      return;
    }
    const cfg = c.image.config;
    const argv = c.spec.command ? [...c.spec.command, ...(c.spec.args ?? [])] : [...cfg.entrypoint, ...(c.spec.args ?? cfg.cmd)];
    c.ports = [...new Set([...(c.spec.ports ?? []).map((x) => x.containerPort), ...cfg.exposed])];
    if (c.ports.length) env.PORT ??= String(c.ports[0]);
    c.argv = argv;
    // A process gets a runner of its own (its own worker in the page), so
    // deleting the pod can stop it without touching the node's other tasks.
    const runner = c.ports.length || !forkRunner ? ks.runner : forkRunner(ks.node);
    c.proc = runner;
    c.ct = makeContainer({ node: runner, image: c.image, env, workdir: c.spec.workingDir, hostname: p.metadata.name, mounts });
    event(p, "Normal", "Created", `Created container ${c.spec.name}`);
    const started = iso(now());
    c.state = { running: { startedAt: started } };
    event(p, "Normal", "Started", `Started container ${c.spec.name}`);
    podStatus(ks);
    if (c.ports.length) {
      // A server: one check request; ready if it answers.
      const probe = c.spec.readinessProbe?.httpGet ?? c.spec.startupProbe?.httpGet ?? null;
      const res = await cgiRequest(c.ct, argv, { method: "GET", url: `http://${p.status.podIP}:${c.ports[0]}${probe?.path ?? "/"}`, headers: [["user-agent", "kube-probe/1.34"], ["host", `${p.status.podIP}:${c.ports[0]}`]] }, { serverName: p.status.podIP, serverPort: c.ports[0], remoteAddr: p.status.hostIP });
      if (ks.stopped) return;
      addLogs(c, res.stderr);
      if (res.failed || (probe && (res.status < 200 || res.status >= 400))) {
        addLogs(c, enc.encode(`[kubelet] start check GET ${probe?.path ?? "/"} failed: ${res.failed ? dec.decode(res.body).trim() : "HTTP " + res.status}\n`));
        return exited(ks, c, res.code || 1, started);
      }
      c.ready = true;
      c.fails = { liveness: 0, readiness: 0 };
      const pr = c.spec.livenessProbe ?? c.spec.readinessProbe;
      c.probeAt = pr ? now() + 1000 * Math.max(1, pr.initialDelaySeconds ?? 0, c.spec.livenessProbe && c.spec.readinessProbe ? Math.min(c.spec.livenessProbe.periodSeconds ?? 10, c.spec.readinessProbe.periodSeconds ?? 10) : pr.periodSeconds ?? 10) : 0;
      podStatus(ks);
      return;
    }
    // A process: one long task.
    c.ready = true;
    podStatus(ks);
    const r = await c.ct.exec(argv, new Uint8Array(), { service: true });
    if (runner !== ks.runner) runner.terminate();
    c.proc = null;
    if (ks.stopped) return;
    addLogs(c, r.stdout); addLogs(c, r.stderr);
    exited(ks, c, r.code, started);
  }
  // The kubelet's probes, every periodSeconds: readiness takes a container
  // out of its Services' endpoints after failureThreshold failures (and puts
  // it back on a success); liveness restarts it. httpGet runs one request,
  // exec a command in the container.
  async function probe(ks, c) {
    c.probing = true;
    const p = ks.pod;
    try {
      for (const kind of ["liveness", "readiness"]) {
        const pr = c.spec[kind + "Probe"];
        if (!pr || ks.stopped || !c.ct) continue;
        let ok, why;
        if (pr.exec) {
          const r = await c.ct.exec(pr.exec.command ?? [], new Uint8Array(), { timeMs: 1000 * (pr.timeoutSeconds ?? 5) });
          ok = r.code === 0;
          why = `command ${JSON.stringify((pr.exec.command ?? []).join(" "))} exited with ${r.code}: ${dec.decode(r.stdout).trim() || dec.decode(r.stderr).trim()}`;
        } else {
          const port = typeof pr.httpGet.port === "number" ? pr.httpGet.port : (c.spec.ports ?? []).find((x) => x.name === pr.httpGet.port)?.containerPort ?? c.ports[0];
          const url = `http://${p.status.podIP}:${port}${pr.httpGet.path ?? "/"}`;
          const res = await cgiRequest(c.ct, c.argv, { method: "GET", url, headers: [["user-agent", "kube-probe/1.34"], ["host", `${p.status.podIP}:${port}`]] }, { serverName: p.status.podIP, serverPort: port, remoteAddr: p.status.hostIP });
          ok = !res.failed && res.status >= 200 && res.status < 400;
          why = res.failed ? `Get "${url}": ${dec.decode(res.body).trim()}` : `HTTP probe failed with statuscode: ${res.status}`;
        }
        if (ks.stopped) return;
        const k = kind === "liveness" ? "Liveness" : "Readiness";
        if (ok) {
          c.fails[kind] = 0;
          if (kind === "readiness" && !c.ready) { c.ready = true; podStatus(ks); }
          continue;
        }
        c.fails[kind]++;
        event(p, "Warning", "Unhealthy", `${k} probe failed: ${why}`);
        if (c.fails[kind] < (pr.failureThreshold ?? 3)) continue;
        if (kind === "readiness") { if (c.ready) { c.ready = false; podStatus(ks); } continue; }
        // Liveness: kill the container; it starts again from its image.
        event(p, "Normal", "Killing", `Container ${c.spec.name} failed liveness probe, will be restarted`);
        c.last = { terminated: { exitCode: 137, reason: "Error", startedAt: c.state.running?.startedAt, finishedAt: iso(now()) } };
        c.restarts++;
        c.ready = false; c.ct = null; c.probeAt = 0;
        c.state = { waiting: { reason: "ContainerCreating" } };
        podStatus(ks);
        track(runContainer(ks, c));
        return;
      }
    } finally {
      c.probing = false;
      if (c.probeAt) c.probeAt = now() + 1000 * Math.min(...["livenessProbe", "readinessProbe"].map((k) => c.spec[k]?.periodSeconds ?? (c.spec[k] ? 10 : Infinity)));
    }
  }
  function exited(ks, c, code, started) {
    const p = ks.pod;
    c.ready = false;
    c.last = { terminated: { exitCode: code, reason: code === 0 ? "Completed" : "Error", startedAt: started, finishedAt: iso(now()) } };
    const policy = p.spec.restartPolicy ?? "Always";
    const restart = policy === "Always" || (policy === "OnFailure" && code !== 0);
    if (!restart) { c.state = c.last; c.done = true; podStatus(ks); return; }
    c.restarts++;
    const wait = Math.min(40_000, 2500 * 2 ** Math.min(4, c.restarts - 1));
    c.state = { waiting: { reason: "CrashLoopBackOff", message: `back-off ${Math.round(wait / 1000)}s restarting failed container=${c.spec.name} pod=${p.metadata.name}` } };
    event(p, "Warning", "BackOff", `Back-off restarting failed container ${c.spec.name} in pod ${p.metadata.name}`);
    c.backoffUntil = now() + wait;
    podStatus(ks);
  }
  // A container's log: [time, line, seq]; seq orders lines across pods.
  let logSeq = 0;
  const logListeners = new Set();
  function addLogs(c, bytes) {
    if (!bytes?.length) return;
    const t = iso(now());
    for (const l of dec.decode(bytes).replace(/\n$/, "").split("\n")) c.logs.push([t, l, ++logSeq]);
    if (c.logs.length > 2000) c.logs.splice(0, c.logs.length - 2000);
    for (const f of logListeners) f(c);
  }
  function podStatus(ks) {
    const p = ks.pod;
    if (!get("Pod", p.metadata.namespace, p.metadata.name)) return;
    const cs = ks.containers.map((c) => ({ name: c.spec.name, image: c.spec.image, imageID: c.image?.id ?? "", ready: c.ready, restartCount: c.restarts, started: !!c.state.running, state: c.state, ...(c.last ? { lastState: c.last } : {}) }));
    const ready = cs.every((c) => c.ready);
    const done = ks.containers.every((c) => c.done);
    p.status.phase = done ? (ks.containers.every((c) => c.state.terminated?.exitCode === 0) ? "Succeeded" : "Failed") : ks.containers.some((c) => c.state.running || c.restarts) ? "Running" : "Pending";
    p.status.containerStatuses = cs;
    p.status.conditions = [
      { type: "PodScheduled", status: "True" },
      { type: "Initialized", status: "True" },
      { type: "ContainersReady", status: ready ? "True" : "False" },
      { type: "Ready", status: ready ? "True" : "False" },
    ];
    save(p);
  }
  function stopPod(p) {
    const ks = kubelet.get(p.metadata.uid);
    if (!ks) return;
    ks.stopped = true;
    for (const c of ks.containers) { c.ready = false; if (c.proc && c.proc !== ks.runner) c.proc.terminate(); }
    p.status.conditions = (p.status.conditions ?? []).map((c) => (c.type === "Ready" || c.type === "ContainersReady" ? { ...c, status: "False" } : c));
  }

  // ---------------------------------------------- endpoints and gateway --
  function syncEndpoints(s) {
    if (!s.spec.selector) return;
    const pods = list("Pod", s.metadata.namespace).filter((p) => matches(s.spec.selector, p.metadata.labels) && live(p) && p.status.podIP);
    const addr = (p) => ({ ip: p.status.podIP, nodeName: p.spec.nodeName, targetRef: { kind: "Pod", name: p.metadata.name, namespace: p.metadata.namespace, uid: p.metadata.uid } });
    const ready = pods.filter(isReady).map(addr), notReady = pods.filter((p) => !isReady(p)).map(addr);
    const subsets = ready.length || notReady.length ? [{ ...(ready.length ? { addresses: ready } : {}), ...(notReady.length ? { notReadyAddresses: notReady } : {}), ports: s.spec.ports.map((p) => ({ name: p.name, port: typeof p.targetPort === "number" ? p.targetPort : p.port, protocol: p.protocol })) }] : [];
    let ep = get("Endpoints", s.metadata.namespace, s.metadata.name);
    if (!ep) { ep = obj("Endpoints", s.metadata.name, s.metadata.namespace); delete ep.spec; delete ep.status; ep.metadata.labels = s.metadata.labels; ep.subsets = []; }
    if (JSON.stringify(ep.subsets) !== JSON.stringify(subsets)) { ep.subsets = subsets; save(ep); }
  }
  function syncGateway(g) {
    const gc = get("GatewayClass", null, g.spec.gatewayClassName);
    const ours = gc?.spec.controllerName === "lab.dev/gateway-controller";
    const routes = list("HTTPRoute").filter((r) => routeParents(r).some((x) => x.gw === g && x.ok));
    const s = structuredClone(g.status ?? {});
    if (ours) {
      s.addresses = g.status?.addresses ?? [{ type: "IPAddress", value: `172.18.255.${gwIp++}` }];
      s.conditions = [{ type: "Accepted", status: "True", reason: "Accepted", message: "accepted by the lab gateway controller" }, { type: "Programmed", status: "True", reason: "Programmed", message: "listening in the page" }];
      s.listeners = g.spec.listeners.map((l) => ({ name: l.name, supportedKinds: [{ group: "gateway.networking.k8s.io", kind: "HTTPRoute" }], attachedRoutes: routes.filter((r) => routeParents(r).some((x) => x.gw === g && x.ok && (!x.ref.sectionName || x.ref.sectionName === l.name))).length, conditions: [{ type: "Programmed", status: l.protocol === "HTTP" ? "True" : "False", reason: l.protocol === "HTTP" ? "Programmed" : "UnsupportedProtocol" }] }));
    } else {
      s.conditions = [{ type: "Accepted", status: "Unknown", reason: "Pending", message: gc ? `GatewayClass "${gc.metadata.name}" is not handled by the lab controller` : `GatewayClass "${g.spec.gatewayClassName}" not found` }];
    }
    if (JSON.stringify(s) !== JSON.stringify(g.status)) { g.status = s; save(g); }
  }
  // The gateways an HTTPRoute attaches to: [{ ref, gw, ok, reason }].
  function routeParents(r) {
    return (r.spec.parentRefs ?? []).map((ref) => {
      const gw = get("Gateway", ref.namespace ?? r.metadata.namespace, ref.name);
      if (!gw) return { ref, gw: null, ok: false, reason: "NoMatchingParent" };
      const ls = gw.spec.listeners.filter((l) => !ref.sectionName || l.name === ref.sectionName);
      const allowed = ls.some((l) => {
        const from = l.allowedRoutes?.namespaces?.from ?? "Same";
        if (from === "All") return true;
        if (from === "Same") return gw.metadata.namespace === r.metadata.namespace;
        const sel = l.allowedRoutes.namespaces.selector?.matchLabels;
        return matches(sel, get("Namespace", null, r.metadata.namespace)?.metadata.labels);
      });
      return { ref, gw, ok: allowed && ls.length > 0, reason: ls.length ? (allowed ? "Accepted" : "NotAllowedByListeners") : "NoMatchingListenerHostname" };
    });
  }
  function syncRoute(r) {
    const parents = routeParents(r).map(({ ref, ok, reason }) => {
      const missing = (r.spec.rules ?? []).flatMap((x) => x.backendRefs ?? []).filter((b) => !get("Service", b.namespace ?? r.metadata.namespace, b.name));
      return { parentRef: ref, controllerName: "lab.dev/gateway-controller", conditions: [{ type: "Accepted", status: ok ? "True" : "False", reason }, { type: "ResolvedRefs", status: missing.length ? "False" : "True", reason: missing.length ? "BackendNotFound" : "ResolvedRefs", ...(missing.length ? { message: `service "${missing[0].name}" not found` } : {}) }] };
    });
    if (JSON.stringify(parents) !== JSON.stringify(r.status?.parents)) { r.status = { parents }; save(r); }
  }

  // Serve a request at a pod IP and port: { res } or { refused }.
  async function serveAt(p, port, req, from) {
    const ks = kubelet.get(p.metadata.uid);
    const c = ks?.containers.find((x) => x.ports.includes(port));
    if (!ks || !c || ks.stopped || !c.state.running || !c.ct) return { refused: true };
    const res = await cgiRequest(c.ct, c.argv, req, { serverName: p.status.podIP, serverPort: port, remoteAddr: from });
    addLogs(c, res.stderr);
    if (res.failed) addLogs(c, enc.encode(`[kubelet] ${req.method} ${new URL(req.url).pathname}: ${dec.decode(res.body).trim()}\n`));
    return { res, pod: p };
  }

  // Wait until the controllers and kubelets are idle (tests, scripts).
  async function settle(ms = 20_000) {
    const end = now() + ms;
    for (;;) {
      if (timer || dirty) await new Promise((r) => setTimeout(r, 0));
      if (ops.size) await Promise.race([Promise.allSettled([...ops]), new Promise((r) => setTimeout(r, 200))]);
      const busy = dirty || timer || ops.size || list("Pod").some((p) => p.metadata.deletionTimestamp && !down.has(p.spec.nodeName)) || list("Namespace").some((n) => n.metadata.deletionTimestamp);
      if (!busy) return true;
      if (now() > end) return false;
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  boot();
  return {
    get, list, apply, del, save, event, settle, evict, nodeDown, nodeUp, isDown: (n) => down.has(n),
    // `docker restart`: down, then up again a moment later.
    async nodeRestart(n, ms = 1500) { const r = nodeDown(n); if (r.error) return r; await new Promise((res) => setTimeout(res, ms)); return nodeUp(n); }, serveAt, routeParents, isReady, kubelet, KINDS,
    logs(p, container) {
      const ks = kubelet.get(p.metadata.uid);
      const c = ks?.containers.find((x) => !container || x.spec.name === container);
      return c ? c.logs : null;
    },
    container(p, name) { const ks = kubelet.get(p.metadata.uid); return ks?.containers.find((x) => !name || x.spec.name === name) ?? null; },
    onChange(f) { listeners.add(f); return () => listeners.delete(f); },
    // Called with a container's kubelet state when its log grows.
    onLog(f) { logListeners.add(f); return () => logListeners.delete(f); },
    stop() { clearInterval(tick); clearTimeout(timer); for (const ks of kubelet.values()) ks.stopped = true; },
    templateHash: (t) => hash(JSON.stringify(t)),
    // A persistent volume's files and bytes used.
    volumeUsage(pv) { const v = volumes.get(`pv:${pv}`); if (!v) return null; let n = 0, b = 0; for (const d of v.values()) if (d) { n++; b += d.length; } return { files: n, bytes: b }; },
  };
}
