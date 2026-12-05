// A YAML linter for the lab: syntax (js-yaml's parser), a little style, and
// the mistakes people make in Kubernetes manifests (the checks kubectl and
// the API server would make, plus a few between the documents of one file).
// Page JavaScript. Used by the editor (as you type) and by `yamllint`.
//
// lintYaml(text) -> [{ line, col, severity: "error" | "warning", rule, message }]
// (line and col from 1), in file order.
import { load } from "../yaml.js";
import { KINDS } from "./cluster.js";

const DNS1123 = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const HOST = /^(\*\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;
const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isInt = (v) => Number.isInteger(v);
const indentOf = (l) => l.length - l.trimStart().length;
const blank = (l) => !l.trim() || l.trimStart().startsWith("#");

// The fields each object may have (as kubectl's strict validation would
// reject others); null: anything.
const TOP = ["apiVersion", "kind", "metadata", "spec", "status", "data", "binaryData", "stringData", "immutable", "type", "subsets"];
const META = ["name", "namespace", "labels", "annotations", "generateName", "finalizers", "ownerReferences", "uid", "resourceVersion", "creationTimestamp", "generation", "deletionTimestamp", "managedFields"];
const POD_SPEC = ["containers", "initContainers", "volumes", "restartPolicy", "nodeName", "nodeSelector", "serviceAccountName", "terminationGracePeriodSeconds", "hostname", "subdomain", "affinity", "tolerations", "securityContext", "imagePullSecrets", "dnsPolicy", "priorityClassName", "topologySpreadConstraints", "automountServiceAccountToken", "enableServiceLinks", "hostNetwork", "schedulerName", "activeDeadlineSeconds"];
const CONTAINER = ["name", "image", "command", "args", "env", "envFrom", "ports", "workingDir", "resources", "readinessProbe", "livenessProbe", "startupProbe", "volumeMounts", "imagePullPolicy", "securityContext", "lifecycle", "stdin", "tty", "terminationMessagePath", "terminationMessagePolicy"];
const SPEC = {
  Deployment: ["replicas", "selector", "template", "strategy", "minReadySeconds", "revisionHistoryLimit", "progressDeadlineSeconds", "paused"],
  ReplicaSet: ["replicas", "selector", "template", "minReadySeconds"],
  DaemonSet: ["selector", "template", "updateStrategy", "minReadySeconds", "revisionHistoryLimit"],
  Job: ["template", "completions", "parallelism", "backoffLimit", "activeDeadlineSeconds", "ttlSecondsAfterFinished", "completionMode", "suspend", "selector", "manualSelector", "podFailurePolicy", "backoffLimitPerIndex", "maxFailedIndexes"],
  CronJob: ["schedule", "jobTemplate", "concurrencyPolicy", "suspend", "successfulJobsHistoryLimit", "failedJobsHistoryLimit", "startingDeadlineSeconds", "timeZone"],
  Pod: POD_SPEC,
  Service: ["selector", "ports", "type", "clusterIP", "clusterIPs", "externalName", "sessionAffinity", "externalTrafficPolicy", "internalTrafficPolicy", "ipFamilies", "ipFamilyPolicy", "loadBalancerIP", "publishNotReadyAddresses", "externalIPs"],
  Gateway: ["gatewayClassName", "listeners", "addresses", "infrastructure"],
  HTTPRoute: ["parentRefs", "hostnames", "rules"],
  PersistentVolumeClaim: ["accessModes", "resources", "storageClassName", "volumeName", "volumeMode", "selector", "dataSource", "dataSourceRef", "volumeAttributesClassName"],
  PodDisruptionBudget: ["selector", "minAvailable", "maxUnavailable", "unhealthyPodEvictionPolicy"],
  PersistentVolume: ["capacity", "accessModes", "persistentVolumeReclaimPolicy", "storageClassName", "volumeMode", "claimRef", "mountOptions", "nodeAffinity", "hostPath", "local", "csi", "nfs"],
};
const TOP_OF = {
  ConfigMap: ["apiVersion", "kind", "metadata", "data", "binaryData", "immutable"],
  Secret: ["apiVersion", "kind", "metadata", "data", "stringData", "type", "immutable"],
  StorageClass: ["apiVersion", "kind", "metadata", "provisioner", "parameters", "reclaimPolicy", "volumeBindingMode", "allowVolumeExpansion", "mountOptions", "allowedTopologies"],
};
const VOLUME = ["name", "configMap", "secret", "persistentVolumeClaim", "emptyDir", "hostPath", "projected", "downwardAPI", "nfs", "csi", "ephemeral"];
const MOUNT = ["name", "mountPath", "subPath", "readOnly", "subPathExpr", "mountPropagation", "recursiveReadOnly"];
const ACCESS = ["ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod"];
const QTY = /^\d+(\.\d+)?(Ki|Mi|Gi|Ti|Pi|k|M|G|T|P)?$/;
const KEY = /^[-._a-zA-Z0-9]+$/;

// The line (from 0) where `path` starts in a block-style document, or the
// closest enclosing line found. `lines` is the document; flow style, anchors
// and multi-line scalars fall back to the enclosing key.
export function locate(lines, path) {
  let line = -1, col = -1, item = false, best = { line: 0, col: 0 };
  const next = (from) => { for (let j = from; j < lines.length; j++) if (!blank(lines[j])) return j; return -1; };
  for (const seg of path) {
    if (typeof seg === "number") {
      const first = next(line + 1);
      if (first < 0) return best;
      const d = indentOf(lines[first]);
      if (d < col || !/^\s*-(\s|$)/.test(lines[first])) return best;
      let n = -1, found = -1;
      for (let j = first; j < lines.length; j++) {
        if (blank(lines[j])) continue;
        const ind = indentOf(lines[j]);
        if (ind < d) break;
        if (ind === d) { if (!/^\s*-(\s|$)/.test(lines[j])) break; if (++n === seg) { found = j; break; } }
      }
      if (found < 0) return best;
      line = found;
      col = d + lines[found].slice(d).match(/^-\s*/)[0].length;
      item = true;
    } else {
      const want = new RegExp(`^(?:${seg.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}|"${seg.replace(/[.*+?^${}()|[\]\\/"]/g, "\\$&")}"|'${seg.replace(/[.*+?^${}()|[\]\\/']/g, "\\$&")}')\\s*:(\\s|$)`);
      let found = -1, at = 0;
      if (item && want.test(lines[line].slice(col))) { found = line; at = col; }
      else {
        const first = item ? line + 1 : next(line + 1);
        if (first < 0) return best;
        const d = item ? col : indentOf(lines[next(line + 1)]);
        if (!item && d <= col) return best;
        for (let j = first; j < lines.length; j++) {
          if (blank(lines[j])) continue;
          const ind = indentOf(lines[j]);
          if (ind < d) break;
          if (ind === d && want.test(lines[j].slice(d))) { found = j; at = d; break; }
        }
      }
      if (found < 0) return best;
      line = found; col = at; item = false;
    }
    best = { line, col };
  }
  return best;
}

export function lintYaml(text, { kinds = KINDS } = {}) {
  const out = [];
  const all = text.split("\n");
  const add = (line, col, severity, rule, message) => out.push({ line: line + 1, col: col + 1, severity, rule, message });

  // Style, on every line.
  if (text.includes("\r\n")) add(text.slice(0, text.indexOf("\r\n")).split("\n").length - 1, 0, "warning", "new-lines", "Windows line endings (CRLF); use LF");
  all.forEach((raw, i) => {
    const l = raw.replace(/\r$/, "");
    const m = /^( *)\t/.exec(l);
    if (m) add(i, m[1].length, "error", "indentation", "a tab in the indentation: YAML allows only spaces");
    else if (/[ \t]+$/.test(l) && l.trim()) add(i, l.replace(/[ \t]+$/, "").length, "warning", "trailing-spaces", "trailing spaces");
  });
  if (text.length && !text.endsWith("\n")) add(all.length - 1, all[all.length - 1].length, "warning", "new-line-at-end-of-file", "no new line at the end of the file");

  // The documents: split at `---` so one broken document does not hide the rest.
  const docs = [];
  let start = 0;
  for (let i = 0; i <= all.length; i++) {
    if (i === all.length || /^---(\s|$)/.test(all[i])) {
      const lines = all.slice(start, i);
      if (lines.some((l) => !blank(l) && !/^---(\s|$)/.test(l))) docs.push({ start, lines });
      start = i;
    }
  }
  const objects = [];
  for (const d of docs) {
    // The `---` line itself may carry content after it; js-yaml handles it.
    let v;
    try { v = load(d.lines.join("\n")); } catch (e) {
      const mark = e.mark ?? { line: 0, column: 0 };
      add(d.start + mark.line, mark.column, "error", "syntax", String(e.reason ?? e.message).replace(/^./, (c) => c.toLowerCase()));
      continue;
    }
    if (v == null) continue;
    objects.push({ ...d, v });
  }

  for (const d of objects) {
    const at = (path) => { const p = locate(d.lines, path); return [d.start + p.line, p.col]; };
    const err = (path, rule, message) => add(...at(path), "error", rule, message);
    const warn = (path, rule, message) => add(...at(path), "warning", rule, message);
    const o = d.v;
    if (!isMap(o)) { err([], "kubernetes", "a manifest is a mapping with apiVersion, kind and metadata"); continue; }
    // Not a Kubernetes manifest at all (some other YAML): only syntax and style apply.
    if (!("apiVersion" in o) && !("kind" in o)) continue;
    const unknown = (obj, path, allowed, where) => { if (isMap(obj)) for (const k of Object.keys(obj)) if (!allowed.includes(k)) warn([...path, k], "unknown-field", `unknown field "${k}" in ${where}${suggest(k, allowed)}`); };
    if (typeof o.kind !== "string" || !o.kind) { err(["kind"], "kubernetes", "kind is missing"); continue; }
    if (typeof o.apiVersion !== "string" || !o.apiVersion) err(["kind"], "kubernetes", "apiVersion is missing");
    const K = kinds[o.kind];
    if (!K) {
      const close = Object.keys(kinds).find((k) => k.toLowerCase() === o.kind.toLowerCase());
      warn(["kind"], "kind", close ? `kind "${o.kind}" should be "${close}" (kinds are case-sensitive)` : `the lab has no kind "${o.kind}" (it has ${Object.keys(kinds).filter((k) => !["Event", "Endpoints", "Node"].includes(k)).join(", ")})`);
    } else if (typeof o.apiVersion === "string" && !K.api.includes(o.apiVersion)) err(["apiVersion"], "api-version", `${o.kind} is in apiVersion ${K.api[0]}, not ${o.apiVersion}`);
    unknown(o, [], TOP_OF[o.kind] ?? TOP, o.kind);
    if (!isMap(o.metadata)) { err(["metadata"], "kubernetes", "metadata is missing"); continue; }
    unknown(o.metadata, ["metadata"], META, "metadata");
    const name = o.metadata.name;
    if (typeof name !== "string" || !name) err(["metadata"], "name", "metadata.name is missing");
    else if (!DNS1123.test(name) || name.length > 63) err(["metadata", "name"], "name", `"${name}" is not a valid name: lower-case letters, digits and "-", starting and ending with a letter or digit`);
    for (const f of ["labels", "annotations"]) if (o.metadata[f] != null) {
      if (!isMap(o.metadata[f])) err(["metadata", f], "kubernetes", `${f} is a mapping of strings`);
      else for (const [k, v] of Object.entries(o.metadata[f])) if (typeof v !== "string") err(["metadata", f, k], "string-value", `${f} values are strings: quote ${JSON.stringify(v)}`);
    }
    if (K && SPEC[o.kind]) {
      if (!isMap(o.spec)) { err(["kind"], "kubernetes", `${o.kind} needs a spec`); continue; }
      unknown(o.spec, ["spec"], SPEC[o.kind], `${o.kind} spec`);
    }
    const s = o.spec ?? {};

    const podSpec = (ps, path) => {
      if (!isMap(ps)) { err(path.slice(0, -1), "kubernetes", "the pod spec is missing"); return; }
      unknown(ps, path, POD_SPEC, "the pod spec");
      const ns = o.metadata.namespace ?? "default";
      const inFile = (kind, name) => objects.find((x) => isMap(x.v) && x.v.kind === kind && x.v.metadata?.name === name && (x.v.metadata?.namespace ?? "default") === ns);
      // A ConfigMap or Secret this file defines: does it have the key?
      const checkKey = (kind, name, key, p) => {
        const x = inFile(kind, name);
        if (!x || key == null) return;
        const keys = [...Object.keys(x.v.data ?? {}), ...Object.keys(x.v.stringData ?? {})];
        if (!keys.includes(key)) err(p, "reference", `${kind} "${name}" in this file has no key "${key}" (it has ${keys.join(", ") || "none"})`);
      };
      const vols = new Map();
      if (ps.volumes != null && !Array.isArray(ps.volumes)) err([...path, "volumes"], "kubernetes", "volumes is a list");
      (Array.isArray(ps.volumes) ? ps.volumes : []).forEach((v, j) => {
        const p = [...path, "volumes", j];
        if (!isMap(v) || typeof v.name !== "string" || !v.name) { err(p, "volume", "a volume needs a name"); return; }
        if (vols.has(v.name)) err([...p, "name"], "volume", `two volumes are named "${v.name}"`);
        vols.set(v.name, v);
        unknown(v, p, VOLUME, "a volume");
        const types = VOLUME.filter((k) => k !== "name" && k in v);
        if (types.length !== 1) { err(p, "volume", types.length ? `volume "${v.name}" has ${types.join(" and ")}: one type per volume` : `volume "${v.name}" needs a type: configMap, secret, persistentVolumeClaim or emptyDir`); return; }
        if (v.configMap && !v.configMap.name) err([...p, "configMap"], "volume", "configMap needs the ConfigMap's name");
        if (v.secret && !v.secret.secretName) err([...p, "secret"], "volume", v.secret.name ? `a secret volume names its Secret with secretName, not name` : "secret needs secretName");
        if (v.persistentVolumeClaim && !v.persistentVolumeClaim.claimName) err([...p, "persistentVolumeClaim"], "volume", "persistentVolumeClaim needs claimName");
        for (const [t, k, n] of [["configMap", "ConfigMap", v.configMap?.name], ["secret", "Secret", v.secret?.secretName]]) (Array.isArray(v[t]?.items) ? v[t].items : []).forEach((it, m) => checkKey(k, n, it?.key, [...p, t, "items", m]));
        if (v.persistentVolumeClaim?.claimName) {
          const pvcs = objects.filter((x) => isMap(x.v) && x.v.kind === "PersistentVolumeClaim");
          if (pvcs.length && !inFile("PersistentVolumeClaim", v.persistentVolumeClaim.claimName)) warn([...p, "persistentVolumeClaim", "claimName"], "reference", `no PersistentVolumeClaim "${v.persistentVolumeClaim.claimName}" in this file (it has ${pvcs.map((x) => x.v.metadata?.name).join(", ")})`);
        }
      });
      const used = new Set();
      if (!Array.isArray(ps.containers) || !ps.containers.length) { err(path, "containers", "a pod needs at least one container"); return; }
      const seen = new Set();
      ps.containers.forEach((c, i) => {
        const p = [...path, "containers", i];
        if (!isMap(c)) { err(p, "kubernetes", "a container is a mapping"); return; }
        unknown(c, p, CONTAINER, "a container");
        if (typeof c.name !== "string" || !c.name) err(p, "containers", "the container has no name");
        else if (seen.has(c.name)) err([...p, "name"], "containers", `two containers are named "${c.name}"`);
        else seen.add(c.name);
        if (typeof c.image !== "string" || !c.image) err(p, "image", `container "${c.name ?? i}" has no image`);
        else if (/\s/.test(c.image)) err([...p, "image"], "image", `"${c.image}" is not an image reference`);
        else if (!/:[\w.-]+$/.test(c.image.split("/").pop()) && !c.image.includes("@")) warn([...p, "image"], "image-tag", `"${c.image}" has no tag, so it means :latest; pin a tag`);
        else if (c.image.endsWith(":latest")) warn([...p, "image"], "image-tag", "the tag :latest changes under you; pin a version");
        const ports = new Set();
        if (c.ports != null && !Array.isArray(c.ports)) err([...p, "ports"], "kubernetes", "ports is a list");
        (Array.isArray(c.ports) ? c.ports : []).forEach((pt, j) => {
          if (!isMap(pt) || !isInt(pt.containerPort) || pt.containerPort < 1 || pt.containerPort > 65535) err([...p, "ports", j], "port", "containerPort must be a number from 1 to 65535");
          if (isMap(pt) && pt.name) ports.add(pt.name);
        });
        for (const f of ["command", "args"]) if (c[f] != null) {
          if (!Array.isArray(c[f])) err([...p, f], "kubernetes", `${f} is a list of strings, one per word`);
          else c[f].forEach((a, j) => { if (typeof a !== "string") err([...p, f, j], "string-value", `${f} entries are strings: quote ${JSON.stringify(a)}`); });
        }
        const mpaths = new Set();
        if (c.volumeMounts != null && !Array.isArray(c.volumeMounts)) err([...p, "volumeMounts"], "kubernetes", "volumeMounts is a list");
        (Array.isArray(c.volumeMounts) ? c.volumeMounts : []).forEach((m, j) => {
          const q = [...p, "volumeMounts", j];
          if (!isMap(m)) { err(q, "kubernetes", "a volume mount is a mapping"); return; }
          unknown(m, q, MOUNT, "a volume mount");
          if (!vols.has(m.name)) err(m.name ? [...q, "name"] : q, "volume", m.name ? `no volume named "${m.name}" in this pod${vols.size ? ` (it has ${[...vols.keys()].join(", ")})` : ": add it under volumes"}` : "a volume mount needs the volume's name");
          else used.add(m.name);
          if (typeof m.mountPath !== "string" || !m.mountPath.startsWith("/")) err(m.mountPath != null ? [...q, "mountPath"] : q, "volume", "mountPath must be an absolute path, such as /data");
          else if (mpaths.has(m.mountPath)) err([...q, "mountPath"], "volume", `two mounts at ${m.mountPath}`);
          else mpaths.add(m.mountPath);
          const v = vols.get(m.name);
          if (v && m.subPath && (v.configMap || v.secret)) checkKey(v.configMap ? "ConfigMap" : "Secret", v.configMap?.name ?? v.secret?.secretName, m.subPath, [...q, "subPath"]);
          if (v && m.subPath && (v.configMap || v.secret)) warn([...q, "subPath"], "subpath", "a subPath mount is copied once at start: changes to the ConfigMap or Secret do not reach it");
        });
        for (const [j, ef] of (Array.isArray(c.envFrom) ? c.envFrom : []).entries()) {
          if (!isMap(ef) || (!ef.configMapRef && !ef.secretRef)) err([...p, "envFrom", j], "env", "envFrom entries take configMapRef or secretRef");
          else if (!(ef.configMapRef ?? ef.secretRef).name) err([...p, "envFrom", j], "env", "envFrom needs the name of the ConfigMap or Secret");
        }
        if (c.env != null && !Array.isArray(c.env)) err([...p, "env"], "kubernetes", "env is a list of name and value");
        (Array.isArray(c.env) ? c.env : []).forEach((e, j) => {
          if (!isMap(e) || typeof e.name !== "string" || !e.name) { err([...p, "env", j], "env", "an env entry needs a name"); return; }
          if ("value" in e && typeof e.value !== "string") err([...p, "env", j, "value"], "string-value", `env values are strings: write "${e.value}" in quotes (kubectl rejects ${e.value === null ? "an empty value" : typeof e.value === "boolean" ? "a boolean" : "a number"} here)`);
          if ("value" in e && "valueFrom" in e) err([...p, "env", j], "env", `env "${e.name}" has both value and valueFrom`);
          const r = e.valueFrom?.secretKeyRef ?? e.valueFrom?.configMapKeyRef;
          if (r) {
            const kind = e.valueFrom.secretKeyRef ? "Secret" : "ConfigMap";
            if (!r.name || !r.key) err([...p, "env", j, "valueFrom"], "env", `${kind === "Secret" ? "secretKeyRef" : "configMapKeyRef"} needs name and key`);
            else checkKey(kind, r.name, r.key, [...p, "env", j, "valueFrom"]);
          }
        });
        for (const pr of ["readinessProbe", "livenessProbe", "startupProbe"]) {
          const port = c[pr]?.httpGet?.port ?? c[pr]?.tcpSocket?.port;
          if (typeof port === "string" && !ports.has(port)) err([...p, pr], "probe", `${pr} uses port "${port}", but the container has no port with that name`);
          if (isMap(c[pr]) && !c[pr].httpGet && !c[pr].tcpSocket && !c[pr].exec && !c[pr].grpc) err([...p, pr], "probe", `${pr} needs httpGet, tcpSocket or exec`);
          if (isMap(c[pr]) && (c[pr].tcpSocket || c[pr].grpc)) warn([...p, pr], "probe", `the lab runs httpGet and exec probes; ${c[pr].tcpSocket ? "tcpSocket" : "grpc"} is not checked here`);
        }
        if (isMap(c.livenessProbe) && isMap(c.readinessProbe) && JSON.stringify(c.livenessProbe) === JSON.stringify(c.readinessProbe)) warn([...p, "livenessProbe"], "probe", "the liveness probe is the readiness probe: a pod that is only busy gets restarted, not just taken out of the Service; make liveness check that the process is alive, and give it a higher failureThreshold");
        if (isMap(c.resources)) {
          const r = c.resources;
          unknown(r, [...p, "resources"], ["requests", "limits", "claims"], "resources");
          for (const k of ["requests", "limits"]) if (isMap(r[k])) for (const [res, v] of Object.entries(r[k])) {
            const at = [...p, "resources", k, res];
            if (res === "cpu") { if (!/^\d+(\.\d+)?m?$/.test(String(v))) err(at, "resources", `cpu "${v}" is cores (0.5) or millicores (500m)`); else if (/^\d+$/.test(String(v)) && +v >= 16) warn(at, "resources", `cpu ${v} is ${v} whole cores; did you mean ${v}m?`); }
            else if (res === "memory") { if (!QTY.test(String(v))) err(at, "resources", `memory "${v}" is not a size: write it like 128Mi`); else if (/^\d+$/.test(String(v))) warn(at, "resources", `memory ${v} is ${v} bytes; write a size like ${v}Mi`); else if (/[MG]$/.test(String(v))) warn(at, "resources", `${v} is a decimal size (powers of 1000); you probably mean ${v}i`); }
            else if (!/^(ephemeral-storage|hugepages-|nvidia\.com\/|[a-z0-9.-]+\/)/.test(res)) warn(at, "resources", `"${res}" is not a resource the lab knows (cpu, memory)${suggest(res, ["cpu", "memory"])}`);
          }
          const bytes = (v) => { const m = /^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|k|M|G|T)?$/.exec(String(v)); return m ? +m[1] * ({ Ki: 1024, Mi: 1 << 20, Gi: 1 << 30, Ti: 2 ** 40, k: 1e3, M: 1e6, G: 1e9, T: 1e12 }[m[2]] ?? 1) : NaN; };
          const milli = (v) => (/m$/.test(String(v)) ? parseFloat(v) : parseFloat(v) * 1000);
          if (isMap(r.requests) && isMap(r.limits)) for (const [res, f] of [["cpu", milli], ["memory", bytes]]) if (r.requests[res] != null && r.limits[res] != null && f(r.requests[res]) > f(r.limits[res])) err([...p, "resources", "requests", res], "resources", `the ${res} request (${r.requests[res]}) is more than its limit (${r.limits[res]})`);
        }
      });
      for (const [n] of vols) if (!used.has(n)) { const j = ps.volumes.findIndex((v) => v?.name === n); warn([...path, "volumes", j], "volume", `volume "${n}" is not mounted by any container`); }
    };

    if (o.kind === "Pod") podSpec(s, ["spec"]);
    if (o.kind === "Job" || o.kind === "CronJob") {
      const base = o.kind === "Job" ? ["spec"] : ["spec", "jobTemplate", "spec"];
      const js = o.kind === "Job" ? s : s.jobTemplate?.spec;
      if (o.kind === "CronJob") {
        const f = typeof s.schedule === "string" ? s.schedule.trim().split(/\s+/) : [];
        if (typeof s.schedule !== "string") err(["spec"], "cron", "a CronJob needs spec.schedule, such as \"*/5 * * * *\" (every 5 minutes)");
        else if (!s.schedule.startsWith("@") && f.length !== 5) err(["spec", "schedule"], "cron", `"${s.schedule}" has ${f.length} fields; a schedule has 5: minute hour day-of-month month day-of-week${f.length === 6 ? " (no seconds field)" : ""}`);
        if (!isMap(s.jobTemplate)) err(["spec"], "kubernetes", "a CronJob needs spec.jobTemplate");
        if (s.concurrencyPolicy != null && !["Allow", "Forbid", "Replace"].includes(s.concurrencyPolicy)) err(["spec", "concurrencyPolicy"], "cron", `concurrencyPolicy is Allow, Forbid or Replace${suggest(String(s.concurrencyPolicy), ["Allow", "Forbid", "Replace"])}`);
      }
      if (isMap(js)) {
        if (o.kind === "CronJob") unknown(js, base, SPEC.Job, "Job spec");
        if (!isMap(js.template)) err(base, "kubernetes", "a Job needs a pod template (template)");
        else {
          const rp = js.template.spec?.restartPolicy;
          if (rp !== "Never" && rp !== "OnFailure") err([...base, "template", "spec", ...(rp ? ["restartPolicy"] : [])], "job", rp ? `a Job's pods have restartPolicy Never or OnFailure, not ${rp}` : "a Job's pod template needs restartPolicy: Never or OnFailure (Always would never finish)");
          for (const k of ["completions", "parallelism", "backoffLimit"]) if (js[k] != null && (!isInt(js[k]) || js[k] < 0)) err([...base, k], "job", `${k} is a whole number`);
          podSpec(js.template.spec, [...base, "template", "spec"]);
        }
      }
    }
    if (o.kind === "Deployment" || o.kind === "ReplicaSet" || o.kind === "DaemonSet") {
      if (s.replicas != null && (!isInt(s.replicas) || s.replicas < 0)) err(["spec", "replicas"], "replicas", "replicas must be a whole number, 0 or more");
      const sel = s.selector?.matchLabels;
      if (!isMap(s.selector)) err(["spec"], "selector", `${o.kind} needs spec.selector`);
      else if (!isMap(sel) || !Object.keys(sel).length) { if (!s.selector.matchExpressions) err(["spec", "selector"], "selector", "selector.matchLabels is empty"); }
      if (!isMap(s.template)) err(["spec"], "kubernetes", `${o.kind} needs spec.template`);
      else {
        const labels = s.template.metadata?.labels ?? {};
        if (isMap(sel)) for (const [k, v] of Object.entries(sel)) if (labels[k] !== v) err(["spec", "template", "metadata", "labels"].slice(0, isMap(s.template.metadata?.labels) ? 4 : isMap(s.template.metadata) ? 3 : 2), "selector", `the selector wants ${k}=${v}, but the pod template's labels ${k in labels ? `say ${k}=${labels[k]}` : `have no "${k}"`}: the ${o.kind} would never find its pods`);
        podSpec(s.template.spec, ["spec", "template", "spec"]);
      }
    }
    if (o.kind === "Service") {
      if (s.type && !["ClusterIP", "NodePort", "LoadBalancer", "ExternalName"].includes(s.type)) err(["spec", "type"], "service", `"${s.type}" is not a service type (ClusterIP, NodePort, LoadBalancer, ExternalName)`);
      if (s.type !== "ExternalName") {
        if (!Array.isArray(s.ports) || !s.ports.length) err(["spec"], "service", "a service needs at least one port");
        else s.ports.forEach((pt, j) => {
          if (!isMap(pt) || !isInt(pt.port) || pt.port < 1 || pt.port > 65535) err(["spec", "ports", j], "port", "port must be a number from 1 to 65535");
          if (s.ports.length > 1 && isMap(pt) && !pt.name) err(["spec", "ports", j], "service", "with several ports, each needs a name");
        });
        if (s.selector != null && !isMap(s.selector)) err(["spec", "selector"], "kubernetes", "selector is a mapping of labels");
        // Does anything in this file carry those labels?
        const ns = o.metadata.namespace ?? "default";
        const templates = objects.flatMap((x) => (isMap(x.v) && (x.v.metadata?.namespace ?? "default") === ns ? (x.v.kind === "Pod" ? [{ labels: x.v.metadata?.labels, spec: x.v.spec }] : ["Deployment", "ReplicaSet", "DaemonSet", "Job"].includes(x.v.kind) ? [{ labels: x.v.spec?.template?.metadata?.labels, spec: x.v.spec?.template?.spec }] : []) : []));
        if (isMap(s.selector) && Object.keys(s.selector).length && templates.length) {
          const hit = templates.filter((t) => Object.entries(s.selector).every(([k, v]) => t.labels?.[k] === v));
          if (!hit.length) warn(["spec", "selector"], "service", `no pod in this file has the labels ${Object.entries(s.selector).map(([k, v]) => `${k}=${v}`).join(",")}: the service would have no endpoints`);
          else (Array.isArray(s.ports) ? s.ports : []).forEach((pt, j) => {
            const tp = isMap(pt) ? pt.targetPort : null;
            if (typeof tp === "string" && !hit.some((t) => (t.spec?.containers ?? []).some((c) => (c?.ports ?? []).some((p) => p?.name === tp)))) err(["spec", "ports", j, "targetPort"], "service", `targetPort "${tp}": the pods it selects have no port with that name`);
          });
        }
      }
    }
    if (o.kind === "ConfigMap" || o.kind === "Secret") {
      for (const f of o.kind === "Secret" ? ["data", "stringData"] : ["data"]) {
        if (o[f] == null) continue;
        if (!isMap(o[f])) { err([f], "kubernetes", `${f} is a mapping of keys to values`); continue; }
        for (const [k, v] of Object.entries(o[f])) {
          if (!KEY.test(k)) err([f, k], "key", `"${k}" is not a valid key: letters, digits, "-", "_" and "."`);
          if (typeof v !== "string") err([f, k], "string-value", `${f} values are strings: quote ${JSON.stringify(v)}`);
          else if (o.kind === "Secret" && f === "data" && !(/^[A-Za-z0-9+/]*={0,2}$/.test(v.replace(/\s+/g, "")) && v.replace(/\s+/g, "").length % 4 === 0)) err([f, k], "base64", `Secret data is base64: put plain text under stringData instead (or encode it: echo -n VALUE | base64)`);
        }
      }
      if (o.kind === "Secret" && o.stringData && o.data) for (const k of Object.keys(o.stringData)) if (k in o.data) warn(["stringData", k], "secret", `"${k}" is in data and stringData: stringData wins`);
      if (o.kind === "Secret" && isMap(o.data) && Object.keys(o.data).length && !o.stringData) warn(["data"], "secret", "base64 is an encoding, not encryption: anyone who can read this file can read the secret; keep real secrets out of git");
    }
    if (o.kind === "PersistentVolumeClaim" || o.kind === "PersistentVolume") {
      const am = s.accessModes;
      if (!Array.isArray(am) || !am.length) err(["spec"], "storage", `${o.kind} needs accessModes, such as [ReadWriteOnce]`);
      else am.forEach((a, j) => { if (!ACCESS.includes(a)) err(["spec", "accessModes", j], "storage", `"${a}" is not an access mode (${ACCESS.join(", ")})${suggest(String(a), ACCESS)}`); });
      const q = o.kind === "PersistentVolumeClaim" ? s.resources?.requests?.storage : s.capacity?.storage;
      const qp = o.kind === "PersistentVolumeClaim" ? ["spec", "resources", "requests", "storage"] : ["spec", "capacity", "storage"];
      if (q == null) err(["spec"], "storage", o.kind === "PersistentVolumeClaim" ? "a claim needs spec.resources.requests.storage, such as 1Gi" : "a volume needs spec.capacity.storage, such as 1Gi");
      else if (!QTY.test(String(q))) err(qp, "storage", `"${q}" is not a size: write it like 1Gi or 500Mi`);
      else if (/^\d+(\.\d+)?(k|M|G|T|P)?$/.test(String(q)) && typeof q !== "number") { if (/[MGT]$/.test(q)) warn(qp, "storage", `${q} is a decimal size (powers of 1000); you probably mean ${q}i`); }
      else if (typeof q === "number") warn(qp, "storage", `${q} is bytes; write a size like 1Gi`);
      if (o.kind === "PersistentVolumeClaim" && s.storageClassName === "") warn(["spec", "storageClassName"], "storage", `storageClassName "" turns off provisioning: the claim waits for a PersistentVolume made by hand (omit it for the default class, "standard")`);
    }
    if (o.kind === "PodDisruptionBudget") {
      const sel = s.selector?.matchLabels;
      if (!isMap(sel) || !Object.keys(sel).length) err(["spec"], "budget", "a PodDisruptionBudget needs selector.matchLabels: the labels of the pods it protects");
      const ns = o.metadata.namespace ?? "default";
      const deps = objects.filter((x) => isMap(x.v) && ["Deployment", "ReplicaSet"].includes(x.v.kind) && (x.v.metadata?.namespace ?? "default") === ns);
      const mine = isMap(sel) ? deps.filter((x) => Object.entries(sel).every(([k, w]) => x.v.spec?.template?.metadata?.labels?.[k] === w)) : [];
      if (isMap(sel) && deps.length && !mine.length) warn(["spec", "selector", "matchLabels"], "budget", `no Deployment in this file has pods labelled ${Object.entries(sel).map(([k, w]) => `${k}=${w}`).join(",")}: the budget protects nothing`);
      const has = ["minAvailable", "maxUnavailable"].filter((k) => k in s);
      if (has.length !== 1) err(["spec"], "budget", has.length ? "set minAvailable or maxUnavailable, not both" : "a PodDisruptionBudget needs minAvailable or maxUnavailable");
      else {
        const f = has[0], v = s[f];
        if (!(Number.isInteger(v) && v >= 0) && !(typeof v === "string" && /^\d+%$/.test(v))) err(["spec", f], "budget", `${f} is a whole number or a percentage like "50%"${typeof v === "string" && /^\d+$/.test(v) ? ": unquote it" : ""}`);
        else if (isMap(sel)) {
          for (const x of mine) {
            const n = x.v.spec.replicas ?? 1;
            const pct = (q) => (typeof q === "string" ? Math.ceil((n * parseInt(q, 10)) / 100) : q);
            const allowed = f === "minAvailable" ? n - pct(v) : pct(v);
            if (allowed < 1) warn(["spec", f], "budget", `with ${n} replica${n === 1 ? "" : "s"} in ${x.v.kind} "${x.v.metadata?.name}", ${f}: ${v} allows no disruption: kubectl drain will wait forever on its pods${n === 1 ? " (run 2 replicas)" : ""}`);
          }
        }
      }
    }
    if (o.kind === "Gateway") {
      if (typeof s.gatewayClassName !== "string" || !s.gatewayClassName) err(["spec"], "gateway", "a Gateway needs gatewayClassName (the lab's class is \"lab\")");
      if (!Array.isArray(s.listeners) || !s.listeners.length) err(["spec"], "gateway", "a Gateway needs at least one listener");
      else s.listeners.forEach((l, j) => {
        if (!isMap(l) || !l.name) err(["spec", "listeners", j], "gateway", "a listener needs a name");
        if (!isMap(l) || !isInt(l.port)) err(["spec", "listeners", j], "port", "a listener needs a port (a number)");
        if (isMap(l) && !["HTTP", "HTTPS", "TLS", "TCP", "UDP"].includes(l.protocol)) err(["spec", "listeners", j], "gateway", "a listener needs a protocol: HTTP, HTTPS, TLS, TCP or UDP");
      });
    }
    if (o.kind === "HTTPRoute") {
      if (!Array.isArray(s.parentRefs) || !s.parentRefs.length) err(["spec"], "route", "an HTTPRoute needs parentRefs (the Gateway it attaches to)");
      else s.parentRefs.forEach((p, j) => { if (!isMap(p) || !p.name) err(["spec", "parentRefs", j], "route", "a parentRef needs a name"); });
      (Array.isArray(s.hostnames) ? s.hostnames : []).forEach((h, j) => { if (typeof h !== "string" || !HOST.test(h)) err(["spec", "hostnames", j], "route", `"${h}" is not a hostname`); });
      (Array.isArray(s.rules) ? s.rules : []).forEach((r, j) => {
        if (!isMap(r)) return;
        (Array.isArray(r.backendRefs) ? r.backendRefs : []).forEach((b, k) => {
          if (!isMap(b) || !b.name) err(["spec", "rules", j, "backendRefs", k], "route", "a backendRef needs a name");
          else if (!isInt(b.port)) err(["spec", "rules", j, "backendRefs", k], "route", `backendRef "${b.name}" needs a port (a number)`);
          else {
            const ns = b.namespace ?? o.metadata.namespace ?? "default";
            const svcs = objects.filter((x) => isMap(x.v) && x.v.kind === "Service" && (x.v.metadata?.namespace ?? "default") === ns);
            const svc = svcs.find((x) => x.v.metadata?.name === b.name);
            if (svc && !(svc.v.spec?.ports ?? []).some((p) => p?.port === b.port)) err(["spec", "rules", j, "backendRefs", k, "port"], "route", `service "${b.name}" in this file has no port ${b.port}`);
          }
        });
        (Array.isArray(r.matches) ? r.matches : []).forEach((m, k) => {
          const v = m?.path?.value;
          if (v != null && (typeof v !== "string" || !v.startsWith("/"))) err(["spec", "rules", j, "matches", k], "route", "a path match starts with /");
        });
      });
    }
  }
  // Two objects with the same kind, namespace and name.
  const seen = new Map();
  for (const d of objects) {
    const o = d.v;
    if (!isMap(o) || !o.kind || !o.metadata?.name) continue;
    const key = `${o.kind}/${o.metadata.namespace ?? ""}/${o.metadata.name}`;
    if (seen.has(key)) { const p = locate(d.lines, ["metadata", "name"]); add(d.start + p.line, p.col, "error", "duplicate", `${o.kind} "${o.metadata.name}" is defined twice in this file (first on line ${seen.get(key) + 1})`); }
    else seen.set(key, d.start + locate(d.lines, ["metadata", "name"]).line);
  }
  return out.sort((a, b) => a.line - b.line || a.col - b.col);
}

// ' (did you mean "x"?)' for a near miss.
function suggest(word, allowed) {
  let best = null, bd = 3;
  for (const a of allowed) { const d = distance(word.toLowerCase(), a.toLowerCase()); if (d < bd) { bd = d; best = a; } }
  return best ? ` (did you mean "${best}"?)` : "";
}
function distance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 9;
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0]; row[0] = i;
    for (let j = 1; j <= b.length; j++) { const t = row[j]; row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1)); prev = t; }
  }
  return row[b.length];
}

// yamllint's "parsable"-style report for the terminal.
export function report(path, problems, color = true) {
  if (!problems.length) return "";
  const c = (n, s) => (color ? `\x1b[${n}m${s}\x1b[0m` : s);
  const w = Math.max(...problems.map((p) => `${p.line}:${p.col}`.length));
  return `${c(4, path)}\n` + problems.map((p) => `  ${c(2, `${p.line}:${p.col}`.padEnd(w))}  ${p.severity === "error" ? c(31, "error  ") : c(33, "warning")}  ${p.message}  ${c(2, `(${p.rule})`)}`).join("\n") + "\n";
}
