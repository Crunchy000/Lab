// The Kubernetes course: stages, each with a short lesson, a goal made of
// checks that are read from the lab cluster as you work, command buttons,
// and Next once the goal is met. Progress (stages done, checks met) is kept
// in this browser; the cluster itself starts empty on each page load, so a
// stage whose starting point is missing offers to set it up. Page
// JavaScript.
//
// A stage: { id, title, lesson: [paragraphs], goal, checks: [{ text, ok(c, m) }],
//   watch?(c, m), ready?(c) -> true or "what is missing", setup?: "commands",
//   cmds: [[command | () => command, label, what it does]], hints?: [text] }
// `c` is the lab's state (below); `m` is the stage's memory for this page
// load, for checks that follow a sequence (a rollout that stalled, then a
// rollback). A met check stays met.

const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
// `code` in lesson text; **bold**.
const fmt = (s) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
const WORKERS = ["lab-worker", "lab-worker2", "lab-worker3"];

// The lab's state, as the checks see it.
export function labState(lab, log) {
  const { cluster, engine } = lab;
  const dep = (name, ns = "demo") => cluster.get("Deployment", ns, name);
  const pods = (app, ns = "demo") => cluster.list("Pod", ns).filter((p) => p.metadata.labels?.app === app && !p.metadata.deletionTimestamp);
  const ready = (p) => cluster.isReady(p);
  return {
    lab, cluster, engine,
    dep, pods,
    // A deployment whose pods are all updated, ready and none extra.
    available(name, ns = "demo") {
      const d = dep(name, ns);
      if (!d) return false;
      const s = d.status ?? {}, n = d.spec.replicas;
      return (s.updatedReplicas ?? 0) === n && (s.readyReplicas ?? 0) === n && (s.replicas ?? 0) === n && pods(name, ns).filter(ready).length === n;
    },
    image: (name, ns = "demo") => dep(name, ns)?.spec.template.spec.containers[0].image ?? null,
    pushed: (repo, tag) => !!engine.registry.get(`registry.lab/${repo}`)?.has(tag),
    // A command line was run in the terminal (or by a button).
    ran: (re) => log.lines.some((l) => re.test(l)),
    // A request went through the lab network and was answered (status < 400).
    hit: (re) => log.requests.some((r) => re.test(r.url) && r.status > 0 && r.status < 400),
    workers: () => WORKERS.map((w) => cluster.get("Node", null, w)),
    nodeReady: (n) => n.status.conditions.find((x) => x.type === "Ready")?.status === "True",
    isDown: (w) => cluster.isDown?.(w) ?? false,
    claimData(ns, claim) {
      const c = cluster.get("PersistentVolumeClaim", ns, claim);
      return c?.spec.volumeName ? cluster.volumeUsage(c.spec.volumeName) : null;
    },
  };
}

// ------------------------------------------------------------- stages --
const firstPod = (c) => c.cluster.list("Pod", "demo").find((p) => p.metadata.labels?.app === "hello-py" && !p.metadata.deletionTimestamp)?.metadata.name;
const nodeOf = (c, app) => c.pods(app)[0]?.spec.nodeName;
const downNode = (c) => WORKERS.find((w) => c.isDown(w));

const BUILD = "docker build -t registry.lab/hello-py:v1 k8s/hello-py; docker push registry.lab/hello-py:v1; docker build -t registry.lab/hello-rb:v1 k8s/hello-rb; docker push registry.lab/hello-rb:v1";
const DEPLOY = "kubectl apply -f k8s/manifests; kubectl rollout status deploy/hello-py -n demo; kubectl rollout status deploy/hello-rb -n demo";
const GUESTBOOK = "kubectl create secret generic guestbook-admin -n demo --from-literal=token=s3cret; docker build -t registry.lab/guestbook:v1 k8s/guestbook; docker push registry.lab/guestbook:v1; kubectl apply -f k8s/guestbook/k8s.yaml; kubectl rollout status deploy/guestbook -n demo";
const needApps = (c) => (c.pushed("hello-py", "v1") && c.pushed("hello-rb", "v1") ? (c.dep("hello-py") && c.dep("hello-rb") ? true : "the hello-py and hello-rb deployments") : "the hello-py and hello-rb images");

export const STAGES = [
  {
    id: "build",
    title: "Build and push images",
    lesson: [
      "A container image is a program and the files it needs, packed so that any node can run it the same way. A `Dockerfile` says how to make one: start `FROM` a base image (here python or ruby), `COPY` your code in, and say what to run with `CMD`.",
      "`docker build` turns the Dockerfile into an image, `docker push` puts it in a **registry**, and the cluster's nodes pull it from there when they start a pod. Images are named `registry/repository:tag`; the tag (`v1`) is how you tell versions apart.",
      "In this lab the registry is `registry.lab`, and an image is a WebAssembly program plus a disk image of files.",
    ],
    goal: "Build the Python and Ruby apps and push both to the lab registry.",
    checks: [
      { text: "registry.lab/hello-py:v1 is in the registry", ok: (c) => c.pushed("hello-py", "v1") },
      { text: "registry.lab/hello-rb:v1 is in the registry", ok: (c) => c.pushed("hello-rb", "v1") },
    ],
    cmds: [
      ["edit k8s/hello-py/Dockerfile", "read Dockerfile", "FROM, COPY, CMD"],
      [BUILD, "build", "build both apps, push to the registry"],
      ["docker images", "docker images", "what you built, and its size"],
    ],
  },
  {
    id: "deploy",
    title: "Deploy with manifests",
    lesson: [
      "Kubernetes is **declarative**: you write down the state you want in YAML manifests and `kubectl apply` them; controllers then work to make the cluster match, and keep it matching.",
      "A **Deployment** asks for a number of identical pods (replicas). It makes a **ReplicaSet**, which makes the **Pods**; the scheduler puts each pod on a node. A **Service** gives the pods one stable address and spreads requests over the ready ones. A **Gateway** with an **HTTPRoute** per app lets requests in from outside by hostname.",
      "Check manifests before you apply them: `yamllint` catches YAML mistakes and the common Kubernetes ones (a selector that matches nothing, a misspelt field).",
    ],
    goal: "Lint the manifests, apply them, and wait for both apps to be ready.",
    ready: (c) => (c.pushed("hello-py", "v1") && c.pushed("hello-rb", "v1")) || "the hello-py and hello-rb images",
    setup: BUILD,
    checks: [
      { text: "you checked the manifests with yamllint", ok: (c) => c.ran(/^yamllint\b/) },
      { text: "hello-py: 3 of 3 pods ready", ok: (c) => c.available("hello-py") },
      { text: "hello-rb: 2 of 2 pods ready", ok: (c) => c.available("hello-rb") },
    ],
    cmds: [
      ["yamllint k8s/manifests", "yamllint", "check the manifests first"],
      ["kubectl apply -f k8s/manifests", "kubectl apply", "namespace, deployments, services, gateway"],
      ["kubectl get pods -n demo -o wide", "get pods", "pods, their IPs and nodes"],
      ["kubectl rollout status deploy/hello-py -n demo", "rollout status", "wait until hello-py is ready"],
    ],
  },
  {
    id: "open",
    title: "Reach the apps",
    lesson: [
      "Pods come and go and their IPs change, so nothing should talk to a pod directly. Inside the cluster you use the **Service**: its name resolves through cluster DNS (`hello-py.demo` is service hello-py in namespace demo) to an address that stays put, and each request goes to one of the ready pods behind it.",
      "From outside, requests reach the **Gateway**, which picks an **HTTPRoute** by hostname (`hello-py.lab.test`) and passes the request to the route's Service. Reload a page a few times: the pod name changes as the Service spreads the requests.",
    ],
    goal: "Open each app through the Gateway, and call hello-py by its Service name.",
    ready: needApps,
    setup: `${BUILD}; ${DEPLOY}`,
    checks: [
      { text: "hello-py answered at hello-py.lab.test (the Gateway)", ok: (c) => c.hit(/^http:\/\/hello-py\.lab\.test/) },
      { text: "hello-rb answered at hello-rb.lab.test", ok: (c) => c.hit(/^http:\/\/hello-rb\.lab\.test/) },
      { text: "hello-py answered by its Service name (hello-py.demo)", ok: (c) => c.hit(/^http:\/\/hello-py\.demo(\.svc(\.cluster\.local)?)?[:/]/) },
    ],
    cmds: [
      ["browse http://hello-py.lab.test/", "browse hello-py", "the Python app in the Browser tab"],
      ["browse http://hello-rb.lab.test/", "browse hello-rb", "the Ruby app in the Browser tab"],
      ["curl -s http://hello-py.demo/api", "curl api", "the Python app's JSON, by Service name"],
      ["curl -v http://hello-rb.lab.test/api", "curl -v", "the request through the Gateway, step by step"],
    ],
  },
  {
    id: "look",
    title: "Look around",
    lesson: [
      "Most of working with Kubernetes is asking it questions. `kubectl get` lists objects (add `-o wide` for more columns, `-o yaml` for everything). `kubectl describe` explains one object, with the **events** that happened to it: the first place to look when something is stuck.",
      "`kubectl logs` shows what a pod's containers wrote; `kubectl get events` shows what the controllers, the scheduler and the kubelets did, cluster-wide. Objects find each other by **labels**: `-l app=hello-py` selects the pods of hello-py, just as its Service does.",
    ],
    goal: "Describe a pod, read a log, and read the events.",
    ready: needApps,
    setup: `${BUILD}; ${DEPLOY}`,
    checks: [
      { text: "you described an object (kubectl describe)", ok: (c) => c.ran(/^kubectl describe\b/) },
      { text: "you read a pod's log (kubectl logs)", ok: (c) => c.ran(/^kubectl logs\b/) },
      { text: "you read the events (kubectl get events)", ok: (c) => c.ran(/^kubectl get (events|ev)\b/) },
    ],
    cmds: [
      [(c) => `kubectl describe pod ${firstPod(c) ?? "-l app=hello-py"} -n demo`, "describe pod", "its containers, conditions and events"],
      ["kubectl logs deploy/hello-py -n demo", "get log", "the Python app's log (or the Logs tab)"],
      ["kubectl get events -n demo", "get events", "what the cluster did, in order"],
      ["kubectl get pods -n demo -l app=hello-py --show-labels", "labels", "select pods by label"],
      ["kubectl get nodes -o wide", "get nodes", "three workers, each a core"],
    ],
  },
  {
    id: "heal",
    title: "Self-healing and scaling",
    lesson: [
      "A ReplicaSet keeps counting: if a pod goes away (deleted, or its node fails), it makes a new one, and the scheduler places it. You never repair a pod; you let it be replaced. That is why pods are cattle, not pets, and why state belongs elsewhere (stage 8).",
      "Scaling is changing one number. `kubectl scale` sets `replicas`; the ReplicaSet adds or removes pods to match, and the Service starts or stops sending them requests as they become ready.",
    ],
    goal: "Delete a pod and watch it come back; scale hello-py to 5 replicas.",
    ready: needApps,
    setup: `${BUILD}; ${DEPLOY}`,
    watch(c, m) {
      const uids = new Set(c.pods("hello-py").concat(c.pods("hello-rb")).map((p) => p.metadata.uid));
      if (m.uids && [...m.uids].some((u) => !uids.has(u)) && c.ran(/^kubectl delete (pod|po)\b/)) m.lost = true;
      m.uids = new Set([...(m.uids ?? []), ...uids]);
    },
    checks: [
      { text: "a deleted pod was replaced, and the app is whole again", ok: (c, m) => m.lost && c.available("hello-py") && c.available("hello-rb") },
      { text: "hello-py runs 5 ready replicas", ok: (c) => c.dep("hello-py")?.spec.replicas === 5 && c.available("hello-py") },
    ],
    cmds: [
      [(c) => `kubectl delete pod ${firstPod(c) ?? "-l app=hello-py"} -n demo`, "delete pod", "its ReplicaSet replaces it"],
      ["kubectl get pods -n demo -o wide", "get pods", "a new name, maybe another node"],
      ["kubectl scale deploy/hello-py -n demo --replicas=5", "scale to 5", "two more pods"],
      ["kubectl get deploy -n demo", "get deploy", "READY counts"],
    ],
  },
  {
    id: "rollout",
    title: "Rolling updates and rollbacks",
    lesson: [
      "Changing a Deployment's pod template (a new image, say) starts a **rolling update**: a new ReplicaSet is scaled up while the old one is scaled down, a few pods at a time (`maxSurge`, `maxUnavailable`), so the app keeps answering. A new pod only counts once it is ready.",
      "If the new version can't start (here: an image tag that doesn't exist), the rollout **stalls**: the old pods keep serving and the new ones sit in `ErrImagePull`. Every rollout is kept as a revision, so `kubectl rollout undo` goes back to the last good one.",
      "Change `app.py` (its greeting, say) before building v2, so you can see the difference in the browser.",
    ],
    goal: "Roll hello-py out to a v2 image; then roll out a tag that doesn't exist, watch it stall, and roll back.",
    ready: needApps,
    setup: `${BUILD}; ${DEPLOY}`,
    watch(c, m) {
      if (c.pods("hello-py").some((p) => p.status.containerStatuses?.some((s) => /ErrImagePull|ImagePullBackOff/.test(s.state?.waiting?.reason ?? "")))) m.stalled = true;
    },
    checks: [
      { text: "hello-py rolled out on an image other than v1", ok: (c) => !/:v1$/.test(c.image("hello-py") ?? ":v1") && c.available("hello-py") },
      { text: "a rollout stalled on an image that doesn't exist", ok: (c, m) => !!m.stalled },
      { text: "rolled back: every hello-py pod ready again", ok: (c, m) => m.stalled && c.available("hello-py") && c.pushed("hello-py", (c.image("hello-py") ?? "").split(":").pop()) },
    ],
    cmds: [
      ["edit k8s/hello-py/app.py", "edit app.py", "change the greeting, save"],
      ["docker build -t registry.lab/hello-py:v2 k8s/hello-py; docker push registry.lab/hello-py:v2", "build v2", "build and push hello-py:v2"],
      ["kubectl set image deploy/hello-py -n demo web=registry.lab/hello-py:v2", "set image v2", "start the rolling update"],
      ["kubectl rollout status deploy/hello-py -n demo", "rollout status", "follow it"],
      ["browse http://hello-py.lab.test/", "browse hello-py", "the new version"],
      ["kubectl set image deploy/hello-py -n demo web=registry.lab/hello-py:v9", "set image v9", "a tag that doesn't exist"],
      ["kubectl get pods -n demo -l app=hello-py", "get pods", "ErrImagePull; the old pods still serve"],
      ["kubectl rollout history deploy/hello-py -n demo", "history", "the revisions"],
      ["kubectl rollout undo deploy/hello-py -n demo", "rollout undo", "back to the last good revision"],
    ],
  },
  {
    id: "pip",
    title: "Dependencies: Flask with pip",
    lesson: [
      "Real apps need libraries. A Dockerfile installs them at build time (`RUN pip install -r requirements.txt`), so they are baked into the image and every pod starts with exactly the same versions.",
      "In this lab pip fetches pure-Python wheels from PyPI through this page and writes them into the image's files. Building takes a moment the first time.",
    ],
    goal: "Build the Flask app with its dependencies, deploy it, and open it.",
    ready: (c) => !!c.dep("hello-py") || "the demo namespace and its Gateway",
    setup: `${BUILD}; ${DEPLOY}`,
    checks: [
      { text: "registry.lab/hello-flask:v1 is in the registry", ok: (c) => c.pushed("hello-flask", "v1") },
      { text: "hello-flask: 2 of 2 pods ready", ok: (c) => c.available("hello-flask") },
      { text: "hello-flask answered at hello-flask.lab.test", ok: (c) => c.hit(/^http:\/\/hello-flask\.lab\.test/) },
    ],
    cmds: [
      ["edit k8s/hello-flask/Dockerfile", "read Dockerfile", "RUN pip install -r requirements.txt"],
      ["docker build -t registry.lab/hello-flask:v1 k8s/hello-flask", "build flask", "fetch Flask from PyPI into the image"],
      ["docker push registry.lab/hello-flask:v1", "push flask", "to the lab registry"],
      ["kubectl apply -f k8s/hello-flask/k8s.yaml", "deploy flask", "its own name: hello-flask.lab.test"],
      ["browse http://hello-flask.lab.test/", "browse flask", "the Flask app (about a second a request)"],
    ],
  },
  {
    id: "config",
    title: "Config, secrets and storage",
    lesson: [
      "Keep configuration out of the image. A **ConfigMap** holds settings; a pod reads them as environment variables (fixed when the container starts) or as files in a volume (which follow changes). A **Secret** is the same for passwords and tokens; its values are only base64-encoded, so who may read Secrets matters.",
      "A container's own files go when the pod goes. Data that must outlive pods goes on a **PersistentVolumeClaim**: a request for storage that the cluster binds to a volume (here made on demand by the default StorageClass) and mounts into the pod.",
    ],
    goal: "Deploy the guestbook with its Secret, sign it, and show the entries survive the pod being replaced.",
    ready: (c) => !!c.dep("hello-py") || "the demo namespace and its Gateway",
    setup: `${BUILD}; ${DEPLOY}`,
    watch(c, m) {
      const d = c.claimData("demo", "guestbook-data");
      const p = c.pods("guestbook")[0];
      if (d?.files && p && c.available("guestbook")) {
        m.first ??= p.metadata.uid;
        if (p.metadata.uid !== m.first) m.survived = true;
      }
    },
    checks: [
      { text: "the Secret guestbook-admin exists", ok: (c) => !!c.cluster.get("Secret", "demo", "guestbook-admin") },
      { text: "the guestbook is ready", ok: (c) => c.available("guestbook") },
      { text: "an entry is on the claim", ok: (c) => (c.claimData("demo", "guestbook-data")?.files ?? 0) > 0 },
      { text: "a new guestbook pod has the same entries", ok: (c, m) => !!m.survived },
    ],
    cmds: [
      ["kubectl create secret generic guestbook-admin -n demo --from-literal=token=s3cret", "create secret", "the admin token, kept out of the YAML"],
      ["docker build -t registry.lab/guestbook:v1 k8s/guestbook; docker push registry.lab/guestbook:v1", "build guestbook", "build and push"],
      ["kubectl apply -f k8s/guestbook/k8s.yaml", "deploy guestbook", "ConfigMap, claim, deployment, route"],
      ["browse http://guestbook.lab.test/", "browse guestbook", "sign it a few times"],
      ["kubectl delete pod -n demo -l app=guestbook", "kill its pod", "a new pod, same entries: they are on the claim"],
      ["kubectl get pvc,pv -n demo", "get pvc,pv", "the claim and the volume made for it"],
      ["kubectl get secret guestbook-admin -n demo -o jsonpath='{.data.token}' | base64 -d", "read the secret", "base64 is an encoding, not encryption"],
    ],
  },
  {
    id: "drain",
    title: "Maintain a node (planned)",
    lesson: [
      "Nodes need maintenance: upgrades, reboots. `kubectl drain` **cordons** a node (no new pods) and **evicts** its pods, which their controllers replace on other nodes. Then you do the work, and `kubectl uncordon` lets pods back.",
      "Evicting is polite deleting: a **PodDisruptionBudget** says how many of an app's pods may be down at once, and the eviction is refused (drain retries) while the budget would be broken, so an app never loses too many pods to maintenance. Budgets don't help with crashes; that's the next stage.",
    ],
    goal: "Add disruption budgets, drain a node, reboot it, and uncordon it.",
    ready: needApps,
    setup: `${BUILD}; ${DEPLOY}`,
    watch(c, m) {
      for (const n of c.workers()) if (n.spec.unschedulable && !c.cluster.list("Pod", "demo").some((p) => p.spec.nodeName === n.metadata.name && p.metadata.ownerReferences?.[0]?.kind !== "DaemonSet" && !["Succeeded", "Failed"].includes(p.status.phase))) m.drained = n.metadata.name;
      if (m.drained && c.ran(/^docker restart\b/)) m.rebooted = true;
    },
    checks: [
      { text: "PodDisruptionBudgets protect the apps", ok: (c) => c.cluster.list("PodDisruptionBudget", "demo").length > 0 },
      { text: "a node was drained: cordoned, no pods left on it", ok: (c, m) => !!m.drained },
      { text: "the drained node was rebooted (docker restart)", ok: (c, m) => !!m.rebooted },
      { text: "uncordoned: every node takes pods again", ok: (c, m) => m.drained && c.workers().every((n) => !n.spec.unschedulable && c.nodeReady(n)) },
    ],
    cmds: [
      ["kubectl apply -f k8s/resilience", "apply budgets", "PodDisruptionBudgets for hello-py and hello-rb"],
      ["kubectl get pdb -n demo", "get pdb", "how many pods each may lose at once"],
      ["kubectl drain lab-worker2 --delete-emptydir-data", "drain", "cordon, then evict its pods"],
      ["kubectl get pods -n demo -o wide", "get pods", "nothing left on lab-worker2"],
      ["docker restart lab-worker2", "reboot it", "kind runs each node as a container"],
      ["kubectl uncordon lab-worker2", "uncordon", "new pods may land on it again"],
    ],
  },
  {
    id: "crash",
    title: "Lose a node (unplanned)",
    lesson: [
      "Nodes also just die. The control plane only notices when the node stops reporting: after a grace period it is **NotReady** and tainted `unreachable`. Its pods are evicted once their `tolerationSeconds` run out, and replacements start elsewhere. The old pods stay **Terminating** until the node comes back, because nobody can confirm they stopped.",
      "A ReadWriteOnce volume can only be attached to one node, so a pod that used one waits (`Multi-Attach`) until the volume is let go of. The lab's clock is fast: NotReady after 8 s (40 s in a real cluster), eviction 20 s later (5 minutes).",
    ],
    goal: "Stop the guestbook's node, watch the cluster recover it elsewhere with its data, then bring the node back.",
    ready: (c) => (c.dep("guestbook") ? true : "the guestbook"),
    setup: `${BUILD}; ${DEPLOY}; ${GUESTBOOK}`,
    watch(c, m) {
      const d = downNode(c);
      if (d) { m.down = d; if (!c.nodeReady(c.cluster.get("Node", null, d))) m.notReady = true; }
      const p = c.pods("guestbook")[0];
      if (m.down && p && p.spec.nodeName !== m.down && c.available("guestbook")) m.moved = true;
    },
    checks: [
      { text: "a worker went down (docker stop)", ok: (c, m) => !!m.down },
      { text: "the control plane marked it NotReady", ok: (c, m) => !!m.notReady },
      { text: "the guestbook is back, on another node", ok: (c, m) => !!m.moved },
      { text: "the node is back and every node is Ready", ok: (c, m) => m.down && !downNode(c) && c.workers().every((n) => c.nodeReady(n)) },
    ],
    cmds: [
      [(c) => `docker stop ${nodeOf(c, "guestbook") ?? "lab-worker2"}`, "crash its node", "the node the guestbook runs on"],
      ["kubectl get nodes", "get nodes", "NotReady once its heartbeats stop"],
      ["kubectl get pods -n demo -o wide", "get pods", "Terminating on the lost node, replacements elsewhere"],
      ["kubectl describe pod -n demo -l app=guestbook", "describe guestbook", "Multi-Attach: its volume is still on the lost node"],
      ["kubectl get events -n demo", "get events", "NodeNotReady, TaintManagerEviction, FailedAttachVolume"],
      [(c) => `docker start ${downNode(c) ?? "lab-worker2"}`, "bring it back", "Ready again; it deletes the pods it held"],
    ],
  },
  {
    id: "health",
    title: "Health checks: liveness and readiness",
    lesson: [
      "A running process isn't necessarily a working one. The kubelet asks each container, every `periodSeconds`, with **probes**. A **readiness** probe asks \"can you take requests now?\": after `failureThreshold` failures the pod is taken out of its Services' endpoints (it keeps running), and put back when it answers again. A **liveness** probe asks \"are you alive?\": failures make the kubelet kill the container and start it again.",
      "Restarting starts the container from its image, so it fixes what a fresh start fixes (a stuck process, a bad file in the container) and nothing else. Make liveness checks cheap and forgiving: a liveness probe that fails when the app is merely busy turns load into restarts.",
      "The health app's `/healthz` fails while `/tmp/broken` exists and `/ready` while `/tmp/not-ready` does; `kubectl exec` makes the files.",
    ],
    goal: "Take a pod out of its Service with readiness, put it back, and have liveness restart a broken one.",
    ready: (c) => (c.cluster.get("Gateway", "demo", "lab-gateway") ? true : "the demo namespace and its Gateway"),
    setup: `${BUILD}; ${DEPLOY}`,
    watch(c, m) {
      const ep = c.cluster.get("Endpoints", "demo", "health");
      if (ep?.subsets?.some((x) => x.notReadyAddresses?.length) && c.pods("health").some((p) => p.status.containerStatuses?.[0]?.state?.running)) m.outOfService = true;
      if (m.outOfService && c.available("health")) m.back = true;
      if (c.pods("health").some((p) => (p.status.containerStatuses?.[0]?.restartCount ?? 0) > 0 && p.status.containerStatuses[0].lastState?.terminated?.exitCode === 137)) m.restarted = true;
    },
    checks: [
      { text: "health: 2 of 2 pods ready", ok: (c) => c.available("health") },
      { text: "a failing readiness probe took a running pod out of the Service", ok: (c, m) => !!m.outOfService },
      { text: "…and it was put back once ready", ok: (c, m) => !!m.back },
      { text: "a failing liveness probe restarted a container", ok: (c, m) => !!m.restarted && c.available("health") },
    ],
    cmds: [
      ["docker build -t registry.lab/health:v1 k8s/health; docker push registry.lab/health:v1", "build health", "build and push the health app"],
      ["kubectl apply -f k8s/health/k8s.yaml", "deploy health", "two pods with both probes"],
      [(c) => `kubectl exec ${c.pods("health")[0]?.metadata.name ?? "POD"} -n demo -- touch /tmp/not-ready`, "not ready", "its /ready now fails"],
      ["kubectl get endpoints health -n demo -o wide", "endpoints", "one address fewer"],
      [(c) => `kubectl exec ${c.pods("health")[0]?.metadata.name ?? "POD"} -n demo -- rm /tmp/not-ready`, "ready again", "back in the Service"],
      [(c) => `kubectl exec ${c.pods("health")[0]?.metadata.name ?? "POD"} -n demo -- touch /tmp/broken`, "break it", "its /healthz now fails"],
      ["kubectl get pods -n demo -l app=health", "get pods", "RESTARTS goes up"],
      ["kubectl describe pod -n demo -l app=health", "describe", "Unhealthy and Killing events"],
    ],
  },
  {
    id: "resources",
    title: "Resource requests and scheduling",
    lesson: [
      "Each container can say what it needs. **Requests** (`cpu: 250m`, `memory: 128Mi`) are what the scheduler reserves: a pod only goes to a node with that much left unreserved, otherwise it stays **Pending** with `Insufficient memory`. **Limits** are a ceiling at run time: a container over its memory limit is killed (OOMKilled), over its cpu limit slowed.",
      "Requests set the **QoS class** too: Guaranteed (requests equal limits), Burstable, or BestEffort (none), which decides who goes first when a node runs short. Each lab node has 2 CPUs and 2Gi; the lab schedules by requests but does not enforce limits at run time.",
    ],
    goal: "Ask for more memory than the cluster has, find out why a pod is Pending, and fix the request.",
    ready: (c) => (c.pushed("hello-py", "v1") ? true : "the hello-py image"),
    setup: BUILD,
    watch(c, m) {
      if (c.pods("hog").some((p) => /Insufficient (memory|cpu)/.test(p.status.conditions?.find((x) => x.type === "PodScheduled")?.message ?? ""))) m.pending = true;
    },
    checks: [
      { text: "a hog pod was Pending: Insufficient memory", ok: (c, m) => !!m.pending },
      { text: "with a smaller request, all 4 hog pods run", ok: (c, m) => m.pending && c.available("hog") && c.dep("hog").spec.replicas === 4 },
    ],
    cmds: [
      ["kubectl apply -f k8s/resources/hog.yaml", "deploy hog", "4 pods asking 1500Mi each"],
      ["kubectl get pods -n demo -l app=hog -o wide", "get pods", "one stays Pending"],
      ["kubectl describe pod -n demo -l app=hog", "describe", "FailedScheduling: Insufficient memory"],
      ["kubectl describe node lab-worker", "describe node", "Allocated resources"],
      ["edit k8s/resources/hog.yaml", "edit", "lower the memory request, save"],
      ["kubectl apply -f k8s/resources/hog.yaml", "apply again", "a rollout with the new request"],
      ["kubectl delete deploy hog -n demo", "clean up", "give the memory back"],
    ],
  },
  {
    id: "jobs",
    title: "Jobs and CronJobs",
    lesson: [
      "Not everything is a server. A **Job** runs pods until a number of them succeed (`completions`, `parallelism` at a time); a pod that fails is replaced, up to `backoffLimit` times, then the Job fails. Its pods use `restartPolicy: Never` or `OnFailure`, never Always. Finished pods stay, so you can read their logs.",
      "A **CronJob** makes a Job on a schedule (`*/1 * * * *`: every minute), keeps the last few, and can refuse to overlap (`concurrencyPolicy: Forbid`). `kubectl create job --from=cronjob/NAME` runs one now.",
    ],
    goal: "Run a Job to completion, see one fail its backoff limit, and have a CronJob run.",
    ready: (c) => (c.cluster.get("Namespace", null, "demo") ? true : "the demo namespace"),
    setup: "kubectl apply -f k8s/manifests/00-namespace.yaml",
    checks: [
      { text: "Job pi: 3 of 3 completions", ok: (c) => c.cluster.get("Job", "demo", "pi")?.status?.conditions?.some((x) => x.type === "Complete" && x.status === "True") },
      { text: "Job fails: failed after its backoff limit", ok: (c) => c.cluster.get("Job", "demo", "fails")?.status?.conditions?.some((x) => x.type === "Failed" && x.status === "True") },
      { text: "the CronJob tick made a Job that completed", ok: (c) => c.cluster.list("Job", "demo").some((j) => j.metadata.ownerReferences?.[0]?.kind === "CronJob" && j.status?.conditions?.some((x) => x.type === "Complete" && x.status === "True")) },
    ],
    cmds: [
      ["kubectl apply -f k8s/jobs/k8s.yaml", "apply jobs", "pi, fails, and the CronJob tick"],
      ["kubectl get jobs,pods -n demo", "get jobs", "COMPLETIONS, Completed pods"],
      ["kubectl logs job/pi -n demo", "logs", "what pi printed"],
      ["kubectl describe job fails -n demo", "describe fails", "BackoffLimitExceeded"],
      ["kubectl get cronjob -n demo", "get cronjob", "LAST SCHEDULE"],
      ["kubectl create job tick-now -n demo --from=cronjob/tick", "run tick now", "a Job from the CronJob's template"],
    ],
  },
  {
    id: "daemonset",
    title: "DaemonSets, taints and tolerations",
    lesson: [
      "Some pods belong on every node: log shippers, metrics agents, network plugins. A **DaemonSet** runs one pod per node that fits (its `nodeSelector`, the node's taints) and adds one when a node joins. Its pods even stay on cordoned nodes; `kubectl drain` needs `--ignore-daemonsets` to leave them.",
      "A **taint** marks a node: `NoSchedule` keeps new pods off, `NoExecute` also evicts the ones there. A pod runs on a tainted node only if it has a matching **toleration**. That's how nodes are reserved for some workloads (`dedicated=batch`), and how the control plane keeps ordinary pods off itself.",
    ],
    goal: "Run an agent on every node, taint a node so it's evicted, then tolerate the taint.",
    ready: (c) => (c.pushed("hello-py", "v1") && c.cluster.get("Namespace", null, "demo") ? true : "the hello-py image"),
    setup: BUILD + "; kubectl apply -f k8s/manifests/00-namespace.yaml",
    watch(c, m) {
      const ds = c.cluster.get("DaemonSet", "demo", "node-agent");
      const tainted = c.workers().filter((n) => (n.spec.taints ?? []).some((t) => t.key === "dedicated" && t.effect === "NoExecute"));
      if (ds && tainted.length && (ds.status?.desiredNumberScheduled ?? 3) < 3) m.evicted = true;
      if (m.evicted && tainted.length && ds?.status?.desiredNumberScheduled === 3 && ds.status.numberReady === 3) m.tolerated = true;
    },
    checks: [
      { text: "node-agent runs a ready pod on all 3 workers", ok: (c) => { const s = c.cluster.get("DaemonSet", "demo", "node-agent")?.status; return s?.desiredNumberScheduled === 3 && s.numberReady === 3; } },
      { text: "a dedicated=batch:NoExecute taint pushed it off a node", ok: (c, m) => !!m.evicted },
      { text: "with a toleration it runs on the tainted node again", ok: (c, m) => !!m.tolerated },
    ],
    cmds: [
      ["kubectl apply -f k8s/daemonset/k8s.yaml", "apply", "the node-agent DaemonSet"],
      ["kubectl get ds,pods -n demo -l app=node-agent -o wide", "get ds", "one pod per node"],
      ["kubectl taint nodes lab-worker3 dedicated=batch:NoExecute", "taint", "reserve lab-worker3"],
      ["edit k8s/daemonset/k8s.yaml", "edit", "uncomment the toleration, save"],
      ["kubectl apply -f k8s/daemonset/k8s.yaml", "apply again", "with the toleration"],
      ["kubectl describe node lab-worker3", "describe node", "Taints"],
      ["kubectl taint nodes lab-worker3 dedicated=batch:NoExecute-", "untaint", "remove the taint"],
    ],
  },
  {
    id: "fix",
    title: "Challenge: fix a broken app",
    lesson: [
      "`k8s/broken/k8s.yaml` deploys **hello-fix**, a copy of hello-py meant to answer at `http://fix.lab.test/`. It has four mistakes, each of a kind you'll meet for real. Nothing here tells you where they are; the tools you've used do.",
      "Work from the outside in: does the route find its Service, does the Service have endpoints, are the pods running, and why not? `kubectl describe` and `kubectl get events` say a lot; so does `yamllint`. Edit the file and apply it again after each fix.",
    ],
    goal: "Make http://fix.lab.test/ answer.",
    ready: (c) => (c.pushed("hello-py", "v1") && c.cluster.get("Gateway", "demo", "lab-gateway") ? true : "the hello-py image and the demo Gateway"),
    setup: `${BUILD}; ${DEPLOY}`,
    checks: [
      { text: "the hello-fix pods are ready", ok: (c) => c.available("hello-fix") },
      { text: "its Service has endpoints", ok: (c) => (c.cluster.get("Endpoints", "demo", "hello-fix")?.subsets ?? []).some((s) => s.addresses?.length) },
      { text: "http://fix.lab.test/ answered", ok: (c) => c.hit(/^http:\/\/fix\.lab\.test/) },
    ],
    hints: [
      "Start with `kubectl get pods -n demo -l app=hello-fix`: what state are they in, and what does describe say about the image?",
      "`kubectl get endpoints hello-fix -n demo` is empty? Compare the Service's selector with the pods' labels.",
      "Endpoints but still no answer? Which port does the container listen on, and which does the Service send to?",
      "Look at the HTTPRoute's backendRef: which port of the Service does it name? `kubectl describe httproute hello-fix -n demo`.",
    ],
    cmds: [
      ["yamllint k8s/broken", "yamllint", "what the linter sees"],
      ["kubectl apply -f k8s/broken", "apply it", "deploy (again, after each fix)"],
      ["edit k8s/broken/k8s.yaml", "edit", "the manifest"],
      ["kubectl get pods,svc,endpoints -n demo -l app=hello-fix", "get", "pods, service, endpoints"],
      ["kubectl describe pod -n demo -l app=hello-fix", "describe pods", "conditions and events"],
      ["curl -v http://fix.lab.test/", "curl -v", "follow the request"],
    ],
  },
];

// ----------------------------------------------------------------- UI --
// `root`: the tutorial panel. `run(cmd)` types a command into the terminal.
export function makeCourse(root, lab, { run, stages = STAGES, storage = safeStorage() } = {}) {
  const log = { lines: [], requests: [] };
  const c = labState(lab, log);
  const mem = {};
  let saved = {};
  try { saved = JSON.parse(storage.get("course") ?? "{}") ?? {}; } catch {}
  const st = { at: Math.min(saved.at ?? 0, stages.length - 1), done: new Set(saved.done ?? []), met: saved.met ?? {}, hints: saved.hints ?? {} };
  const save = () => storage.set("course", JSON.stringify({ at: st.at, done: [...st.done], met: st.met, hints: st.hints }));
  // Stages up to the first not done are open.
  const open = (i) => i === 0 || stages.slice(0, i).every((s) => st.done.has(s.id));

  // Requests through the lab network (curl, the Browser tab): for checks.
  const req = lab.net.request;
  lab.net.request = async (r, o) => {
    const out = await req(r, o);
    log.requests.push({ url: r.url, status: out.res?.status ?? 0 });
    if (log.requests.length > 500) log.requests.shift();
    later();
    return out;
  };

  function evaluate() {
    let changed = false;
    stages.forEach((s, i) => {
      if (!open(i) && i !== st.at) return;
      const m = (mem[s.id] ??= {});
      try { s.watch?.(c, m); } catch {}
      const met = (st.met[s.id] ??= []);
      s.checks.forEach((k, j) => {
        if (met.includes(j)) return;
        let ok = false;
        try { ok = !!k.ok(c, m); } catch {}
        if (ok) { met.push(j); changed = true; }
      });
      if (met.length === s.checks.length && !st.done.has(s.id)) { st.done.add(s.id); changed = true; }
    });
    if (changed) { save(); draw(); }
  }

  root.classList.add("course");
  root.addEventListener("click", (e) => {
    const b = e.target.closest("[data-act]");
    if (!b) return;
    const a = b.dataset.act, s = stages[st.at];
    if (a === "cmd") { const x = s.cmds[+b.dataset.i][0]; run(typeof x === "function" ? x(c) : x); }
    else if (a === "go") go(+b.dataset.i);
    else if (a === "next") go(st.at + 1);
    else if (a === "back") go(st.at - 1);
    else if (a === "skip") { st.done.add(s.id); save(); go(st.at + 1); }
    else if (a === "setup") run(s.setup);
    else if (a === "hint") { st.hints[s.id] = (st.hints[s.id] ?? 0) + 1; save(); draw(); }
    else if (a === "reset") { if (b.dataset.sure) { st.done.clear(); st.met = {}; st.hints = {}; st.at = 0; for (const k of Object.keys(mem)) delete mem[k]; save(); draw(); } else { b.dataset.sure = "1"; b.textContent = "Reset progress? Click again"; } }
  });

  function go(i) {
    if (i < 0 || i >= stages.length || !open(i)) return;
    st.at = i; save(); draw();
    root.scrollTop = 0;
    root.closest(".ide-side")?.scrollTo?.({ top: 0 });
  }

  function draw() {
    const s = stages[st.at], i = st.at;
    const met = st.met[s.id] ?? [];
    const done = st.done.has(s.id);
    let need = true;
    try { need = s.ready ? s.ready(c) : true; } catch {}
    const doneCount = stages.filter((x) => st.done.has(x.id)).length;
    const dots = stages.map((x, j) => `<button type="button" class="cs-dot${j === i ? " at" : ""}${st.done.has(x.id) ? " done" : ""}" data-act="go" data-i="${j}" ${open(j) ? "" : "disabled"} title="${j + 1}. ${esc(x.title)}${st.done.has(x.id) ? " (done)" : open(j) ? "" : " (locked)"}" aria-label="stage ${j + 1}: ${esc(x.title)}"></button>`).join("");
    const hints = (s.hints ?? []).slice(0, st.hints[s.id] ?? 0);
    root.innerHTML = `
      <div class="cs-head"><span class="cs-n">Stage ${i + 1} of ${stages.length}</span><span class="cs-prog">${doneCount} done</span></div>
      <div class="cs-dots" role="navigation" aria-label="stages">${dots}</div>
      <h3 class="cs-title">${esc(s.title)}</h3>
      ${s.lesson.map((p) => `<p class="cs-p">${fmt(p)}</p>`).join("")}
      ${need === true ? "" : `<div class="cs-need">The cluster starts empty when the page loads, and this stage needs ${esc(need)}. <button type="button" data-act="setup" class="cs-link">Set it up</button> runs the earlier stages' commands.</div>`}
      <div class="cs-goal${done ? " met" : ""}" aria-live="polite">
        <div class="cs-gh">${done ? "Goal met" : "Goal"}</div>
        <p>${fmt(s.goal)}</p>
        <ul>${s.checks.map((k, j) => `<li class="${met.includes(j) ? "ok" : ""}"><span aria-hidden="true">${met.includes(j) ? "✓" : "○"}</span> ${fmt(k.text)}</li>`).join("")}</ul>
      </div>
      ${hints.map((h, j) => `<p class="cs-hint"><b>Hint ${j + 1}.</b> ${fmt(h)}</p>`).join("")}
      ${s.hints && hints.length < s.hints.length ? `<button type="button" class="cs-link" data-act="hint">${hints.length ? "Another hint" : "Show a hint"}</button>` : ""}
      <div class="cmds">${s.cmds.map(([x, label, d], j) => `<button type="button" data-act="cmd" data-i="${j}"${typeof x === "string" ? ` title="${esc(x)}"` : ""}>${esc(label)}<span>${esc(d)}</span></button>`).join("")}</div>
      <div class="cs-nav">
        <button type="button" data-act="back" ${i ? "" : "disabled"}>Back</button>
        ${i + 1 < stages.length
          ? `<button type="button" class="cs-next" data-act="next" ${done ? "" : "disabled"}>Next: ${esc(stages[i + 1].title)}</button>`
          : `<span class="cs-end">${doneCount === stages.length ? "Course complete." : "The last stage."}</span>`}
      </div>
      ${!done && i + 1 < stages.length ? `<button type="button" class="cs-link cs-skip" data-act="skip">Skip this stage</button>` : ""}
      ${doneCount ? `<button type="button" class="cs-link cs-reset" data-act="reset">Reset progress</button>` : ""}`;
  }

  let t = 0;
  function later() { if (!t) t = setTimeout(() => { t = 0; evaluate(); }, 150); }
  lab.cluster.onChange(later);
  lab.onEngineChange?.(later);
  setInterval(evaluate, 1500);
  draw();
  evaluate();
  return {
    // A command line was run (the terminal, a button, the editor).
    note(line) { log.lines.push(String(line).trim()); if (log.lines.length > 500) log.lines.shift(); later(); },
    evaluate, go,
    get at() { return st.at; },
    get done() { return [...st.done]; },
    stages,
  };
}

function safeStorage() {
  return {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch {} },
  };
}
