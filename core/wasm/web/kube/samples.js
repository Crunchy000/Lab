// The lab's sample apps, Dockerfiles and manifests (written to /k8s on the
// disk the first time the page runs), and `diskIo`, which lets docker build
// and kubectl apply read files from the shell's disk through tasks.

// io over a shell `exec` (rbox `cat` and `ls -R1p`): read(path) -> bytes or
// null; list(dir) -> [{ path, dir }] recursive, or null if not a directory.
export function diskIo(exec) {
  const abs = (p) => (p.startsWith("/") ? p : "/" + p).replace(/\/+$/, "") || "/";
  return {
    async read(path) {
      const r = await exec(["cat", abs(path)]);
      return r.code === 0 ? r.stdout : null;
    },
    async list(dir) {
      const d = abs(dir);
      const r = await exec(["ls", "-R1p", d]);
      const t = new TextDecoder().decode(r.stdout);
      if (r.code !== 0 || !t.startsWith(d + ":")) return null;
      const out = [];
      let cur = d;
      for (const l of t.split("\n")) {
        if (!l) continue;
        if (l.endsWith(":")) { cur = l.slice(0, -1); continue; }
        const p = `${cur === "/" ? "" : cur}/${l.replace(/\/$/, "")}`;
        out.push({ path: p, dir: l.endsWith("/") });
      }
      return out;
    },
  };
}

const APP_PY = `# hello-py: a tiny web app with only the standard library.
#
# In the lab each request runs this file once as a task on a node's core
# (CGI: the request is in the environment, the response is what it
# prints). Under real Docker there is no CGI, so it serves HTTP itself.
import json, os, sys, platform

NAME = os.environ.get("APP_NAME", "hello-py")
POD = os.environ.get("HOSTNAME", "?")
COLOR = os.environ.get("COLOR", "blue")
STYLE = """body { font: 16px/1.5 system-ui, sans-serif; margin: 0; background: #f4f5f7; color: #1d2330 }
main { max-width: 34rem; margin: 3rem auto; padding: 0 1rem }
.card { background: #fff; border-radius: 14px; padding: 1.5rem 1.75rem; border-top: 8px solid var(--c) }
h1 { margin: 0 0 .25rem; font-size: 1.6rem } dl { display: grid; grid-template-columns: auto 1fr; gap: .25rem 1rem }
dt { color: #667 } dd { margin: 0; font-family: ui-monospace, monospace } a { color: var(--c) }
"""


def page():
    # What a browser asks for (Accept: text/html); curl gets plain text.
    rows = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in [
        ("pod", POD), ("node", os.environ.get("NODE_NAME", "")),
        ("python", platform.python_version()), ("color", COLOR)])
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>{NAME}</title>'
            f'<link rel="stylesheet" href="/style.css"></head>'
            f'<body style="--c: {COLOR}"><main><div class="card"><h1>Hello from {NAME}</h1>'
            f'<p>Served by a Python task on a node of the cluster. Reload to land on another pod.</p>'
            f'<dl>{rows}</dl><p><a href="/api">/api</a> · <a href="http://hello-rb.lab.test/">hello-rb</a></p>'
            f'</div></main></body></html>\\n')


def handle(method, path, query, body, accept=""):
    if path == "/style.css":
        return 200, "text/css", STYLE
    if path == "/" and "text/html" in accept:
        return 200, "text/html; charset=utf-8", page()
    if path == "/healthz":
        return 200, "text/plain", "ok\\n"
    if path == "/api":
        return 200, "application/json", json.dumps({
            "app": NAME, "pod": POD, "python": platform.python_version(),
            "method": method, "query": query, "body": body,
            "node": os.environ.get("NODE_NAME", "")})
    if path == "/":
        return 200, "text/plain", f"Hello from {NAME} on pod {POD} (Python {platform.python_version()})\\n"
    return 404, "text/plain", f"{path}: not found\\n"


if "GATEWAY_INTERFACE" in os.environ:
    body = sys.stdin.read() if os.environ.get("CONTENT_LENGTH") else ""
    status, ctype, text = handle(os.environ["REQUEST_METHOD"], os.environ.get("PATH_INFO") or "/",
                                 os.environ.get("QUERY_STRING", ""), body, os.environ.get("HTTP_ACCEPT", ""))
    print(f"Status: {status}\\nContent-Type: {ctype}\\n\\n{text}", end="")
    print(f"{os.environ['REQUEST_METHOD']} {os.environ.get('REQUEST_URI', '/')} {status}", file=sys.stderr)
else:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import urlsplit

    class H(BaseHTTPRequestHandler):
        def go(self):
            u = urlsplit(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            status, ctype, text = handle(self.command, u.path, u.query, self.rfile.read(n).decode(),
                                         self.headers.get("Accept", ""))
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(text.encode())
        do_GET = do_POST = go

    HTTPServer(("", int(os.environ.get("PORT", "8080"))), H).serve_forever()
`;

const DOCKERFILE_PY = `FROM python:3.12
WORKDIR /app
COPY app.py .
ENV APP_NAME=hello-py
EXPOSE 8080
CMD ["python", "app.py"]
`;

const APP_RB = `# hello-rb: a tiny web app with no gems and no standard library.
#
# In the lab each request runs this file once as a task (CGI). Under real
# Docker it serves HTTP itself with a TCPServer.
NAME = ENV.fetch("APP_NAME", "hello-rb")
POD = ENV.fetch("HOSTNAME", "?")
COLOR = ENV.fetch("COLOR", "red")
STYLE = <<~CSS
  body { font: 16px/1.5 system-ui, sans-serif; margin: 0; background: #faf6f2; color: #2a1d1d }
  main { max-width: 34rem; margin: 3rem auto; padding: 0 1rem }
  .card { background: #fff; border-radius: 14px; padding: 1.5rem 1.75rem; border-left: 8px solid var(--c) }
  h1 { margin: 0 0 .25rem; font-size: 1.6rem } ul { padding-left: 1.2rem } a { color: var(--c) }
  code { font-family: ui-monospace, monospace }
CSS

# What a browser asks for (Accept: text/html); curl gets plain text.
def page
  items = { "pod" => POD, "node" => ENV.fetch("NODE_NAME", ""), "ruby" => RUBY_VERSION, "color" => COLOR }
    .map { |k, v| "<li>#{k}: <code>#{v}</code></li>" }.join
  %(<!doctype html><html><head><meta charset="utf-8"><title>#{NAME}</title>) +
    %(<link rel="stylesheet" href="/style.css"></head><body style="--c: #{COLOR}"><main><div class="card">) +
    %(<h1>Hello from #{NAME}</h1><p>Served by a Ruby task on one of the cluster's nodes.</p><ul>#{items}</ul>) +
    %(<p><a href="/api">/api</a> · <a href="http://hello-py.lab.test/">hello-py</a></p></div></main></body></html>\\n)
end

def handle(method, path, query, accept = "")
  case path
  when "/style.css" then [200, "text/css", STYLE]
  when "/" then accept.include?("text/html") ? [200, "text/html; charset=utf-8", page] : [200, "text/plain", "Hello from #{NAME} on pod #{POD} (Ruby #{RUBY_VERSION})\\n"]
  when "/healthz" then [200, "text/plain", "ok\\n"]
  when "/api"
    [200, "application/json", %({"app":"#{NAME}","pod":"#{POD}","ruby":"#{RUBY_VERSION}","method":"#{method}","query":"#{query}"})]
  else [404, "text/plain", "#{path}: not found\\n"]
  end
end

if ENV["GATEWAY_INTERFACE"]
  status, ctype, text = handle(ENV["REQUEST_METHOD"], ENV["PATH_INFO"].to_s.empty? ? "/" : ENV["PATH_INFO"], ENV["QUERY_STRING"].to_s, ENV["HTTP_ACCEPT"].to_s)
  print "Status: #{status}\\nContent-Type: #{ctype}\\n\\n#{text}"
  $stderr.puts "#{ENV["REQUEST_METHOD"]} #{ENV["REQUEST_URI"]} #{status}"
else
  require "socket"
  server = TCPServer.new(Integer(ENV.fetch("PORT", "8080")))
  loop do
    c = server.accept
    method, target = c.gets.to_s.split
    path, query = target.to_s.split("?", 2)
    accept = ""
    while (l = c.gets) && l != "\\r\\n"
      accept = l.split(":", 2)[1].strip if l.downcase.start_with?("accept:")
    end
    status, ctype, text = handle(method, path, query.to_s, accept)
    c.print "HTTP/1.1 #{status} X\\r\\nContent-Type: #{ctype}\\r\\nContent-Length: #{text.bytesize}\\r\\nConnection: close\\r\\n\\r\\n#{text}"
    c.close
  end
end
`;

const DOCKERFILE_RB = `FROM ruby:3.4
WORKDIR /app
COPY app.rb .
ENV APP_NAME=hello-rb
EXPOSE 8080
CMD ["ruby", "app.rb"]
`;

const NS = `apiVersion: v1
kind: Namespace
metadata:
  name: demo
`;

const deploy = (name, replicas, color) => `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${name}
  namespace: demo
  labels:
    app: ${name}
spec:
  replicas: ${replicas}
  selector:
    matchLabels:
      app: ${name}
  template:
    metadata:
      labels:
        app: ${name}
    spec:
      containers:
        - name: web
          image: registry.lab/${name}:v1
          ports:
            - name: http
              containerPort: 8080
          env:
            - name: COLOR
              value: ${color}
            - name: NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
---
apiVersion: v1
kind: Service
metadata:
  name: ${name}
  namespace: demo
spec:
  selector:
    app: ${name}
  ports:
    - name: http
      port: 80
      targetPort: http
`;

const GATEWAY = `apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: lab-gateway
  namespace: demo
spec:
  gatewayClassName: lab
  listeners:
    - name: http
      protocol: HTTP
      port: 80
      allowedRoutes:
        namespaces:
          from: Same
---
# Each app on its own name, through the one Gateway.
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: hello-py
  namespace: demo
spec:
  parentRefs:
    - name: lab-gateway
  hostnames:
    - hello-py.lab.test
  rules:
    - backendRefs:
        - name: hello-py
          port: 80
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: hello-rb
  namespace: demo
spec:
  parentRefs:
    - name: lab-gateway
  hostnames:
    - hello-rb.lab.test
  rules:
    - backendRefs:
        - name: hello-rb
          port: 80
`;

const APP_FLASK = `# hello-flask: a Flask app, installed with pip when the image is built.
#
# pip in the lab fetches Flask and what it needs from PyPI (the page does
# the download) and installs each as a wheel the Python imports from. In
# the lab each request runs this file once (CGI); under real Docker it
# runs Flask's own server.
import os
from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)
POD = os.environ.get("HOSTNAME", "?")
PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>hello-flask</title>
<style>body { font: 16px/1.5 system-ui, sans-serif; margin: 0; background: #f4f5f7; color: #1d2330 }
main { max-width: 34rem; margin: 3rem auto; padding: 0 1rem }
.card { background: #fff; border-radius: 14px; padding: 1.5rem 1.75rem; border-top: 8px solid seagreen }
input, button { font: inherit; padding: .3rem .6rem }</style></head>
<body><main><div class="card"><h1>Hello, {{ name }}!</h1>
<p>Flask {{ version }} on pod {{ pod }}, installed from PyPI by pip in the lab.</p>
<form><input name="name" placeholder="your name" value="{{ name }}"> <button>Say hello</button></form>
<p><a href="/api?name={{ name }}">/api</a></p></div></main></body></html>
"""


@app.route("/")
def index():
    from importlib.metadata import version
    return render_template_string(PAGE, name=request.args.get("name", "world"), pod=POD, version=version("flask"))


@app.route("/api")
def api():
    return jsonify(app="hello-flask", pod=POD, name=request.args.get("name", "world"))


@app.route("/healthz")
def healthz():
    return "ok\\n"


if __name__ == "__main__":
    if "GATEWAY_INTERFACE" in os.environ:
        from wsgiref.handlers import CGIHandler
        CGIHandler().run(app)
    else:
        app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
`;

const DOCKERFILE_FLASK = `FROM python:3.12
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app.py .
EXPOSE 8080
CMD ["python", "app.py"]
`;

const FLASK_YAML = `# hello-flask: its own name on the Gateway (k8s/manifests/gateway.yaml).
apiVersion: v1
kind: Namespace
metadata:
  name: demo
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hello-flask
  namespace: demo
  labels:
    app: hello-flask
spec:
  replicas: 2
  selector:
    matchLabels:
      app: hello-flask
  template:
    metadata:
      labels:
        app: hello-flask
    spec:
      containers:
        - name: web
          image: registry.lab/hello-flask:v1
          ports:
            - name: http
              containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
---
apiVersion: v1
kind: Service
metadata:
  name: hello-flask
  namespace: demo
spec:
  selector:
    app: hello-flask
  ports:
    - name: http
      port: 80
      targetPort: http
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: hello-flask
  namespace: demo
spec:
  parentRefs:
    - name: lab-gateway
  hostnames:
    - hello-flask.lab.test
  rules:
    - backendRefs:
        - name: hello-flask
          port: 80
`;

const APP_GUESTBOOK = `# guestbook: a ConfigMap, a Secret and a PersistentVolumeClaim at work.
#
# * GREETING comes from the ConfigMap guestbook-config (envFrom), fixed when
#   the container starts.
# * /etc/guestbook/theme.css is a file from the same ConfigMap (a volume):
#   edit the ConfigMap and the next request has the new file.
# * ADMIN_TOKEN comes from the Secret guestbook-admin (secretKeyRef); you
#   make it with kubectl create secret, so it is not in the YAML.
# * Entries go to /data/entries.txt on the claim guestbook-data, so they
#   survive the pod being deleted or the deployment being rolled out.
import html, os, sys, urllib.parse

GREETING = os.environ.get("GREETING", "Hello")
TOKEN = os.environ.get("ADMIN_TOKEN", "")
POD = os.environ.get("HOSTNAME", "?")
DATA = "/data/entries.txt"


def entries():
    try:
        with open(DATA) as f:
            return [l.rstrip("\\n") for l in f if l.strip()]
    except FileNotFoundError:
        return []


def theme():
    try:
        with open("/etc/guestbook/theme.css") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def page(note=""):
    items = "".join(f"<li>{html.escape(e)}</li>" for e in reversed(entries())) or "<li><em>No entries yet.</em></li>"
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>guestbook</title>'
            f'<style>{theme()}</style></head><body><main>'
            f'<h1>{html.escape(GREETING)}, visitor!</h1>'
            f'<p class="meta">pod {POD}, {len(entries())} entries on the volume, admin token {"set" if TOKEN else "missing"}</p>'
            f'{note}<form method="post" action="/sign"><input name="text" maxlength="200" placeholder="Leave a message" required> '
            f'<button>Sign</button></form><ul>{items}</ul>'
            f'<form method="post" action="/clear"><input name="token" type="password" placeholder="admin token"> <button>Clear all</button></form>'
            f'</main></body></html>\\n')


def respond(status, ctype, body, extra=""):
    print(f"Status: {status}\\nContent-Type: {ctype}\\n{extra}\\n{body}", end="")


method = os.environ.get("REQUEST_METHOD", "GET")
path = os.environ.get("PATH_INFO") or "/"
form = {}
if method == "POST":
    raw = sys.stdin.read(int(os.environ.get("CONTENT_LENGTH") or 0))
    form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

if path == "/healthz":
    respond(200, "text/plain", "ok\\n")
elif path == "/api":
    import json
    respond(200, "application/json", json.dumps({"greeting": GREETING, "pod": POD, "entries": entries()}))
elif path == "/sign" and method == "POST":
    text = " ".join(form.get("text", "").split())[:200]
    if text:
        os.makedirs("/data", exist_ok=True)
        with open(DATA, "a") as f:
            f.write(text + "\\n")
    respond(303, "text/plain", "signed\\n", "Location: /\\n")
elif path == "/clear" and method == "POST":
    if TOKEN and form.get("token") == TOKEN:
        open(DATA, "w").close()
        respond(303, "text/plain", "cleared\\n", "Location: /\\n")
    else:
        respond(403, "text/html; charset=utf-8", page('<p class="err">Wrong admin token.</p>'))
elif path == "/":
    respond(200, "text/html; charset=utf-8", page())
else:
    respond(404, "text/plain", f"{path}: not found\\n")
print(f"{method} {path}", file=sys.stderr)
`;

const DOCKERFILE_GUESTBOOK = `FROM python:3.12
WORKDIR /app
COPY app.py .
EXPOSE 8080
CMD ["python", "app.py"]
`;

const GUESTBOOK_YAML = `# guestbook: configuration in a ConfigMap, a password in a Secret, data on a
# PersistentVolumeClaim. Make the Secret first (it is not in this file):
#   kubectl create secret generic guestbook-admin -n demo --from-literal=token=s3cret
apiVersion: v1
kind: Namespace
metadata:
  name: demo
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: guestbook-config
  namespace: demo
data:
  GREETING: Welcome
  theme.css: |
    body { font: 16px/1.5 system-ui, sans-serif; margin: 0; background: #f4f5f7; color: #1d2330 }
    main { max-width: 34rem; margin: 2.5rem auto; padding: 1.5rem 1.75rem; background: #fff; border-radius: 14px; border-top: 8px solid darkorange }
    h1 { margin: 0 } .meta { color: #667; font-size: 14px } .err { color: #b00 }
    input, button { font: inherit; padding: .3rem .6rem } li { margin: .25rem 0 }
---
# Storage that outlives the pod: the default StorageClass ("standard")
# makes a PersistentVolume for it.
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: guestbook-data
  namespace: demo
spec:
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 100Mi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: guestbook
  namespace: demo
  labels:
    app: guestbook
spec:
  replicas: 1
  # ReadWriteOnce: stop the old pod before the new one starts.
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: guestbook
  template:
    metadata:
      labels:
        app: guestbook
    spec:
      containers:
        - name: web
          image: registry.lab/guestbook:v1
          ports:
            - name: http
              containerPort: 8080
          envFrom:
            - configMapRef:
                name: guestbook-config
          env:
            - name: ADMIN_TOKEN
              valueFrom:
                secretKeyRef:
                  name: guestbook-admin
                  key: token
          volumeMounts:
            - name: config
              mountPath: /etc/guestbook
              readOnly: true
            - name: data
              mountPath: /data
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
      volumes:
        - name: config
          configMap:
            name: guestbook-config
            items:
              - key: theme.css
                path: theme.css
        - name: data
          persistentVolumeClaim:
            claimName: guestbook-data
---
apiVersion: v1
kind: Service
metadata:
  name: guestbook
  namespace: demo
spec:
  selector:
    app: guestbook
  ports:
    - name: http
      port: 80
      targetPort: http
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: guestbook
  namespace: demo
spec:
  parentRefs:
    - name: lab-gateway
  hostnames:
    - guestbook.lab.test
  rules:
    - backendRefs:
        - name: guestbook
          port: 80
`;

const PDB_YAML = `# Disruption budgets: how many of an app's pods a planned disruption (kubectl
# drain, which evicts pods) may take down at once. They don't stop a node
# from crashing; they make maintenance wait for replacements.
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: hello-py
  namespace: demo
spec:
  minAvailable: 2          # of hello-py's 3 replicas: one may go at a time
  selector:
    matchLabels:
      app: hello-py
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: hello-rb
  namespace: demo
spec:
  maxUnavailable: 1
  selector:
    matchLabels:
      app: hello-rb
`;

// The course's last stage: hello-py again as hello-fix, with four mistakes.
const BROKEN_YAML = `# hello-fix: should answer at http://fix.lab.test/ (the course's last stage).
# It doesn't. Find out why with kubectl get, describe, events and yamllint.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hello-fix
  namespace: demo
  labels:
    app: hello-fix
spec:
  replicas: 2
  selector:
    matchLabels:
      app: hello-fix
  template:
    metadata:
      labels:
        app: hello-fix
    spec:
      containers:
        - name: web
          image: registry.lab/hello-py:v1.0
          ports:
            - name: http
              containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
---
apiVersion: v1
kind: Service
metadata:
  name: hello-fix
  namespace: demo
  labels:
    app: hello-fix
spec:
  selector:
    app: hellofix
  ports:
    - name: http
      port: 80
      targetPort: 8000
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: hello-fix
  namespace: demo
  labels:
    app: hello-fix
spec:
  parentRefs:
    - name: lab-gateway
  hostnames:
    - fix.lab.test
  rules:
    - backendRefs:
        - name: hello-fix
          port: 8080
`;

// The course's health-check stage: an app whose health you can break.
const APP_HEALTH = `# health: liveness and readiness, by hand.
#
# /healthz answers 500 while /tmp/broken exists (the liveness probe's path):
#   kubectl exec POD -n demo -- touch /tmp/broken
# The kubelet restarts the container, which starts again from its image,
# without the file: restarting fixed it.
# /ready answers 503 while /tmp/not-ready exists (the readiness probe's path):
# the pod is taken out of its Service until the file goes:
#   kubectl exec POD -n demo -- touch /tmp/not-ready
#   kubectl exec POD -n demo -- rm /tmp/not-ready
import os

POD = os.environ.get("HOSTNAME", "?")
path = os.environ.get("PATH_INFO") or "/"
broken, busy = os.path.exists("/tmp/broken"), os.path.exists("/tmp/not-ready")


def respond(status, body, ctype="text/plain"):
    print(f"Status: {status}\\nContent-Type: {ctype}\\n\\n{body}", end="")


if path == "/healthz":
    respond(500 if broken else 200, "broken\\n" if broken else "ok\\n")
elif path == "/ready":
    respond(503 if busy else 200, "not ready\\n" if busy else "ready\\n")
elif path == "/":
    respond(200, f"<!doctype html><title>health</title><h1>health</h1><p>pod {POD}: "
            f"{'broken (liveness fails)' if broken else 'alive'}, {'not ready' if busy else 'ready'}</p>\\n", "text/html")
else:
    respond(404, "not found\\n")
`;

const DOCKERFILE_HEALTH = `FROM python:3.12
WORKDIR /app
COPY app.py .
EXPOSE 8080
CMD ["python", "app.py"]
`;

const HEALTH_YAML = `# health: two pods with a liveness and a readiness probe.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: health
  namespace: demo
  labels:
    app: health
spec:
  replicas: 2
  selector:
    matchLabels:
      app: health
  template:
    metadata:
      labels:
        app: health
    spec:
      containers:
        - name: web
          image: registry.lab/health:v1
          ports:
            - name: http
              containerPort: 8080
          # Is the process alive? If not (twice in a row), restart it.
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            periodSeconds: 3
            failureThreshold: 2
          # Can it take requests now? If not, take it out of the Service.
          readinessProbe:
            httpGet:
              path: /ready
              port: http
            periodSeconds: 2
            failureThreshold: 1
---
apiVersion: v1
kind: Service
metadata:
  name: health
  namespace: demo
  labels:
    app: health
spec:
  selector:
    app: health
  ports:
    - name: http
      port: 80
      targetPort: http
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: health
  namespace: demo
spec:
  parentRefs:
    - name: lab-gateway
  hostnames:
    - health.lab.test
  rules:
    - backendRefs:
        - name: health
          port: 80
`;

// Requests: what the scheduler reserves on a node for each pod. Each lab
// node has 2 CPUs and 2Gi; four pods asking 1500Mi don't fit three nodes.
const HOG_YAML = `# hog: each pod asks for 1500Mi of memory. The scheduler only places a pod
# on a node with that much left unreserved (kubectl describe node shows it).
# Lower the request (say 400Mi) and apply again.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hog
  namespace: demo
  labels:
    app: hog
spec:
  replicas: 4
  selector:
    matchLabels:
      app: hog
  template:
    metadata:
      labels:
        app: hog
    spec:
      containers:
        - name: web
          image: registry.lab/hello-py:v1
          ports:
            - containerPort: 8080
          resources:
            requests:
              cpu: 250m
              memory: 1500Mi
            limits:
              cpu: 500m
              memory: 1500Mi
`;

const JOBS_YAML = `# Jobs run pods to completion; CronJobs make Jobs on a schedule.
# pi: three pods, two at a time, each prints pi to 50 places.
apiVersion: batch/v1
kind: Job
metadata:
  name: pi
  namespace: demo
spec:
  completions: 3
  parallelism: 2
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: pi
          image: python:3.12
          command:
            - python
            - -c
            - |
              def arccot(x, unity):
                  total = term = unity // x
                  n, sign = 3, -1
                  while term:
                      term //= x * x
                      total += sign * (term // n)
                      n, sign = n + 2, -sign
                  return total
              u = 10 ** 60
              pi = 4 * (4 * arccot(5, u) - arccot(239, u))
              s = str(pi)
              print("pi = " + s[0] + "." + s[1:51])
---
# fails: exits 1 every time; after backoffLimit retries the Job fails.
apiVersion: batch/v1
kind: Job
metadata:
  name: fails
  namespace: demo
spec:
  backoffLimit: 2
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: fail
          image: python:3.12
          command: ["python", "-c", "import sys; print('something went wrong', file=sys.stderr); sys.exit(1)"]
---
# tick: a Job every minute (times are UTC).
apiVersion: batch/v1
kind: CronJob
metadata:
  name: tick
  namespace: demo
spec:
  schedule: "*/1 * * * *"
  successfulJobsHistoryLimit: 3
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: OnFailure
          containers:
            - name: tick
              image: python:3.12
              command: ["python", "-c", "import time; print('tick at', time.strftime('%H:%M:%S'))"]
`;

// A DaemonSet: one pod per node, for node agents (logs, metrics).
const DAEMONSET_YAML = `# node-agent: one pod on every worker node.
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
  namespace: demo
  labels:
    app: node-agent
spec:
  selector:
    matchLabels:
      app: node-agent
  template:
    metadata:
      labels:
        app: node-agent
    spec:
      # A node tainted dedicated=batch:NoExecute evicts pods that don't
      # tolerate it. To keep the agent there too, uncomment:
      # tolerations:
      #   - key: dedicated
      #     operator: Equal
      #     value: batch
      #     effect: NoExecute
      containers:
        - name: agent
          image: registry.lab/hello-py:v1
          ports:
            - containerPort: 8080
          env:
            - name: NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
`;

const LABELS_YAML = `# cache-agent: a DaemonSet that only runs on nodes with fast disks.
# Its nodeSelector picks nodes by label, so it runs nowhere until a node
# has one: kubectl label node lab-worker2 disk=ssd
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: cache-agent
  namespace: demo
  labels:
    app: cache-agent
spec:
  selector:
    matchLabels:
      app: cache-agent
  template:
    metadata:
      labels:
        app: cache-agent
    spec:
      nodeSelector:
        disk: ssd
      containers:
        - name: agent
          image: registry.lab/hello-py:v1
          ports:
            - containerPort: 8080
`;

const README = `The Kubernetes lab
==================

Build the images, push them to the lab registry, deploy, and call them:

  docker build -t registry.lab/hello-py:v1 k8s/hello-py
  docker push registry.lab/hello-py:v1
  docker build -t registry.lab/hello-rb:v1 k8s/hello-rb
  docker push registry.lab/hello-rb:v1
  yamllint k8s/manifests
  kubectl apply -f k8s/manifests
  kubectl get pods -n demo -o wide
  curl http://hello-py.demo/api
  curl http://hello-py.lab.test/
  curl -v http://hello-rb.lab.test/api

Or open http://hello-py.lab.test/ in the Browser tab.

A Flask app, with pip (packages come from PyPI; pure-Python ones only):

  docker build -t registry.lab/hello-flask:v1 k8s/hello-flask
  docker push registry.lab/hello-flask:v1
  kubectl apply -f k8s/hello-flask/k8s.yaml
  browse http://hello-flask.lab.test/

pip works in the terminal too: pip install requests, then python.

Configuration, secrets and storage (a guestbook):

  kubectl create secret generic guestbook-admin -n demo --from-literal=token=s3cret
  docker build -t registry.lab/guestbook:v1 k8s/guestbook
  docker push registry.lab/guestbook:v1
  kubectl apply -f k8s/guestbook/k8s.yaml
  browse http://guestbook.lab.test/      (sign it a few times)
  kubectl delete pod -n demo -l app=guestbook    (the entries stay: they are on the claim)
  kubectl get pvc,pv -n demo
  kubectl get secret guestbook-admin -n demo -o jsonpath='{.data.token}' | base64 -d

Edit theme.css in the ConfigMap (kubectl apply after editing the file) and
reload: mounted files follow the ConfigMap; env (GREETING) changes only
when the pod restarts (kubectl rollout restart deploy/guestbook -n demo).

Worker resets. Planned maintenance: drain the node (its pods are evicted,
as far as their PodDisruptionBudgets allow, and start elsewhere), reboot
it, and let pods back on:

  kubectl apply -f k8s/resilience        (budgets for hello-py and hello-rb)
  kubectl get pdb -n demo
  kubectl drain lab-worker2
  docker restart lab-worker2             (kind runs each node as a container)
  kubectl uncordon lab-worker2

Unplanned: stop the node the guestbook runs on, without draining it.

  kubectl get pods -n demo -o wide       (find the guestbook's node)
  docker stop lab-worker2
  kubectl get nodes                      (NotReady once the node misses its heartbeats)
  kubectl get pods -n demo -o wide       (evicted after 20 s; Terminating until the node returns)
  kubectl describe pod -n demo -l app=guestbook  (Multi-Attach: its volume is still on the lost node)
  docker start lab-worker2

The lab's clock is faster than a real cluster's: NotReady after 8 s (40 s),
eviction 20 s after that (tolerationSeconds 300), the volume force-detached
15 s after its pod is deleted (6 minutes). Pods that set their own
tolerationSeconds keep it. kubectl delete pod NAME --force --grace-period=0
removes a pod stuck Terminating on a lost node; so does
kubectl taint nodes lab-worker2 node.kubernetes.io/out-of-service=nodeshutdown:NoExecute.

More (the course in the side panel walks through each):

  k8s/health      liveness and readiness probes (kubectl exec ... touch /tmp/broken)
  k8s/resources   requests: a pod that doesn't fit stays Pending
  k8s/jobs        a Job, a Job that fails its backoff limit, a CronJob
  k8s/labels      a DaemonSet that picks its nodes by label (kubectl label node ...)
  k8s/daemonset   one pod per node; kubectl taint nodes lab-worker3 dedicated=batch:NoExecute
  k8s/broken      a broken app to fix: make http://fix.lab.test/ answer

Then try: kubectl scale deploy/hello-py -n demo --replicas=5,
kubectl logs deploy/hello-py -n demo, editing app.py, building :v2 and kubectl set image, kubectl rollout undo.

The cluster has three worker nodes, each a verified core in its own Web
Worker. Every container process is a WASI task on one of them; a server
container runs its command once per request (CGI).
`;

export const SAMPLE_FILES = {
  "k8s/README.txt": README,
  "k8s/hello-py/app.py": APP_PY,
  "k8s/hello-py/Dockerfile": DOCKERFILE_PY,
  "k8s/hello-rb/app.rb": APP_RB,
  "k8s/hello-rb/Dockerfile": DOCKERFILE_RB,
  "k8s/manifests/00-namespace.yaml": NS,
  "k8s/manifests/hello-py.yaml": deploy("hello-py", 3, "blue"),
  "k8s/manifests/hello-rb.yaml": deploy("hello-rb", 2, "red"),
  "k8s/manifests/gateway.yaml": GATEWAY,
  "k8s/hello-flask/app.py": APP_FLASK,
  "k8s/hello-flask/requirements.txt": "flask>=3\n",
  "k8s/hello-flask/Dockerfile": DOCKERFILE_FLASK,
  "k8s/hello-flask/k8s.yaml": FLASK_YAML,
  "k8s/guestbook/app.py": APP_GUESTBOOK,
  "k8s/guestbook/Dockerfile": DOCKERFILE_GUESTBOOK,
  "k8s/guestbook/k8s.yaml": GUESTBOOK_YAML,
  "k8s/resilience/pdb.yaml": PDB_YAML,
  "k8s/broken/k8s.yaml": BROKEN_YAML,
  "k8s/health/app.py": APP_HEALTH,
  "k8s/health/Dockerfile": DOCKERFILE_HEALTH,
  "k8s/health/k8s.yaml": HEALTH_YAML,
  "k8s/resources/hog.yaml": HOG_YAML,
  "k8s/jobs/k8s.yaml": JOBS_YAML,
  "k8s/daemonset/k8s.yaml": DAEMONSET_YAML,
  "k8s/labels/k8s.yaml": LABELS_YAML,
};
export const SAMPLE_DIRS = ["k8s/hello-py", "k8s/hello-rb", "k8s/hello-flask", "k8s/guestbook", "k8s/resilience", "k8s/broken", "k8s/health", "k8s/resources", "k8s/jobs", "k8s/daemonset", "k8s/labels", "k8s/manifests"];
