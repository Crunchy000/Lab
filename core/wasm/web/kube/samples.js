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


def handle(method, path, query, body):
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
                                 os.environ.get("QUERY_STRING", ""), body)
    print(f"Status: {status}\\nContent-Type: {ctype}\\n\\n{text}", end="")
    print(f"{os.environ['REQUEST_METHOD']} {os.environ.get('REQUEST_URI', '/')} {status}", file=sys.stderr)
else:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import urlsplit

    class H(BaseHTTPRequestHandler):
        def go(self):
            u = urlsplit(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            status, ctype, text = handle(self.command, u.path, u.query, self.rfile.read(n).decode())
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

def handle(method, path, query)
  case path
  when "/healthz" then [200, "text/plain", "ok\\n"]
  when "/api"
    [200, "application/json", %({"app":"#{NAME}","pod":"#{POD}","ruby":"#{RUBY_VERSION}","method":"#{method}","query":"#{query}"})]
  when "/" then [200, "text/plain", "Hello from #{NAME} on pod #{POD} (Ruby #{RUBY_VERSION})\\n"]
  else [404, "text/plain", "#{path}: not found\\n"]
  end
end

if ENV["GATEWAY_INTERFACE"]
  status, ctype, text = handle(ENV["REQUEST_METHOD"], ENV["PATH_INFO"].to_s.empty? ? "/" : ENV["PATH_INFO"], ENV["QUERY_STRING"].to_s)
  print "Status: #{status}\\nContent-Type: #{ctype}\\n\\n#{text}"
  $stderr.puts "#{ENV["REQUEST_METHOD"]} #{ENV["REQUEST_URI"]} #{status}"
else
  require "socket"
  server = TCPServer.new(Integer(ENV.fetch("PORT", "8080")))
  loop do
    c = server.accept
    method, target = c.gets.to_s.split
    path, query = target.to_s.split("?", 2)
    while (l = c.gets) && l != "\\r\\n"; end
    status, ctype, text = handle(method, path, query.to_s)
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
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: hello
  namespace: demo
spec:
  parentRefs:
    - name: lab-gateway
  hostnames:
    - hello.lab.test
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /rb
      filters:
        - type: URLRewrite
          urlRewrite:
            path:
              type: ReplacePrefixMatch
              replacePrefixMatch: /
      backendRefs:
        - name: hello-rb
          port: 80
    - backendRefs:
        - name: hello-py
          port: 80
`;

const README = `The Kubernetes lab
==================

Build the images, push them to the lab registry, deploy, and call them:

  docker build -t registry.lab/hello-py:v1 k8s/hello-py
  docker push registry.lab/hello-py:v1
  docker build -t registry.lab/hello-rb:v1 k8s/hello-rb
  docker push registry.lab/hello-rb:v1
  kubectl apply -f k8s/manifests
  kubectl get pods -n demo -o wide
  curl http://hello-py.demo/api
  curl http://hello.lab.test/rb
  curl -v http://hello.lab.test/

Then try: kubectl scale deploy/hello-py -n demo --replicas=5,
kubectl logs deploy/hello-py -n demo, kubectl drain lab-worker2,
editing app.py, building :v2 and kubectl set image, kubectl rollout undo.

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
};
export const SAMPLE_DIRS = ["k8s/hello-py", "k8s/hello-rb", "k8s/manifests"];
