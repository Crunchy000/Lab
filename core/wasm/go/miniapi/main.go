// A tiny Kubernetes-API-shaped server for the browser demo: just enough of
// the discovery documents and the pods resource that `kubectl get`, `run`,
// `get -o yaml` and `delete` work against it. Pods are kept in memory and
// are "Running" at once; nothing runs them. Standard library only.
//
//	miniapi PORT
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type obj = map[string]any

var (
	mu   sync.Mutex
	pods = map[string]obj{}
	rv   = 1
	uid  = 1000
)

func send(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func status(w http.ResponseWriter, code int, reason, msg string) {
	send(w, code, obj{"kind": "Status", "apiVersion": "v1", "metadata": obj{}, "status": "Failure", "message": msg, "reason": reason, "code": code})
}

func age(p obj) string {
	t, _ := time.Parse(time.RFC3339, p["metadata"].(obj)["creationTimestamp"].(string))
	d := time.Since(t).Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

func list(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	names := make([]string, 0, len(pods))
	for n := range pods {
		names = append(names, n)
	}
	sort.Strings(names)
	if strings.Contains(r.Header.Get("Accept"), "as=Table") {
		rows := []obj{}
		for _, n := range names {
			p := pods[n]
			rows = append(rows, obj{"cells": []any{n, "1/1", "Running", "0", age(p)}, "object": obj{"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1", "metadata": p["metadata"]}})
		}
		send(w, 200, obj{"kind": "Table", "apiVersion": "meta.k8s.io/v1", "metadata": obj{"resourceVersion": fmt.Sprint(rv)},
			"columnDefinitions": []obj{{"name": "Name", "type": "string", "format": "name"}, {"name": "Ready", "type": "string"}, {"name": "Status", "type": "string"}, {"name": "Restarts", "type": "string"}, {"name": "Age", "type": "string"}},
			"rows": rows})
		return
	}
	items := []obj{}
	for _, n := range names {
		items = append(items, pods[n])
	}
	send(w, 200, obj{"kind": "PodList", "apiVersion": "v1", "metadata": obj{"resourceVersion": fmt.Sprint(rv)}, "items": items})
}

func main() {
	port := "6443"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, obj{"kind": "APIVersions", "versions": []string{"v1"}, "serverAddressByClientCIDRs": []obj{{"clientCIDR": "0.0.0.0/0", "serverAddress": "127.0.0.1:" + port}}})
	})
	mux.HandleFunc("/apis", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, obj{"kind": "APIGroupList", "apiVersion": "v1", "groups": []any{}})
	})
	mux.HandleFunc("/api/v1", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, obj{"kind": "APIResourceList", "groupVersion": "v1", "resources": []obj{
			{"name": "pods", "singularName": "pod", "namespaced": true, "kind": "Pod", "verbs": []string{"create", "delete", "get", "list"}, "shortNames": []string{"po"}},
		}})
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, obj{"major": "1", "minor": "34", "gitVersion": "v1.34.0-miniapi", "platform": "wasip1/wasm"})
	})
	mux.HandleFunc("/api/v1/namespaces/default/pods", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			list(w, r)
		case "POST":
			b, _ := io.ReadAll(r.Body)
			var p obj
			if err := json.Unmarshal(b, &p); err != nil {
				status(w, 400, "BadRequest", err.Error())
				return
			}
			md, _ := p["metadata"].(obj)
			name, _ := md["name"].(string)
			if name == "" {
				status(w, 422, "Invalid", "metadata.name is required")
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if _, ok := pods[name]; ok {
				status(w, 409, "AlreadyExists", fmt.Sprintf("pods %q already exists", name))
				return
			}
			rv++
			uid++
			md["namespace"] = "default"
			md["uid"] = fmt.Sprintf("00000000-0000-4000-8000-%012d", uid)
			md["resourceVersion"] = fmt.Sprint(rv)
			md["creationTimestamp"] = time.Now().UTC().Format(time.RFC3339)
			p["metadata"] = md
			p["apiVersion"], p["kind"] = "v1", "Pod"
			p["status"] = obj{"phase": "Running"}
			pods[name] = p
			send(w, 201, p)
		default:
			status(w, 405, "MethodNotAllowed", r.Method)
		}
	})
	mux.HandleFunc("/api/v1/namespaces/default/pods/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/default/pods/")
		mu.Lock()
		defer mu.Unlock()
		p, ok := pods[name]
		if !ok {
			status(w, 404, "NotFound", fmt.Sprintf("pods %q not found", name))
			return
		}
		switch r.Method {
		case "GET":
			send(w, 200, p)
		case "DELETE":
			delete(pods, name)
			rv++
			send(w, 200, p)
		default:
			status(w, 405, "MethodNotAllowed", r.Method)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		status(w, 404, "NotFound", "the server could not find the requested resource: "+r.URL.Path)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	fmt.Println("miniapi listening on", ln.Addr())
	http.Serve(ln, mux)
}
