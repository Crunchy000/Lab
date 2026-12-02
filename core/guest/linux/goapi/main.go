// A tiny Kubernetes-shaped API server for the isolation core: enough of the
// API for `kubectl get --raw` and `kubectl get/create configmaps`, served
// over HTTPS by crypto/tls, with objects kept in files in the container.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

var mu sync.Mutex

const dir = "/var/lib/goapi"

func cert() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "core"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<33, 0), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func js(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

type obj = map[string]any

func list(ns string) []obj {
	mu.Lock()
	defer mu.Unlock()
	var items []obj
	ents, _ := os.ReadDir(dir + "/" + ns)
	for _, e := range ents {
		b, err := os.ReadFile(dir + "/" + ns + "/" + e.Name())
		var o obj
		if err == nil && json.Unmarshal(b, &o) == nil {
			items = append(items, o)
		}
	}
	return items
}

func main() {
	os.MkdirAll(dir+"/default", 0o755)
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("/livez", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, obj{"major": "1", "minor": "31", "gitVersion": "v1.31.0-core", "goVersion": runtime.Version(),
			"platform": runtime.GOOS + "/" + runtime.GOARCH, "compiler": "gc"})
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, obj{"kind": "APIVersions", "versions": []string{"v1"},
			"serverAddressByClientCIDRs": []obj{{"clientCIDR": "0.0.0.0/0", "serverAddress": "10.0.2.15:6443"}}})
	})
	mux.HandleFunc("/apis", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, obj{"kind": "APIGroupList", "apiVersion": "v1", "groups": []obj{}})
	})
	mux.HandleFunc("/api/v1", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, obj{"kind": "APIResourceList", "groupVersion": "v1", "resources": []obj{
			{"name": "configmaps", "singularName": "configmap", "namespaced": true, "kind": "ConfigMap",
				"verbs": []string{"create", "get", "list", "delete"}, "shortNames": []string{"cm"}},
		}})
	})
	mux.HandleFunc("/api/v1/namespaces/", func(w http.ResponseWriter, r *http.Request) {
		// /api/v1/namespaces/{ns}/configmaps[/{name}]
		p := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/")
		if len(p) < 2 || p[1] != "configmaps" || strings.ContainsAny(p[0], ".") {
			js(w, 404, obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404})
			return
		}
		ns := p[0]
		switch {
		case r.Method == "GET" && len(p) == 2:
			items := list(ns)
			if items == nil {
				items = []obj{}
			}
			js(w, 200, obj{"kind": "ConfigMapList", "apiVersion": "v1", "metadata": obj{"resourceVersion": "1"}, "items": items})
		case r.Method == "GET" && len(p) == 3:
			mu.Lock()
			b, err := os.ReadFile(dir + "/" + ns + "/" + p[2])
			mu.Unlock()
			if err != nil {
				js(w, 404, obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound",
					"message": fmt.Sprintf("configmaps %q not found", p[2]), "code": 404})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(b)
		case r.Method == "POST" && len(p) == 2:
			var o obj
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&o); err != nil {
				js(w, 400, obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": err.Error(), "code": 400})
				return
			}
			md, _ := o["metadata"].(map[string]any)
			name, _ := md["name"].(string)
			if name == "" || strings.ContainsAny(name, "/.") {
				js(w, 422, obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": "bad name", "code": 422})
				return
			}
			md["namespace"] = ns
			md["uid"] = fmt.Sprintf("%x", time.Now().UnixNano())
			md["creationTimestamp"] = time.Now().UTC().Format(time.RFC3339)
			md["resourceVersion"] = "1"
			b, _ := json.Marshal(o)
			mu.Lock()
			os.MkdirAll(dir+"/"+ns, 0o755)
			err := os.WriteFile(dir+"/"+ns+"/"+name, b, 0o644)
			mu.Unlock()
			if err != nil {
				js(w, 500, obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": err.Error(), "code": 500})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(201)
			w.Write(b)
		default:
			js(w, 405, obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "MethodNotAllowed", "code": 405})
		}
	})
	mux.HandleFunc("/quit", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "bye")
		go func() { time.Sleep(200 * time.Millisecond); os.Exit(0) }()
	})
	srv := &http.Server{Addr: ":6443", Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert()}}}
	fmt.Println("goapi: serving HTTPS on :6443,", runtime.Version(), "GOMAXPROCS", runtime.GOMAXPROCS(0))
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		fmt.Println("goapi:", err)
		os.Exit(1)
	}
}
