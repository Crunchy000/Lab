// hello-web: the demo cluster's sample web image. Answers every request with
// the pod it runs in and its version, so scaling, load balancing and rolling
// updates show up in a plain curl.
//
//	hello-web [PORT]        (default 8080)
//
// Version comes from the build (go build -ldflags "-X main.version=2"); the
// pod's name and IP from the environment the kubelet sets.
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"sync/atomic"
)

var version = "1"

func main() {
	port := "8080"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	pod, ip := os.Getenv("POD_NAME"), os.Getenv("POD_IP")
	if pod == "" {
		pod = "hello-web"
	}
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if r.Header.Get("Accept") == "text/html" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, "<h1>hello v%s</h1><p>served by <b>%s</b> (%s), request %d</p>\n", version, pod, ip, n)
			return
		}
		fmt.Fprintf(w, "hello v%s from %s (%s), request %d\n", version, pod, ip, n)
	})
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	fmt.Printf("hello-web v%s listening on %s\n", version, ln.Addr())
	http.Serve(ln, mux)
}
