// Network checks for Go containers on the core's sockets.
//
//	nettest self             an http server and client in one container
//	nettest serve PORT N     an http server that answers N requests, then exits
//	nettest get PORT PATH    an http client: GET http://127.0.0.1:PORT/PATH
package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

func serve(ln net.Listener, n int) {
	var wg sync.WaitGroup
	wg.Add(n)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s from %s (%s)\n", r.URL.Path, ln.Addr(), r.RemoteAddr)
		wg.Done()
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	wg.Wait()
	time.Sleep(20 * time.Millisecond) // let the last response go out
	srv.Close()
}

func get(port, path string) (string, error) {
	resp, err := http.Get("http://127.0.0.1:" + port + path)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return fmt.Sprintf("%s %s", resp.Status, b), err
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: nettest self | serve PORT N | get PORT PATH")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "self":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Println("listen:", err)
			os.Exit(1)
		}
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		done := make(chan struct{})
		go func() { serve(ln, 3); close(done) }()
		for _, p := range []string{"/a", "/b", "/c"} {
			s, err := get(port, p)
			fmt.Printf("%q %v\n", s, err)
			if err != nil {
				os.Exit(1)
			}
		}
		<-done
		fmt.Println("self ok")
	case "serve":
		ln, err := net.Listen("tcp", "127.0.0.1:"+os.Args[2])
		if err != nil {
			fmt.Println("listen:", err)
			os.Exit(1)
		}
		n, _ := strconv.Atoi(os.Args[3])
		fmt.Println("serving on", ln.Addr())
		serve(ln, n)
		fmt.Println("server done")
	case "get":
		s, err := get(os.Args[2], os.Args[3])
		fmt.Printf("%q %v\n", s, err)
		if err != nil {
			os.Exit(1)
		}
	}
}
