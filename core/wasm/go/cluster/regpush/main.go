// regpush: push an image (a wasm module, on stdin) to the registry.
//
//	regpush NAME TAG [REGISTRY_HOST:PORT]   (default registry:5000)
package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: regpush NAME TAG [HOST:PORT] < module.wasm")
		os.Exit(2)
	}
	host := "registry:5000"
	if len(os.Args) > 3 {
		host = os.Args[3]
	}
	b, err := io.ReadAll(os.Stdin)
	if err != nil || len(b) == 0 {
		fmt.Fprintln(os.Stderr, "regpush: no image on stdin")
		os.Exit(1)
	}
	req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("http://%s/v2/images/%s/%s", host, os.Args[1], os.Args[2]), bytes.NewReader(b))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "regpush:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	fmt.Printf("%s %s", resp.Status, out)
	if resp.StatusCode != http.StatusCreated {
		os.Exit(1)
	}
}
