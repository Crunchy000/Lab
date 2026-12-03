// registry: an in-memory image registry. An image is a wasm module.
//
//	PUT  /v2/images/NAME/TAG   store the body (201, JSON with its digest)
//	GET  /v2/images/NAME/TAG   the module
//	GET  /v2/_catalog          what is stored
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
)

type image struct {
	Name, Tag, Digest string
	Size              int
	data              []byte
}

func main() {
	addr := ":5000"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	var mu sync.RWMutex
	images := map[string]*image{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/_catalog", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		defer mu.RUnlock()
		out := []*image{}
		for _, im := range images {
			out = append(out, im)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].Tag < out[j].Name+out[j].Tag })
		json.NewEncoder(w).Encode(map[string]any{"images": out})
	})
	mux.HandleFunc("/v2/images/", func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimPrefix(r.URL.Path, "/v2/images/")
		name, tag, ok := strings.Cut(ref, "/")
		if !ok || name == "" || tag == "" || strings.Contains(tag, "/") {
			http.Error(w, "want /v2/images/NAME/TAG", http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodPut:
			b, err := io.ReadAll(io.LimitReader(r.Body, 256<<20))
			if err != nil || len(b) == 0 {
				http.Error(w, "empty or unreadable body", http.StatusBadRequest)
				return
			}
			sum := sha256.Sum256(b)
			im := &image{Name: name, Tag: tag, Digest: "sha256:" + hex.EncodeToString(sum[:]), Size: len(b), data: b}
			mu.Lock()
			images[name+":"+tag] = im
			mu.Unlock()
			fmt.Printf("stored %s:%s %s (%d bytes)\n", name, tag, im.Digest, im.Size)
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(im)
		case http.MethodGet, http.MethodHead:
			mu.RLock()
			im := images[name+":"+tag]
			mu.RUnlock()
			if im == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Docker-Content-Digest", im.Digest)
			w.Header().Set("Content-Type", "application/wasm")
			w.Header().Set("Content-Length", fmt.Sprint(im.Size))
			if r.Method == http.MethodGet {
				w.Write(im.data)
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	fmt.Println("registry listening on", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
