// curl: fetch a URL and print the body (-i: status and headers too, -H
// "Name: value": a request header). Runs inside the demo cluster, so names
// like http://hello.default.svc.cluster.local/ or just http://hello/ resolve.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	var url string
	show := false
	hdr := http.Header{}
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-i":
			show = true
		case a == "-s":
		case a == "-H" && i+1 < len(args):
			i++
			if k, v, ok := strings.Cut(args[i], ":"); ok {
				hdr.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		default:
			url = a
		}
	}
	if url == "" {
		fmt.Fprintln(os.Stderr, "usage: curl [-i] [-H 'K: V'] URL")
		os.Exit(2)
	}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "curl:", err)
		os.Exit(2)
	}
	req.Header = hdr
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "curl:", err)
		os.Exit(7)
	}
	defer resp.Body.Close()
	if show {
		fmt.Printf("%s %s\n", resp.Proto, resp.Status)
		for k, v := range resp.Header {
			fmt.Printf("%s: %s\n", k, strings.Join(v, ", "))
		}
		fmt.Println()
	}
	io.Copy(os.Stdout, resp.Body)
}
