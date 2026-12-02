package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/k3s-io/kine/pkg/server"
	"github.com/k3s-io/kine/pkg/logstructured"
	"google.golang.org/grpc"
	"github.com/sirupsen/logrus"
)

func main() {
	addr := flag.String("listen", ":2379", "listen address")
	flag.Parse()
	logrus.SetLevel(logrus.WarnLevel)
	ctx := context.Background()
	b := logstructured.New(NewMemLog())
	if err := b.Start(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	br := server.New(b, "", 5*time.Second, "3.5.13")
	gs := grpc.NewServer()
	br.Register(gs)
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("etcd stand-in listening on", *addr)
	if err := gs.Serve(l); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
