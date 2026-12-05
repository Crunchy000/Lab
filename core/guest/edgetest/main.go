// edgetest: host-side ECH backends and an ECH client for guest/edge.sh.
//
//	edgetest gen DIR                     keys, certificates and ECH configs
//	edgetest serve DIR NAME:PORT[:CID]...  TLS backends; with CID, ECH on with that config
//	edgetest dial DIR ADDR NAME [CID]    one TLS connection, with ECH (config CID) if given
//	edgetest raw ADDR HEX                send raw bytes, report whether the peer answered
//
// Each backend answers one line on every connection:
// "backend NAME inner=SNI ech=true|false". Throwaway keys, made per run.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const publicName = "public.example"

var names = []string{"public.example", "plain.example", "secret-a.example", "secret-b.example", "unrouted.example"}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "edgetest:", err)
		os.Exit(1)
	}
}

// echConfig marshals an ECHConfig (RFC 9849 §4): X25519, HKDF-SHA256, AES-128-GCM.
func echConfig(id uint8, pub []byte) []byte {
	var c []byte
	c = append(c, id)
	c = binary.BigEndian.AppendUint16(c, 0x0020)
	c = binary.BigEndian.AppendUint16(c, uint16(len(pub)))
	c = append(c, pub...)
	c = binary.BigEndian.AppendUint16(c, 4)
	c = binary.BigEndian.AppendUint16(c, 0x0001)
	c = binary.BigEndian.AppendUint16(c, 0x0001)
	c = append(c, 0) // maximum_name_length
	c = append(c, uint8(len(publicName)))
	c = append(c, publicName...)
	c = binary.BigEndian.AppendUint16(c, 0) // no extensions
	out := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c)))
	return append(out, c...)
}

func gen(dir string) {
	must(os.MkdirAll(dir, 0o700))
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "edgetest CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	must(err)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: publicName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafT, ca, &key.PublicKey, caKey)
	must(err)
	kb, _ := x509.MarshalECPrivateKey(key)
	must(os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600))
	must(os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600))
	must(os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600))
	for _, id := range []int{7, 9} {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		must(os.WriteFile(filepath.Join(dir, fmt.Sprintf("ech%d.key", id)), k.Bytes(), 0o600))
		must(os.WriteFile(filepath.Join(dir, fmt.Sprintf("ech%d.config", id)), echConfig(uint8(id), k.PublicKey().Bytes()), 0o600))
	}
}

func serve(dir string, specs []string) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	must(err)
	for _, s := range specs {
		p := strings.Split(s, ":")
		name, port := p[0], p[1]
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		if len(p) > 2 {
			conf, err := os.ReadFile(filepath.Join(dir, "ech"+p[2]+".config"))
			must(err)
			priv, err := os.ReadFile(filepath.Join(dir, "ech"+p[2]+".key"))
			must(err)
			cfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: conf, PrivateKey: priv, SendAsRetry: true}}
		}
		l, err := tls.Listen("tcp", "127.0.0.1:"+port, cfg)
		must(err)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					t := c.(*tls.Conn)
					c.SetDeadline(time.Now().Add(10 * time.Second))
					if t.Handshake() != nil {
						return
					}
					st := t.ConnectionState()
					fmt.Fprintf(c, "backend %s inner=%s ech=%v\n", name, st.ServerName, st.ECHAccepted)
					// Then stay open, quiet, until the client closes (or the
					// deadline): edge.sh checks the proxy's idle timeout.
					io.Copy(io.Discard, c)
				}()
			}
		}()
	}
	fmt.Println("edgetest: backends up")
	select {}
}

func list(dir, id string) []byte {
	conf, err := os.ReadFile(filepath.Join(dir, "ech"+id+".config"))
	must(err)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(conf))), conf...)
}

func dial(dir, addr, name string, cid string) {
	pool := x509.NewCertPool()
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	must(err)
	pool.AppendCertsFromPEM(ca)
	cfg := &tls.Config{ServerName: name, RootCAs: pool, MinVersion: tls.VersionTLS13}
	if cid != "" {
		cfg.EncryptedClientHelloConfigList = list(dir, cid)
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(3)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(3)
	}
	fmt.Printf("%s client-ech=%v\n", strings.TrimSpace(line), c.ConnectionState().ECHAccepted)
}

func raw(addr, hx string) {
	b, err := hex.DecodeString(hx)
	must(err)
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	must(err)
	defer c.Close()
	c.Write(b)
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if n > 0 {
		fmt.Printf("answered %d bytes\n", n)
		return
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		fmt.Println("no answer (timeout)")
		return
	}
	fmt.Println("closed")
}

func main() {
	a := os.Args
	switch {
	case len(a) == 3 && a[1] == "gen":
		gen(a[2])
	case len(a) >= 4 && a[1] == "serve":
		serve(a[2], a[3:])
	case (len(a) == 5 || len(a) == 6) && a[1] == "dial":
		cid := ""
		if len(a) == 6 {
			cid = a[5]
		}
		dial(a[2], a[3], a[4], cid)
	case len(a) == 4 && a[1] == "raw":
		raw(a[2], a[3])
	default:
		fmt.Fprintln(os.Stderr, "usage: see main.go")
		os.Exit(2)
	}
}
