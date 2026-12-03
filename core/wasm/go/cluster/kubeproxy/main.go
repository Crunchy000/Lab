// kubeproxy: the cluster's service plumbing, from Services and EndpointSlices.
// It does what kube-proxy (service VIPs, round-robin to ready endpoints) and
// the DNS controller (<svc>.<ns>.svc.cluster.local) do, through the core's
// service table and name table. Privileged.
//
//	kubeproxy --kubeconfig FILE
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"cluster/coreapi"
)

type svcKey struct {
	vip  string
	port int
}

func main() {
	kubeconfig := flag.String("kubeconfig", "kubeconfig", "kubeconfig file")
	flag.Parse()
	cfg, err := clientcmd.BuildConfigFromFlags("", *kubeconfig)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	client := kubernetes.NewForConfigOrDie(cfg)
	services := map[svcKey]string{} // what is programmed: key -> endpoint list
	names := map[string]string{}    // DNS name -> IP
	for {
		if err := sync(client, services, names); err != nil && !errors.IsTimeout(err) {
			fmt.Fprintln(os.Stderr, "kubeproxy:", err)
		}
		time.Sleep(time.Second)
	}
}

func sync(client *kubernetes.Clientset, services map[svcKey]string, names map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	svcs, err := client.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	slices, err := client.DiscoveryV1().EndpointSlices("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	type port struct {
		name string
		num  int
	}
	type ep struct {
		ips   []string
		ports []port
	}
	byService := map[string]*ep{} // ns/name -> ready endpoints
	for _, s := range slices.Items {
		name := s.Labels["kubernetes.io/service-name"]
		if name == "" {
			continue
		}
		k := s.Namespace + "/" + name
		e := byService[k]
		if e == nil {
			e = &ep{}
			byService[k] = e
		}
		for _, p := range s.Ports {
			if p.Port != nil {
				n := ""
				if p.Name != nil {
					n = *p.Name
				}
				e.ports = append(e.ports, port{n, int(*p.Port)})
			}
		}
		for _, a := range s.Endpoints {
			if a.Conditions.Ready != nil && !*a.Conditions.Ready {
				continue
			}
			e.ips = append(e.ips, a.Addresses...)
		}
	}
	wantSvc := map[svcKey]string{}
	wantNames := map[string]string{}
	for _, s := range svcs.Items {
		e := byService[s.Namespace+"/"+s.Name]
		vip := s.Spec.ClusterIP
		fqdn := s.Name + "." + s.Namespace + ".svc.cluster.local"
		if vip == "" || vip == corev1.ClusterIPNone {
			if e != nil && len(e.ips) > 0 { // headless: the name is the first ready pod
				wantNames[fqdn] = e.ips[0]
			}
			continue
		}
		wantNames[fqdn] = vip
		for _, p := range s.Spec.Ports {
			var list []string
			if e != nil {
				target := 0
				if p.TargetPort.Type == intstr.Int && p.TargetPort.IntVal != 0 {
					target = int(p.TargetPort.IntVal)
				} else {
					for _, sp := range e.ports { // the slice's port with this service port's name
						if sp.name == p.Name {
							target = sp.num
						}
					}
					if target == 0 {
						target = int(p.Port)
					}
				}
				for _, ip := range e.ips {
					list = append(list, fmt.Sprintf("%s:%d", ip, target))
				}
			}
			sort.Strings(list)
			wantSvc[svcKey{vip, int(p.Port)}] = strings.Join(list, ",")
		}
	}
	for k, v := range wantSvc {
		if services[k] == v {
			continue
		}
		var eps []coreapi.Endpoint
		if v != "" {
			for _, x := range strings.Split(v, ",") {
				h, p, _ := strings.Cut(x, ":")
				var pn int
				fmt.Sscan(p, &pn)
				eps = append(eps, coreapi.Endpoint{IP: h, Port: pn})
			}
		}
		if err := coreapi.SetService(k.vip, k.port, eps); err != nil {
			return err
		}
		fmt.Printf("service %s:%d -> [%s]\n", k.vip, k.port, v)
		services[k] = v
	}
	for k := range services {
		if _, ok := wantSvc[k]; !ok {
			coreapi.DelService(k.vip, k.port)
			fmt.Printf("service %s:%d removed\n", k.vip, k.port)
			delete(services, k)
		}
	}
	for n, ip := range wantNames {
		if names[n] != ip {
			if err := coreapi.SetName(n, ip); err != nil {
				return err
			}
			fmt.Printf("name %s -> %s\n", n, ip)
			names[n] = ip
		}
	}
	for n := range names {
		if _, ok := wantNames[n]; !ok {
			coreapi.SetName(n, "0.0.0.0")
			fmt.Printf("name %s removed\n", n)
			delete(names, n)
		}
	}
	return nil
}
