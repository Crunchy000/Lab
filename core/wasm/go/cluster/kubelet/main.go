// kubelet: a node for the demo cluster. It registers a Node, and starts the
// pods the scheduler binds to it as wasm containers: it pulls each image
// (a wasm module) from the registry, gives the pod an IP, starts one
// container per container in the spec, probes readiness, restarts what
// exits (per restartPolicy), and reports status. Privileged.
//
//	kubelet --kubeconfig FILE --node NAME --node-ip IP --registry HOST:PORT
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"cluster/coreapi"
)

var (
	nodeName = flag.String("node", "node-1", "node name")
	nodeIP   = flag.String("node-ip", "10.0.0.1", "node IP")
	registry = flag.String("registry", "registry:5000", "image registry host:port")
	podCIDR  = flag.String("pod-prefix", "10.244.0.", "pod IPs are this prefix + 2..254")
)

type ctr struct {
	id        uint32
	name      string
	image     string
	imageID   string
	started   time.Time
	restarts  int32
	exited    bool
	exitCode  int32
	backoffTo time.Time
	failures  int // consecutive failed liveness probes
}

type pod struct {
	ip      string
	ctrs    map[string]*ctr
	started metav1.Time
	last    string // the status last sent, as JSON
	pullErr string
}

type kubelet struct {
	client *kubernetes.Clientset
	pods   map[types.UID]*pod
	used   map[string]bool
	images map[string]string // ref -> digest, once loaded
	http   *http.Client
}

func main() {
	kubeconfig := flag.String("kubeconfig", "kubeconfig", "kubeconfig file")
	flag.Parse()
	cfg, err := clientcmd.BuildConfigFromFlags("", *kubeconfig)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	k := &kubelet{
		client: kubernetes.NewForConfigOrDie(cfg),
		pods:   map[types.UID]*pod{},
		used:   map[string]bool{},
		images: map[string]string{},
		http:   &http.Client{Timeout: 60 * time.Second},
	}
	go func() {
		for {
			if err := k.heartbeat(); err != nil {
				fmt.Fprintln(os.Stderr, "kubelet: node:", err)
			}
			time.Sleep(10 * time.Second)
		}
	}()
	for {
		if err := k.sync(); err != nil {
			fmt.Fprintln(os.Stderr, "kubelet: sync:", err)
		}
		time.Sleep(time.Second)
	}
}

func (k *kubelet) heartbeat() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	nodes := k.client.CoreV1().Nodes()
	now := metav1.Now()
	status := corev1.NodeStatus{
		Capacity:    corev1.ResourceList{"cpu": resource.MustParse("4"), "memory": resource.MustParse("4Gi"), "pods": resource.MustParse("110")},
		Allocatable: corev1.ResourceList{"cpu": resource.MustParse("4"), "memory": resource.MustParse("4Gi"), "pods": resource.MustParse("110")},
		Addresses:   []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: *nodeIP}, {Type: corev1.NodeHostName, Address: *nodeName}},
		NodeInfo:    corev1.NodeSystemInfo{OperatingSystem: "linux", Architecture: "wasm", KubeletVersion: "v1.34.2-wasm", ContainerRuntimeVersion: "wasm://core"},
		Conditions: []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue, Reason: "KubeletReady", Message: "kubelet is ready", LastHeartbeatTime: now, LastTransitionTime: now},
			{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionFalse, Reason: "KubeletHasSufficientMemory", LastHeartbeatTime: now, LastTransitionTime: now},
			{Type: corev1.NodeDiskPressure, Status: corev1.ConditionFalse, Reason: "KubeletHasNoDiskPressure", LastHeartbeatTime: now, LastTransitionTime: now},
			{Type: corev1.NodePIDPressure, Status: corev1.ConditionFalse, Reason: "KubeletHasSufficientPID", LastHeartbeatTime: now, LastTransitionTime: now},
		},
	}
	n, err := nodes.Get(ctx, *nodeName, metav1.GetOptions{})
	if errors.IsNotFound(err) {
		n = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: *nodeName, Labels: map[string]string{
			"kubernetes.io/hostname": *nodeName, "kubernetes.io/os": "linux", "kubernetes.io/arch": "wasm",
		}}}
		if n, err = nodes.Create(ctx, n, metav1.CreateOptions{}); err != nil {
			return err
		}
		fmt.Println("registered node", *nodeName)
	} else if err != nil {
		return err
	}
	n.Status = status
	if n, err = nodes.UpdateStatus(ctx, n, metav1.UpdateOptions{}); err != nil {
		return err
	}
	// The apiserver adds a not-ready taint when a node registers; with no node
	// lifecycle controller running, the kubelet clears it once it reports Ready.
	var keep []corev1.Taint
	for _, t := range n.Spec.Taints {
		if t.Key != "node.kubernetes.io/not-ready" && t.Key != "node.kubernetes.io/unreachable" {
			keep = append(keep, t)
		}
	}
	if len(keep) != len(n.Spec.Taints) {
		n.Spec.Taints = keep
		_, err = nodes.Update(ctx, n, metav1.UpdateOptions{})
	}
	return err
}

func (k *kubelet) allocIP() string {
	for i := 2; i < 255; i++ {
		ip := fmt.Sprintf("%s%d", *podCIDR, i)
		if !k.used[ip] {
			k.used[ip] = true
			return ip
		}
	}
	return ""
}

// split an image reference into the registry's name and tag.
func parseImage(ref string) (name, tag string) {
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	name, tag, ok := strings.Cut(ref, ":")
	if !ok {
		tag = "latest"
	}
	return
}

// pull makes the image available to the core and returns its digest.
func (k *kubelet) pull(ref string) (string, error) {
	if d, ok := k.images[ref]; ok {
		// the tag may have been pushed again: check
		name, tag := parseImage(ref)
		resp, err := k.http.Head(fmt.Sprintf("http://%s/v2/images/%s/%s", *registry, name, tag))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 && resp.Header.Get("Docker-Content-Digest") == d {
				return d, nil
			}
		} else {
			return d, nil
		}
	}
	name, tag := parseImage(ref)
	resp, err := k.http.Get(fmt.Sprintf("http://%s/v2/images/%s/%s", *registry, name, tag))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("pull %s: %s", ref, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if err := coreapi.Load(digest, b); err != nil {
		return "", err
	}
	k.images[ref] = digest
	fmt.Printf("pulled %s (%s, %d bytes)\n", ref, digest[:19], len(b))
	return digest, nil
}

func (k *kubelet) startCtr(p *corev1.Pod, st *pod, c corev1.Container, rec *ctr) error {
	digest, err := k.pull(c.Image)
	if err != nil {
		return err
	}
	name, _ := parseImage(c.Image)
	argv := append([]string{name}, c.Args...)
	if len(c.Command) > 0 {
		argv = append(append([]string{}, c.Command...), c.Args...)
	}
	env := []string{"POD_NAME=" + p.Name, "POD_NAMESPACE=" + p.Namespace, "POD_IP=" + st.ip, "NODE_NAME=" + *nodeName}
	for _, e := range c.Env {
		if e.ValueFrom == nil {
			env = append(env, e.Name+"="+e.Value)
		}
	}
	id, err := coreapi.Spawn(coreapi.Spec{Digest: digest, Argv: argv, Env: env, IP: st.ip})
	if err != nil {
		return err
	}
	rec.id, rec.image, rec.imageID, rec.started, rec.exited, rec.failures = id, c.Image, digest, time.Now(), false, 0
	fmt.Printf("started %s/%s container %s as %d on %s\n", p.Namespace, p.Name, c.Name, id, st.ip)
	return nil
}

func (k *kubelet) stop(st *pod) {
	for _, c := range st.ctrs {
		if c.id != 0 && !c.exited {
			coreapi.Kill(c.id)
		}
	}
	delete(k.used, st.ip)
}

func probe(st *pod, pr *corev1.Probe) bool {
	if pr == nil {
		return true
	}
	cl := &http.Client{Timeout: 2 * time.Second}
	switch {
	case pr.HTTPGet != nil:
		port := pr.HTTPGet.Port.IntValue()
		path := pr.HTTPGet.Path
		if path == "" {
			path = "/"
		}
		resp, err := cl.Get(fmt.Sprintf("http://%s:%d%s", st.ip, port, path))
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode >= 200 && resp.StatusCode < 400
	case pr.TCPSocket != nil:
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", st.ip, pr.TCPSocket.Port.IntValue()), 2*time.Second)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	return true // exec probes cannot run here: assume healthy
}

func (k *kubelet) sync() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	list, err := k.client.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: "spec.nodeName=" + *nodeName})
	if err != nil {
		return err
	}
	seen := map[types.UID]bool{}
	for i := range list.Items {
		p := &list.Items[i]
		seen[p.UID] = true
		st := k.pods[p.UID]
		if p.DeletionTimestamp != nil {
			if st != nil {
				k.stop(st)
				delete(k.pods, p.UID)
			}
			zero := int64(0)
			k.client.CoreV1().Pods(p.Namespace).Delete(ctx, p.Name, metav1.DeleteOptions{GracePeriodSeconds: &zero, Preconditions: &metav1.Preconditions{UID: &p.UID}})
			fmt.Printf("deleted %s/%s\n", p.Namespace, p.Name)
			continue
		}
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		if st == nil {
			ip := k.allocIP()
			if ip == "" {
				return fmt.Errorf("out of pod IPs")
			}
			st = &pod{ip: ip, ctrs: map[string]*ctr{}, started: metav1.Now()}
			k.pods[p.UID] = st
		}
		k.reconcile(ctx, p, st)
	}
	for uid, st := range k.pods {
		if !seen[uid] {
			k.stop(st)
			delete(k.pods, uid)
		}
	}
	return nil
}

func (k *kubelet) reconcile(ctx context.Context, p *corev1.Pod, st *pod) {
	st.pullErr = ""
	for _, c := range p.Spec.Containers {
		rec := st.ctrs[c.Name]
		if rec == nil {
			rec = &ctr{name: c.Name}
			st.ctrs[c.Name] = rec
		}
		switch {
		case rec.id == 0:
			if err := k.startCtr(p, st, c, rec); err != nil {
				st.pullErr = err.Error()
				fmt.Fprintf(os.Stderr, "kubelet: %s/%s: %v\n", p.Namespace, p.Name, err)
			}
		case !rec.exited:
			running, code, err := coreapi.State(rec.id)
			if err == nil && !running {
				rec.exited, rec.exitCode = true, code
				fmt.Printf("%s/%s container %s exited %d\n", p.Namespace, p.Name, c.Name, code)
			} else if c.LivenessProbe != nil && time.Since(rec.started) > time.Duration(c.LivenessProbe.InitialDelaySeconds)*time.Second {
				if probe(st, c.LivenessProbe) {
					rec.failures = 0
				} else if rec.failures++; rec.failures >= 3 {
					fmt.Printf("%s/%s container %s failed its liveness probe, restarting\n", p.Namespace, p.Name, c.Name)
					coreapi.Kill(rec.id)
					rec.exited, rec.exitCode = true, 137
				}
			}
		}
		if rec.exited {
			restart := p.Spec.RestartPolicy == corev1.RestartPolicyAlways ||
				(p.Spec.RestartPolicy == corev1.RestartPolicyOnFailure && rec.exitCode != 0)
			if restart {
				if rec.backoffTo.IsZero() {
					d := time.Duration(1<<min(rec.restarts, 5)) * time.Second
					rec.backoffTo = time.Now().Add(d)
				}
				if time.Now().After(rec.backoffTo) {
					rec.restarts++
					rec.backoffTo = time.Time{}
					if err := k.startCtr(p, st, c, rec); err != nil {
						st.pullErr = err.Error()
					}
				}
			}
		}
	}
	k.report(ctx, p, st)
}

func (k *kubelet) report(ctx context.Context, p *corev1.Pod, st *pod) {
	now := metav1.Now()
	ready := true
	allDone, anyFailed := true, false
	var statuses []corev1.ContainerStatus
	for _, c := range p.Spec.Containers {
		rec := st.ctrs[c.Name]
		cs := corev1.ContainerStatus{Name: c.Name, Image: c.Image}
		switch {
		case rec == nil || rec.id == 0:
			reason := "ContainerCreating"
			if st.pullErr != "" {
				reason = "ErrImagePull"
			}
			cs.State.Waiting = &corev1.ContainerStateWaiting{Reason: reason, Message: st.pullErr}
			ready, allDone = false, false
		case rec.exited:
			cs.State.Terminated = &corev1.ContainerStateTerminated{ExitCode: rec.exitCode, Reason: map[bool]string{true: "Completed", false: "Error"}[rec.exitCode == 0], StartedAt: metav1.NewTime(rec.started)}
			cs.RestartCount, cs.ImageID = rec.restarts, rec.imageID
			ready = false
			if rec.exitCode != 0 {
				anyFailed = true
			}
			if p.Spec.RestartPolicy == corev1.RestartPolicyAlways || (p.Spec.RestartPolicy == corev1.RestartPolicyOnFailure && rec.exitCode != 0) {
				allDone = false
				cs.State.Waiting = &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}
				cs.LastTerminationState.Terminated = cs.State.Terminated
				cs.State.Terminated = nil
			}
		default:
			allDone = false
			t := true
			cs.State.Running = &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(rec.started)}
			cs.Started, cs.RestartCount, cs.ImageID = &t, rec.restarts, rec.imageID
			cs.Ready = probe(st, c.ReadinessProbe)
			if !cs.Ready {
				ready = false
			}
		}
		statuses = append(statuses, cs)
	}
	phase := corev1.PodRunning
	switch {
	case st.pullErr != "" && allDone:
		phase = corev1.PodPending
	case allDone && !anyFailed:
		phase = corev1.PodSucceeded
	case allDone && anyFailed:
		phase = corev1.PodFailed
	}
	cond := func(t corev1.PodConditionType, ok bool) corev1.PodCondition {
		s := corev1.ConditionFalse
		if ok {
			s = corev1.ConditionTrue
		}
		return corev1.PodCondition{Type: t, Status: s, LastTransitionTime: st.started}
	}
	status := corev1.PodStatus{
		Phase: phase, HostIP: *nodeIP, PodIP: st.ip, PodIPs: []corev1.PodIP{{IP: st.ip}}, StartTime: &st.started,
		ContainerStatuses: statuses,
		Conditions: []corev1.PodCondition{
			cond(corev1.PodScheduled, true), cond(corev1.PodInitialized, true),
			cond(corev1.ContainersReady, ready), cond(corev1.PodReady, ready),
		},
	}
	b, _ := json.Marshal(status)
	if string(b) == st.last {
		return
	}
	p.Status = status
	if _, err := k.client.CoreV1().Pods(p.Namespace).UpdateStatus(ctx, p, metav1.UpdateOptions{}); err != nil {
		if !errors.IsConflict(err) && !errors.IsNotFound(err) {
			fmt.Fprintln(os.Stderr, "kubelet: status:", err)
		}
		return
	}
	_ = now
	st.last = string(b)
}
