package main

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"

	"github.com/k3s-io/kine/pkg/server"
)

// MemLog is an in-memory kine Log: an append-only list of events, a
// version history per key, and watchers fed from Append.
type MemLog struct {
	mu      sync.Mutex
	events  []*server.Event // events[rev-1]
	hist    map[string][]*server.Event
	compact int64
	subs    map[*sub]struct{}
}

type sub struct {
	prefix string
	mu     sync.Mutex
	cond   *sync.Cond
	q      [][]*server.Event
	closed bool
}

func NewMemLog() *MemLog {
	return &MemLog{hist: map[string][]*server.Event{}, subs: map[*sub]struct{}{}}
}

func match(prefix, key string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(key, prefix)
	}
	return key == prefix
}

func (m *MemLog) Start(ctx context.Context) error { return nil }
func (m *MemLog) CompactRevision(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.compact, nil
}
func (m *MemLog) cur() int64 { return int64(len(m.events)) }
func (m *MemLog) CurrentRevision(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur(), nil
}

// at returns the newest version of key at or before rev (rev 0 = latest).
func (m *MemLog) at(key string, rev int64) *server.Event {
	h := m.hist[key]
	for i := len(h) - 1; i >= 0; i-- {
		if rev == 0 || h[i].KV.ModRevision <= rev {
			return h[i]
		}
	}
	return nil
}

func (m *MemLog) List(ctx context.Context, prefix, startKey string, limit, revision int64, includeDeleted, keysOnly bool) (int64, []*server.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.cur()
	if revision > cur {
		return cur, nil, server.ErrFutureRev
	}
	if revision > 0 && revision < m.compact {
		return cur, nil, server.ErrCompacted
	}
	if !strings.HasSuffix(prefix, "/") {
		startKey = ""
	} else if prefix == startKey {
		startKey = ""
	}
	var keys []string
	if strings.HasSuffix(prefix, "/") {
		for k := range m.hist {
			if strings.HasPrefix(k, prefix) && k > startKey {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
	} else if _, ok := m.hist[prefix]; ok {
		keys = []string{prefix}
	}
	var out []*server.Event
	for _, k := range keys {
		e := m.at(k, revision)
		if e == nil || (e.Delete && !includeDeleted) {
			continue
		}
		out = append(out, strip(e, keysOnly, false))
		if limit > 0 && int64(len(out)) >= limit {
			break
		}
	}
	rev := cur
	if revision > 0 {
		rev = revision
	}
	return rev, out, nil
}

func strip(e *server.Event, keysOnly, prev bool) *server.Event {
	c := *e
	kv := *e.KV
	if keysOnly {
		kv.Value = nil
	}
	c.KV = &kv
	if !prev {
		c.PrevKV = nil
	}
	return &c
}

func (m *MemLog) Count(ctx context.Context, prefix, startKey string, revision int64) (int64, int64, error) {
	rev, evs, err := m.List(ctx, prefix, startKey, 0, revision, false, true)
	return rev, int64(len(evs)), err
}

func (m *MemLog) After(ctx context.Context, prefix string, revision, limit int64) (int64, []*server.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.cur()
	if revision > 0 && revision < m.compact {
		return cur, nil, server.ErrCompacted
	}
	var out []*server.Event
	for i := revision; i < cur; i++ {
		e := m.events[i]
		if i < 0 || !match(prefix, e.KV.Key) {
			continue
		}
		out = append(out, strip(e, false, true))
		if limit > 0 && int64(len(out)) >= limit {
			break
		}
	}
	return cur, out, nil
}

func (m *MemLog) Watch(ctx context.Context, prefix string) <-chan []*server.Event {
	s := &sub{prefix: prefix}
	s.cond = sync.NewCond(&s.mu)
	m.mu.Lock()
	m.subs[s] = struct{}{}
	m.mu.Unlock()
	ch := make(chan []*server.Event)
	go func() { // unblock the queue reader when the context ends
		<-ctx.Done()
		m.mu.Lock()
		delete(m.subs, s)
		m.mu.Unlock()
		s.mu.Lock()
		s.closed = true
		s.cond.Broadcast()
		s.mu.Unlock()
	}()
	go func() {
		defer close(ch)
		for {
			s.mu.Lock()
			for len(s.q) == 0 && !s.closed {
				s.cond.Wait()
			}
			if s.closed {
				s.mu.Unlock()
				return
			}
			b := s.q[0]
			s.q = s.q[1:]
			s.mu.Unlock()
			select {
			case ch <- b:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch
}

var errConflict = errors.New("conflict")

func (m *MemLog) Append(ctx context.Context, event *server.Event) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := *event
	kv := *event.KV
	e.KV = &kv
	prev := event.PrevKV
	if prev == nil {
		prev = &server.KeyValue{}
	}
	latest := m.at(kv.Key, 0)
	if latest != nil && latest.KV.ModRevision != prev.ModRevision {
		return 0, errConflict
	}
	rev := m.cur() + 1
	e.KV.ModRevision = rev
	if e.Create {
		e.KV.CreateRevision = rev
	}
	e.PrevKV = prev
	m.events = append(m.events, &e)
	m.hist[kv.Key] = append(m.hist[kv.Key], &e)
	for s := range m.subs {
		if match(s.prefix, kv.Key) {
			s.mu.Lock()
			s.q = append(s.q, []*server.Event{strip(&e, false, true)})
			s.cond.Signal()
			s.mu.Unlock()
		}
	}
	return rev, nil
}

func (m *MemLog) DbSize(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, e := range m.events {
		n += int64(len(e.KV.Value) + len(e.KV.Key))
	}
	return n, nil
}

// Compact drops versions older than rev (keeping each key's newest).
func (m *MemLog) Compact(ctx context.Context, rev int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rev > m.cur() {
		rev = m.cur()
	}
	for k, h := range m.hist {
		i := 0
		for i < len(h)-1 && h[i+1].KV.ModRevision <= rev {
			i++
		}
		if h[len(h)-1].Delete && h[len(h)-1].KV.ModRevision <= rev {
			delete(m.hist, k)
			continue
		}
		m.hist[k] = append([]*server.Event(nil), h[i:]...)
	}
	for i := m.compact; i < rev && i < int64(len(m.events)); i++ {
		m.events[i] = &server.Event{KV: &server.KeyValue{Key: m.events[i].KV.Key, ModRevision: i + 1}, Delete: m.events[i].Delete}
	}
	m.compact = rev
	return rev, nil
}
