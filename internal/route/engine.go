package route

import (
	"context"
	"feiyu/internal/domain"
	"feiyu/internal/lookup"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type DialFunc func(context.Context, netip.Addr, uint16) (net.Conn, error)
type Querier interface {
	Query(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error)
}
type key struct {
	host string
	port uint16
}
type candidate struct {
	ip       netip.Addr
	until    time.Time
	hint     netip.Prefix
	origin   string
	borrowed bool
}
type hintEntry struct {
	hint  netip.Prefix
	until time.Time
}
type Engine struct {
	trace                                                  *log.Logger
	policy                                                 Policy
	query                                                  Querier
	raw                                                    DialFunc
	check                                                  func(context.Context, string, netip.Addr, uint16) error
	now                                                    func() time.Time
	ctx                                                    context.Context
	cancel                                                 context.CancelFunc
	pending                                                map[key]*discovery
	mu                                                     sync.Mutex
	cache                                                  map[key]candidate
	hints                                                  map[string]hintEntry
	negative                                               map[key]time.Time
	banned                                                 map[key]map[netip.Addr]time.Time
	dnsSlots, probeSlots, searches                         chan struct{}
	cacheHits, scans, queries, probes, connected, failures atomic.Uint64
}

func New(p Policy) (*Engine, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	r := &lookup.Resolver{Timeout: 3 * time.Second}
	if p.DNSPath == "same" {
		r.Source = p.Source
		r.Interface = p.Interface
	}
	return newEngine(p, r, p.dial), nil
}
func newEngine(p Policy, q Querier, d DialFunc) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{policy: p, query: q, raw: d, now: time.Now, ctx: ctx, cancel: cancel,
		pending: make(map[key]*discovery), cache: make(map[key]candidate), hints: make(map[string]hintEntry), negative: make(map[key]time.Time),
		banned: make(map[key]map[netip.Addr]time.Time), dnsSlots: make(chan struct{}, 36), probeSlots: make(chan struct{}, 32), searches: make(chan struct{}, 40)}
	e.check = func(c context.Context, s string, ip netip.Addr, p uint16) error { return verify(c, d, s, ip, p) }
	return e
}

// EnableTrace is only for the foreground probe command. It must be
// called before the first Connect. The service keeps no per-host log.
func (e *Engine) EnableTrace(logger *log.Logger) { e.trace = logger }
func (e *Engine) tracef(f string, v ...any) {
	if e.trace != nil {
		e.trace.Printf(f, v...)
	}
}
func (e *Engine) Close() { e.cancel() }
func (e *Engine) Stats() string {
	return fmt.Sprintf("connected=%d failures=%d cache_hits=%d discoveries=%d dns_queries=%d probes=%d", e.connected.Load(), e.failures.Load(), e.cacheHits.Load(), e.scans.Load(), e.queries.Load(), e.probes.Load())
}
func family(h string) string {
	f, ok := domain.Registered(h)
	if !ok {
		return h
	}
	return f
}
func (e *Engine) families(h string) []string {
	f := family(h)
	for _, g := range e.policy.Groups {
		for _, v := range g {
			if v == f {
				return g
			}
		}
	}
	return []string{f}
}
func trim[K comparable, V any](m map[K]V) {
	if len(m) >= 4096 {
		for k := range m {
			delete(m, k)
			break
		}
	}
}
func (e *Engine) put(k key, c candidate) {
	e.mu.Lock()
	defer e.mu.Unlock()
	trim(e.cache)
	if e.now().Before(c.until) {
		e.cache[k] = c
	}
	if c.hint.IsValid() && !c.borrowed {
		ent := hintEntry{c.hint, e.now().Add(20 * time.Minute)}
		trim(e.hints)
		e.hints[k.host] = ent
		trim(e.hints)
		e.hints[family(k.host)] = ent
	}
	delete(e.negative, k)
}
func (e *Engine) ban(k key, ip netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if old, ok := e.cache[k]; ok && old.ip == ip {
		delete(e.cache, k)
	}
	if e.banned[k] == nil {
		trim(e.banned)
		e.banned[k] = map[netip.Addr]time.Time{}
	}
	if len(e.banned[k]) >= 24 {
		clear(e.banned[k])
	}
	e.banned[k][ip] = e.now().Add(30 * time.Second)
}
func (e *Engine) eligible(k key, ip netip.Addr) bool {
	if !Public6(ip) || ip == parseIP(e.policy.Source) {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.now().Before(e.banned[k][ip])
}
func (e *Engine) cached(k key) (candidate, bool, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.cache[k]
	return c, ok && e.now().Before(c.until), e.now().Before(e.negative[k])
}
func (e *Engine) learned(k key) (hints []netip.Prefix, reuse []candidate) {
	groups := e.families(k.host)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for _, s := range append([]string{k.host}, groups...) {
		if a, ok := e.hints[s]; ok && now.Before(a.until) {
			hints = append(hints, a.hint)
		}
	}
	if e.policy.Reuse && k.port == 443 {
		for other, c := range e.cache {
			if c.borrowed || other == k || other.port != 443 || !now.Before(c.until) {
				continue
			}
			for _, f := range groups {
				// Most cached sites are unrelated. Avoid a suffix-list lookup
				// until the DNS label at the boundary actually matches.
				if other.host == f || (strings.HasSuffix(other.host, "."+f) && family(other.host) == f) {
					c.borrowed = true
					c.origin = "related, TLS rechecked"
					c.until = earlier(c.until, now.Add(45*time.Second))
					reuse = append(reuse, c)
					break
				}
			}
			if len(reuse) >= 3 {
				break
			}
		}
	}
	return
}
func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// An in-flight discovery belongs to a (host,port) pair, not to a specific
// client. A cancelled waiter only abandons its own connection. Publication
// via close(ready) happens after the result and cache state are finalized.
type discovery struct {
	ready  chan struct{}
	choice candidate
	err    error
}

func (e *Engine) resolve(ctx context.Context, k key) (candidate, error) {
	if err := ctx.Err(); err != nil {
		return candidate{}, err
	}
	e.mu.Lock()
	if err := e.ctx.Err(); err != nil {
		e.mu.Unlock()
		return candidate{}, err
	}
	now := e.now()
	if hit, ok := e.cache[k]; ok && now.Before(hit.until) {
		e.mu.Unlock()
		e.cacheHits.Add(1)
		hit.origin = "cache"
		return hit, nil
	}
	if now.Before(e.negative[k]) {
		e.mu.Unlock()
		return candidate{}, ErrUnavailable
	}
	job := e.pending[k]
	if job == nil {
		job = &discovery{ready: make(chan struct{})}
		e.pending[k] = job
		go e.discover(k, job)
	}
	e.mu.Unlock()
	select {
	case <-ctx.Done():
		return candidate{}, ctx.Err()
	case <-job.ready:
		return job.choice, job.err
	}
}
func (e *Engine) discover(k key, job *discovery) {
	task, stop := context.WithTimeout(e.ctx, time.Duration(e.policy.BudgetMS)*time.Millisecond)
	defer stop()
	select {
	case e.searches <- struct{}{}:
		e.scans.Add(1)
		job.choice, job.err = e.find(task, k)
		<-e.searches
	case <-task.Done():
		job.err = task.Err()
	}
	if job.err == nil {
		e.put(k, job.choice)
	}
	e.mu.Lock()
	if job.err != nil && e.ctx.Err() == nil {
		trim(e.negative)
		e.negative[k] = e.now().Add(2 * time.Second)
	}
	delete(e.pending, k)
	close(job.ready)
	e.mu.Unlock()
}

// Dial never sends client bytes until an actual TCP stream is selected. Once
// returned, it cannot transparently replay any HTTP request to another IP.
func (e *Engine) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	c, _, err := e.Connect(ctx, host, port)
	return c, err
}
func (e *Engine) Connect(parent context.Context, host string, port uint16) (conn net.Conn, method string, err error) {
	defer func() {
		if err == nil {
			e.connected.Add(1)
		} else {
			e.failures.Add(1)
		}
	}()
	if err := parent.Err(); err != nil {
		return nil, "", err
	}
	if port != 443 && port != 80 {
		return nil, "", ErrBlocked
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(e.policy.BudgetMS+3500)*time.Millisecond)
	defer cancel()
	if ip, ex := netip.ParseAddr(host); ex == nil {
		if !Public6(ip) || ip == parseIP(e.policy.Source) {
			return nil, "", ErrBlocked
		}
		c, ex := e.raw(ctx, ip, port)
		return c, "literal", ex
	}
	name, ex := Host(host)
	if ex != nil {
		return nil, "", ErrBlocked
	}
	k := key{name, port}
	for attempt := 0; attempt < 3; attempt++ {
		choice, er := e.resolve(ctx, k)
		if er != nil {
			return nil, "", er
		}
		if !e.eligible(k, choice.ip) {
			continue
		}
		c, er := e.raw(ctx, choice.ip, port)
		if er == nil {
			return c, choice.origin, nil
		}
		if er == ErrEgress || ctx.Err() != nil {
			return nil, "", er
		}
		e.tracef("TCP %s failed, retrying with a different address", choice.ip)
		e.ban(k, choice.ip)
	}
	return nil, "", ErrConnect
}
