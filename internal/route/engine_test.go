package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"feiyu/internal/lookup"
)

// All queries and TCP connections in this file terminate in memory, even for
// the globally routable literals we need to exercise the HE-only policy.
type engineQuery func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error)

func (q engineQuery) Query(ctx context.Context, u lookup.Upstream, h string, typ uint16, ecs netip.Prefix) (lookup.Result, error) {
	return q(ctx, u, h, typ, ecs)
}
func enginePolicy() Policy {
	p := Default("2001:470:abcd::1", "he6")
	p.Upstreams = p.Upstreams[:1]
	p.ECS = nil
	p.Sample = false
	p.Reuse = false
	return p
}
func reply6(ttl time.Duration, addrs ...netip.Addr) lookup.Result {
	return lookup.Result{IPs: addrs, TTL: ttl}
}

var (
	first6  = netip.MustParseAddr("2606:4700:4700::1111")
	second6 = netip.MustParseAddr("2001:4860:4860::8888")
)

func memoryDial(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !Public6(ip) {
		return nil, ErrBlocked
	}
	a, b := net.Pipe()
	b.Close()
	return a, nil
}
func engineConnect(t *testing.T, e *Engine, h string, p uint16) string {
	t.Helper()
	c, method, err := e.Connect(context.Background(), h, p)
	if err != nil {
		t.Fatalf("connect %q: %v (%s)", h, err, e.Stats())
	}
	c.Close()
	return method
}

func TestEngineStrictPolicy(t *testing.T) {
	bad := []string{"127.0.0.1", "8.8.8.8", "::", "::1", "::ffff:8.8.8.8", "64:ff9b::102:304", "fc00::1", "fe80::9", "ff02::1", "2001::1", "2001:db8::1", "2002:1234::1", "3fff::2", "2606:4700::1%eth0"}
	p := enginePolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, addr := range bad {
		if Public6(netip.MustParseAddr(addr)) {
			t.Errorf("public: %s", addr)
		}
		invalid := p
		invalid.Source = addr
		if invalid.Validate() == nil {
			t.Errorf("unsafe source: %s", addr)
		}
	}
	p4 := p
	p4.Upstreams = []lookup.Upstream{{Address: "tcp://8.8.8.8:53"}}
	if p4.Validate() == nil {
		t.Fatal("same-path mode accepted IPv4 upstream")
	}
	p4.DNSPath = "system_network"
	if err := p4.Validate(); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	q := engineQuery(func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error) {
		var addrs []netip.Addr
		for _, s := range bad {
			addrs = append(addrs, netip.MustParseAddr(s))
		}
		addrs = append(addrs, parseIP(p.Source), first6)
		return reply6(time.Minute, addrs...), nil
	})
	e := newEngine(p, q, func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
		if ip != first6 {
			t.Errorf("dialed blocked address %s", ip)
		}
		calls.Add(1)
		return memoryDial(ctx, ip, port)
	})
	defer e.Close()
	for _, host := range append(append([]string(nil), bad...), p.Source, "localhost", "test.local", "a.internal", "-bad.org", "a..org", "test.123", "x/abc.org") {
		if _, err := e.Dial(t.Context(), host, 80); !errors.Is(err, ErrBlocked) {
			t.Fatalf("allowed %s: %v", host, err)
		}
	}
	if _, err := e.Dial(t.Context(), first6.String(), 22); !errors.Is(err, ErrBlocked) {
		t.Fatal("allowed non-web port")
	}
	if e.queries.Load() != 0 || calls.Load() != 0 {
		t.Fatal("blocked destination escaped policy")
	}
	if via := engineConnect(t, e, first6.String(), 443); via != "literal" || e.queries.Load() != 0 {
		t.Fatal("literal public v6 changed")
	}
	engineConnect(t, e, "www.example.org", 80)
	if calls.Load() != 3 {
		t.Fatalf("wanted one literal, one probe, one connection: %d", calls.Load())
	}
}

func TestEnginePresetLearningAndGroups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePolicy()
		p.ECS = []string{"223.5.5.0/24"}
		p.Groups = [][]string{{"example.org", "example.net"}}
		hint := netip.MustParsePrefix(p.ECS[0])
		q := engineQuery(func(_ context.Context, _ lookup.Upstream, h string, typ uint16, ecs netip.Prefix) (lookup.Result, error) {
			if typ != 28 || h != strings.ToLower(h) || strings.HasSuffix(h, ".") {
				t.Errorf("bad normalized question: %s type=%d", h, typ)
			}
			if ecs == hint {
				return reply6(time.Minute, first6), nil
			}
			return lookup.Result{}, nil
		})
		e := newEngine(p, q, memoryDial)
		defer e.Close()
		via := engineConnect(t, e, "WwW.Example.ORG.", 80)
		if !strings.Contains(via, hint.String()) {
			t.Fatalf("address not learned through ECS: %s", via)
		}
		if got := engineConnect(t, e, "www.example.org", 80); got != "cache" {
			t.Fatal("normalized hostname did not hit cache")
		}
		for _, h := range []string{"space.example.org", "media.example.net"} {
			hints, _ := e.learned(key{h, 80})
			if len(hints) != 1 || hints[0] != hint {
				t.Fatalf("wrong group hint %s: %v", h, hints)
			}
		}
		if hints, _ := e.learned(key{"other.example.com", 80}); len(hints) != 0 {
			t.Fatalf("unrelated domain inherited %v", hints)
		}
		before := time.Now()
		engineConnect(t, e, "media.example.net", 80)
		if elapsed := time.Since(before); elapsed != 0 {
			t.Fatalf("learned ECS was delayed %v", elapsed)
		}
		time.Sleep(21 * time.Minute)
		if hints, _ := e.learned(key{"space.example.org", 80}); len(hints) != 0 {
			t.Fatal("expired hint reused")
		}
	})
}

func TestEngineIPv4SamplingNeverDialsIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePolicy()
		p.Sample = true
		p.Upstreams = append(p.Upstreams, lookup.Upstream{Address: "https://[2606:4700:4700::1111]/dns-query", ECS: false})
		hint := netip.MustParsePrefix("223.5.5.0/24")
		var count atomic.Int32
		q := engineQuery(func(_ context.Context, u lookup.Upstream, h string, typ uint16, ecs netip.Prefix) (lookup.Result, error) {
			if !u.ECS && (ecs.IsValid() || typ == 1) {
				t.Error("unexpected ECS or sampling on no-ECS source")
			}
			if typ == 1 {
				return reply6(time.Minute, parseIP("10.0.0.1"), parseIP("223.5.5.34"), parseIP("223.5.5.56")), nil
			}
			if ecs.IsValid() {
				if ecs != hint {
					t.Errorf("non-public or non-masked hint %s", ecs)
				}
				count.Add(1)
				return reply6(time.Minute, second6), nil
			}
			return lookup.Result{}, nil
		})
		e := newEngine(p, q, func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
			if ip != second6 {
				t.Errorf("unexpected web dial %s", ip)
			}
			return memoryDial(ctx, ip, port)
		})
		defer e.Close()
		if via := engineConnect(t, e, "cdn.example.org", 80); !strings.Contains(via, hint.String()) || count.Load() != 1 {
			t.Fatalf("sampling: %s, %d queries", via, count.Load())
		}
	})
}

func TestEngineZeroTTLThenMaxTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePolicy()
		p.MaxTTL = 5
		var calls atomic.Int32
		q := engineQuery(func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error) {
			switch calls.Add(1) {
			case 1:
				return reply6(0, first6), nil
			case 2:
				return reply6(time.Hour, first6), nil
			default:
				return reply6(time.Second, second6), nil
			}
		})
		e := newEngine(p, q, memoryDial)
		defer e.Close()
		k := key{"www.example.org", 80}
		engineConnect(t, e, k.host, k.port)
		if _, ok, _ := e.cached(k); ok {
			t.Fatal("zero TTL entered cache")
		}
		engineConnect(t, e, k.host, k.port)
		time.Sleep(4 * time.Second)
		if engineConnect(t, e, k.host, k.port) != "cache" {
			t.Fatal("address expired too early")
		}
		time.Sleep(time.Second)
		engineConnect(t, e, k.host, k.port)
		if c, ok, _ := e.cached(k); !ok || c.ip != second6 || calls.Load() != 3 {
			t.Fatal("did not refetch when capped TTL elapsed")
		}
		time.Sleep(time.Second)
		if _, ok, _ := e.cached(k); ok {
			t.Fatal("ignored shorter authoritative TTL")
		}
	})
}

func TestEngineRefreshOnConnectFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePolicy()
		var refreshed atomic.Bool
		q := engineQuery(func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error) {
			if refreshed.Load() {
				return reply6(time.Minute, first6, second6), nil
			}
			return reply6(time.Minute, first6), nil
		})
		var old, newIP atomic.Int32
		e := newEngine(p, q, func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
			if ip == first6 {
				old.Add(1)
				if refreshed.Load() {
					return nil, ErrConnect
				}
			} else {
				newIP.Add(1)
			}
			return memoryDial(ctx, ip, port)
		})
		defer e.Close()
		k := key{"api.example.org", 80}
		engineConnect(t, e, k.host, k.port)
		refreshed.Store(true)
		engineConnect(t, e, k.host, k.port)
		if old.Load() != 3 || newIP.Load() != 2 || e.queries.Load() != 2 {
			t.Fatalf("old %d new %d (%s)", old.Load(), newIP.Load(), e.Stats())
		}
		if c, ok, _ := e.cached(k); !ok || c.ip != second6 {
			t.Fatal("new address not retained")
		}
		if e.eligible(k, first6) || !e.eligible(key{"cdn.example.org", 80}, first6) {
			t.Fatal("failed IP suppression has incorrect scope")
		}
		time.Sleep(31 * time.Second)
		if !e.eligible(k, first6) {
			t.Fatal("temporary IP suppression never expired")
		}
	})
}

func TestEngineNegativeCacheAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePolicy()
		q := engineQuery(func(ctx context.Context, _ lookup.Upstream, h string, _ uint16, _ netip.Prefix) (lookup.Result, error) {
			if h == "slow.example.org" {
				<-ctx.Done()
				return lookup.Result{}, ctx.Err()
			}
			return lookup.Result{}, lookup.ErrNXDOMAIN
		})
		e := newEngine(p, q, memoryDial)
		defer e.Close()
		for i := 0; i < 2; i++ {
			if _, err := e.Dial(t.Context(), "missing.example.org", 80); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("missing: %v", err)
			}
		}
		if e.queries.Load() != 1 {
			t.Fatal("negative cache missed")
		}
		time.Sleep(3 * time.Second)
		_, _ = e.Dial(t.Context(), "missing.example.org", 80)
		if e.queries.Load() != 2 {
			t.Fatal("negative cache never expired")
		}
		done := make(chan error, 1)
		go func() { _, err := e.Dial(t.Context(), "slow.example.org", 80); done <- err }()
		synctest.Wait()
		e.Close()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("shutdown: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("query not cancelled on shutdown")
		}
	})
}

func TestEngineSharedDiscoverySurvivesOneCancelledWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		q := engineQuery(func(ctx context.Context, _ lookup.Upstream, _ string, _ uint16, _ netip.Prefix) (lookup.Result, error) {
			select {
			case <-ctx.Done():
				return lookup.Result{}, ctx.Err()
			case <-gate:
				return reply6(time.Minute, second6), nil
			}
		})
		e := newEngine(enginePolicy(), q, memoryDial)
		defer e.Close()
		results := make(chan error, 16)
		dial := func(ctx context.Context) {
			c, err := e.Dial(ctx, "shared.example.org", 80)
			if c != nil {
				c.Close()
			}
			results <- err
		}
		one, cancel := context.WithCancel(t.Context())
		defer cancel()
		go dial(one)
		synctest.Wait()
		for i := 0; i < 15; i++ {
			go dial(t.Context())
		}
		synctest.Wait()
		if e.queries.Load() != 1 {
			t.Fatalf("expected one in-flight lookup: %s", e.Stats())
		}
		cancel()
		if err := <-results; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter: %v", err)
		}
		close(gate)
		for i := 0; i < 15; i++ {
			if err := <-results; err != nil {
				t.Fatalf("other waiter was cancelled: %v", err)
			}
		}
		if e.queries.Load() != 1 || e.probes.Load() != 1 || e.connected.Load() != 15 {
			t.Fatalf("connection accounting: %s", e.Stats())
		}
	})
}

func TestEngineConcurrencyLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answers := make(chan struct{})
		dials := make(chan struct{})
		q := engineQuery(func(ctx context.Context, _ lookup.Upstream, _ string, _ uint16, _ netip.Prefix) (lookup.Result, error) {
			select {
			case <-ctx.Done():
				return lookup.Result{}, ctx.Err()
			case <-answers:
				return reply6(time.Minute, second6), nil
			}
		})
		e := newEngine(enginePolicy(), q, func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-dials:
				return memoryDial(ctx, ip, port)
			}
		})
		defer e.Close()
		n := cap(e.searches) + 12
		done := make(chan error, n)
		for i := 0; i < n; i++ {
			go func() {
				_, err := e.resolve(t.Context(), key{fmt.Sprintf("site%d.example.org", i), 80})
				done <- err
			}()
		}
		synctest.Wait()
		if len(e.searches) != cap(e.searches) || e.queries.Load() != uint64(cap(e.dnsSlots)) {
			t.Errorf("search/DNS limits: %s", e.Stats())
		}
		close(answers)
		synctest.Wait()
		if e.probes.Load() != uint64(cap(e.probeSlots)) {
			t.Errorf("probe limit: %s", e.Stats())
		}
		close(dials)
		for i := 0; i < n; i++ {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if len(e.searches)+len(e.dnsSlots)+len(e.probeSlots) != 0 || e.scans.Load() != uint64(n) {
			t.Fatalf("slot leak: %s", e.Stats())
		}
	})
}

func TestEngineRelatedAddressRequiresNewProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePolicy()
		p.Reuse = true
		p.Groups = [][]string{{"example.org", "example.net"}}
		q := engineQuery(func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error) {
			return lookup.Result{}, nil
		})
		var rejected atomic.Int32
		e := newEngine(p, q, func(context.Context, netip.Addr, uint16) (net.Conn, error) { rejected.Add(1); return nil, ErrConnect })
		defer e.Close()
		src := key{"www.example.org", 443}
		e.put(src, candidate{ip: first6, until: time.Now().Add(time.Hour)})
		k := key{"media.example.net", 443}
		_, options := e.learned(k)
		if len(options) != 1 || !options[0].borrowed || options[0].ip != first6 || time.Until(options[0].until) > 45*time.Second {
			t.Fatalf("invalid related candidates: %v", options)
		}
		for _, other := range []key{{"public.example.com", 443}, {"video.example.net", 80}} {
			if _, reuse := e.learned(other); len(reuse) > 0 {
				t.Errorf("address crossed reuse boundary: %v", other)
			}
		}
		if _, err := e.Dial(t.Context(), k.host, k.port); !errors.Is(err, ErrUnavailable) || rejected.Load() != 1 {
			t.Fatalf("borrowed address bypassed verification: %v %d", err, rejected.Load())
		}
		if _, ok, _ := e.cached(k); ok {
			t.Fatal("failed borrowed address entered cache")
		}
	})
}
