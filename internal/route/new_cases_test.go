package route

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"feiyu/internal/lookup"
)

// These address literals exercise the public address filter. Both the probe
// and the final dial are in-memory test doubles, with no socket traffic.
func syntheticAAAA(n int) []netip.Addr {
	ips := make([]netip.Addr, n)
	ip := first6
	for i := range ips {
		ips[i] = ip
		ip = ip.Next()
	}
	return ips
}

func TestEngineBorrowNotStarvedByAAAA(t *testing.T) {
	for _, full := range []bool{false, true} {
		t.Run(fmt.Sprintf("full=%t", full), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := enginePolicy()
				p.Reuse = true
				const slow = "authority"
				const extra = "udp://[2001:4860:4860::8888]:53"
				p.Upstreams = append(p.Upstreams, lookup.Upstream{Address: slow})
				if full {
					p.Upstreams = append(p.Upstreams, lookup.Upstream{Address: extra})
				}
				ips := syntheticAAAA(36)
				var stopped atomic.Bool
				q := engineQuery(func(ctx context.Context, u lookup.Upstream, _ string, _ uint16, _ netip.Prefix) (lookup.Result, error) {
					switch u.Address {
					case slow:
						<-ctx.Done()
						stopped.Store(true)
						return lookup.Result{}, ctx.Err()
					case extra:
						return reply6(time.Minute, ips[24:]...), nil
					}
					if full {
						return reply6(time.Minute, ips[:24]...), nil
					}
					return reply6(time.Minute, ips[0]), nil
				})
				e := newEngine(p, q, memoryDial)
				defer e.Close()
				e.put(key{"www.example.org", 443}, candidate{ip: second6, until: time.Now().Add(time.Minute)})
				target := key{"space.example.org", 443}
				var rechecked atomic.Int32
				e.check = func(ctx context.Context, host string, ip netip.Addr, port uint16) error {
					if ip == second6 {
						if host != target.host || port != target.port {
							t.Errorf("borrowed address checked for wrong target %s:%d", host, port)
						}
						rechecked.Add(1)
						return nil
					}
					// Occupy all four probe slots until after the reuse timer.
					if full {
						select {
						case <-ctx.Done():
							return ctx.Err()
						case <-time.After(time.Second):
						}
					}
					return ErrConnect
				}
				start := time.Now()
				engineConnect(t, e, target.host, target.port)
				synctest.Wait()
				elapsed := time.Since(start)
				if elapsed > time.Second || rechecked.Load() != 1 || !stopped.Load() {
					t.Fatalf("borrowed candidate delayed or not verified: %v, checks=%d, slow query cancelled=%v", elapsed, rechecked.Load(), stopped.Load())
				}
				if c, ok, _ := e.cached(target); !ok || !c.borrowed || c.ip != second6 {
					t.Fatalf("expected selected related address, got %+v", c)
				}
			})
		})
	}
}

func TestEngineTTLExpiresDuringProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var lookups atomic.Int32
		q := engineQuery(func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error) {
			if lookups.Add(1) == 1 {
				return reply6(time.Second, first6), nil
			}
			return reply6(time.Minute, second6), nil
		})
		var dialed []netip.Addr
		e := newEngine(enginePolicy(), q, func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
			dialed = append(dialed, ip)
			return memoryDial(ctx, ip, port)
		})
		defer e.Close()
		e.check = func(_ context.Context, _ string, ip netip.Addr, _ uint16) error {
			if ip == first6 {
				time.Sleep(1500 * time.Millisecond)
			}
			return nil
		}
		k := key{"cdn.example.org", 443}
		engineConnect(t, e, k.host, k.port)
		if _, ok, neg := e.cached(k); ok || neg || len(dialed) != 1 || dialed[0] != first6 {
			t.Fatalf("expired result must work once without caching, dials=%v cached=%t negative=%t", dialed, ok, neg)
		}
		engineConnect(t, e, k.host, k.port)
		if c, ok, _ := e.cached(k); !ok || c.ip != second6 || lookups.Load() != 2 || len(dialed) != 2 || dialed[1] != second6 {
			t.Fatalf("next request did not resolve fresh address: dials=%v lookups=%d", dialed, lookups.Load())
		}
	})
}

func TestEngineLaterAAAAInSingleAnswer(t *testing.T) {
	for _, n := range []int{9, 22, 24} {
		t.Run(fmt.Sprintf("candidate_%d", n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ips := syntheticAAAA(n)
				want := ips[n-1]
				q := engineQuery(func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error) {
					return reply6(time.Minute, ips...), nil
				})
				e := newEngine(enginePolicy(), q, memoryDial)
				defer e.Close()
				e.check = func(_ context.Context, _ string, ip netip.Addr, _ uint16) error {
					if ip == want {
						return nil
					}
					return ErrConnect
				}
				k := key{"images.example.org", 443}
				engineConnect(t, e, k.host, k.port)
				if c, ok, _ := e.cached(k); !ok || c.ip != want || e.queries.Load() != 1 {
					t.Fatalf("unreachable candidate #%d: %+v (%s)", n, c, e.Stats())
				}
			})
		})
	}
}
