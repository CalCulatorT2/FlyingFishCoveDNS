package lookup

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// Delegated NS is out of bailiwick. Its extra record must never drive a
// connection; resolve that NS from root, without the website ECS hint.
func TestAuthorityTCPAndOutOfBailiwickNS(t *testing.T) {
	r := Resolver{Source: "2001:470::7"}
	p := netip.MustParsePrefix("240e:978:90d:11::1234/48")
	n := 0
	reply, err := r.run(t.Context(), Upstream{Address: "authority+tcp", ECS: true}, "img.site.test", 28, p, func(_ context.Context, ep endpoint, q question, src netip.Addr) ([]byte, error) {
		n++
		host := q.host
		ip := ep.ip.String()
		if ep.proto != "tcp" || q.recursive || q.typ != 28 || ip == "2001:470::666" {
			t.Fatal("bad query", ep, q)
		}
		ans := testReply{}
		if ip != "2001:470::5" {
			checkECS(t, q, false)
		}
		switch {
		case host == "img.site.test" && ip == rootHints[1].String():
			ans.authority = []record{ns("test", 600, "root.test")}
			ans.additional = []record{address("root.test", 60, "2001:470::2")}
		case host == "img.site.test" && ip == "2001:470::2":
			ans.authority = []record{ns("site.test", 600, "dns.hosting.net")}
			ans.additional = []record{address("dns.hosting.net", 60, "2001:470::666")}
		case host == "dns.hosting.net" && ip == rootHints[1].String():
			ans.authority = []record{ns("net", 600, "a.net")}
			ans.additional = []record{address("a.net", 60, "2001:470::3")}
		case host == "dns.hosting.net" && ip == "2001:470::3":
			ans.authority = []record{ns("hosting.net", 600, "ns.hosting.net")}
			ans.additional = []record{address("ns.hosting.net", 60, "2001:470::4")}
		case host == "dns.hosting.net" && ip == "2001:470::4":
			ans.flags |= flagAA
			ans.answers = []record{address("dns.hosting.net", 60, "2001:470::5")}
		case host == "img.site.test" && ip == "2001:470::5":
			if q.hint != p.Masked() {
				t.Fatal("invalid IPv6 ECS")
			}
			ans.flags |= flagAA
			ans.answers = []record{address("img.site.test", 30, "2001:470::6")}
		default:
			t.Fatal("unexpected traversal", host, ip)
		}
		return ans.pack(q), nil
	})
	if err != nil || n != 6 || len(reply.IPs) != 1 || reply.IPs[0].String() != "2001:470::6" {
		t.Fatal(reply, n, err)
	}
}

func TestStrictSourceAndLimits(t *testing.T) {
	r := Resolver{Source: "1.1.1.1"}
	send := func(context.Context, endpoint, question, netip.Addr) ([]byte, error) {
		t.Fatal("must not contact self or send cancelled lookup")
		return nil, nil
	}
	if _, err := r.run(t.Context(), configured, "test.example", 1, hint, send); err == nil {
		t.Fatal("source==server")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.run(ctx, Upstream{Address: "authority"}, "www.example", 28, hint, send); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r.Timeout = 25 * time.Millisecond
	_, err := r.run(t.Context(), Upstream{Address: "authority+tcp"}, "img.example", 28, hint, func(ctx context.Context, _ endpoint, _ question, _ netip.Addr) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	q := &query{exchange: send}
	if _, err := q.ask(t.Context(), endpoint{proto: "udp", ip: rootHints[0]}, message("test.example", 1, false, netip.Prefix{})); err == nil {
		t.Fatal("DNS budget not enforced")
	}
}

func TestAuthorityAliasAcrossZones(t *testing.T) {
	r := Resolver{Source: "9.9.9.9"}
	n := 0
	result, err := r.run(t.Context(), Upstream{Address: "authority", ECS: true}, "www.one.test", TypeA, hint,
		func(_ context.Context, ep endpoint, q question, _ netip.Addr) ([]byte, error) {
			n++
			out := testReply{}
			switch n {
			case 1:
				if ep.ip != rootHints[0] || q.hint.IsValid() {
					t.Fatal(ep, q)
				}
				out.authority = []record{ns("test", 60, "ns.test")}
				out.additional = []record{address("ns.test", 60, "1.1.1.1")}
			case 2:
				if ep.ip.String() != "1.1.1.1" || q.hint.IsValid() {
					t.Fatal(ep, q)
				}
				out.authority = []record{ns("one.test", 60, "ns.one.test")}
				out.additional = []record{address("ns.one.test", 60, "1.1.1.2")}
			case 3:
				if ep.ip.String() != "1.1.1.2" || q.hint != hint.Masked() {
					t.Fatal(ep, q)
				}
				out.flags = flagAA
				out.answers = []record{
					alias("www.one.test", 0, "edge.two.test"),
					address("edge.two.test", 60, "1.1.1.3"),
				}
			case 4:
				// Reuse the test delegation. The one.test server cannot
				// supply addresses for the external two.test alias.
				if ep.ip.String() != "1.1.1.1" || q.host != "edge.two.test" || q.hint.IsValid() {
					t.Fatal(ep, q)
				}
				out.authority = []record{ns("two.test", 60, "ns.two.test")}
				out.additional = []record{address("ns.two.test", 60, "1.1.1.4")}
			case 5:
				if ep.ip.String() != "1.1.1.4" || q.hint != hint.Masked() {
					t.Fatal(ep, q)
				}
				out.flags = flagAA
				out.answers = []record{address("edge.two.test", 90, "1.1.1.5")}
			default:
				t.Fatal("excessive authority requests")
			}
			return out.pack(q), nil
		})
	if err != nil || n != 5 || len(result.IPs) != 1 || result.IPs[0].String() != "1.1.1.5" || result.TTL != 0 {
		t.Fatal(result, n, err)
	}
}
