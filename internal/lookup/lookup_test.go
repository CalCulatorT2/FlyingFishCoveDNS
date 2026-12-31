package lookup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var configured = Upstream{Address: "udp://1.1.1.1:53", ECS: true}
var hint = netip.MustParsePrefix("223.5.5.65/24")

func checkECS(t *testing.T, m question, expected bool) {
	t.Helper()
	if expected && m.hint != hint.Masked() || !expected && m.hint.IsValid() {
		t.Fatal("wrong ECS prefix", m.hint)
	}
}

func TestValidate(t *testing.T) {
	for _, s := range []string{"udp://1.1.1.1", "https://[2606:4700:4700::1111]/dns-query", "tcp://8.8.8.8:53", "authority"} {
		if err := Validate(Upstream{Address: s}); err != nil {
			t.Fatal(s, err)
		}
	}
	for _, s := range []string{"1.1.1.1", "udp://127.0.0.1:53", "tcp://localhost:53", "https://8.8.8.8@1.1.1.1/dns-query", "http://8.8.8.8", "tcp://1.1.1.1:0", "udp://1.1.1.1:65536", "udp://[::1]", "udp://[fc00::1]", "udp://[64:ff9b::1]", "udp://[2001:db8::1]", "udp://[::ffff:127.0.0.1]", "udp://[2002:1234::1]", "udp://192.168.0.1", "udp://169.254.169.254", "udp://198.18.1.1", "udp://100.64.1.1", "udp://224.1.1.1", "udp://[2001:4860::1%25eth0]"} {
		if Validate(Upstream{Address: s}) == nil {
			t.Fatal("accepted unsafe destination", s)
		}
	}
	r := &Resolver{Source: "2001:db8::1"}
	_, err := r.run(t.Context(), configured, "site.example", 28, hint, func(context.Context, endpoint, question, netip.Addr) ([]byte, error) {
		t.Fatal("family mismatch dialed")
		return nil, nil
	})
	if err == nil {
		t.Fatal("source family changed")
	}
}

func TestAliasesFallback(t *testing.T) {
	r := &Resolver{Source: "8.8.8.8"}
	step := 0
	result, err := r.run(t.Context(), configured, "Site.Example.", 28, hint, func(ctx context.Context, ep endpoint, m question, source netip.Addr) ([]byte, error) {
		step++
		checkECS(t, m, true)
		if !m.recursive || source.String() != r.Source || m.typ != 28 {
			t.Fatal(m)
		}
		resp := testReply{}
		switch step {
		case 1:
			if ep.proto != "udp" {
				t.Fatal("initial request")
			}
			resp.flags |= flagTC
		case 2:
			if ep.proto != "tcp" {
				t.Fatal("TCP fallback")
			}
			resp.answers = []record{alias("site.example", 12, "cdn.example")}
		case 3:
			if m.host != "cdn.example" {
				t.Fatal("missing CNAME question")
			}
			resp.answers = []record{address("bad.example", 1, "2001:4860::1"), alias("cdn.example", 20, "node.example"), address("node.example", 120, "2606:4700::1"), address("node.example", 120, "2606:4700::1"), address("node.example", 120, "::1")}
		default:
			t.Fatal("excessive requests")
		}
		return resp.pack(m), nil
	})
	if err != nil || step != 3 || len(result.IPs) != 1 || result.IPs[0].String() != "2606:4700::1" || len(result.Chain) != 3 || result.TTL > 12*time.Second || result.TTL < 10*time.Second {
		t.Fatal(result, err)
	}
}

func TestMalformedAndZero(t *testing.T) {
	for _, mode := range []string{"loop", "conflict", "targets", "invalid", "servfail", "nxdomain", "zero", "empty"} {
		t.Run(mode, func(t *testing.T) {
			up := configured
			up.ECS = false
			result, err := (&Resolver{}).run(t.Context(), up, "test.example", 1, hint, func(_ context.Context, _ endpoint, m question, _ netip.Addr) ([]byte, error) {
				checkECS(t, m, false)
				resp := testReply{}
				switch mode {
				case "loop":
					resp.answers = []record{alias("test.example", 50, "test.example")}
				case "conflict":
					resp.answers = []record{alias("test.example", 5, "a.example"), address("test.example", 10, "1.1.1.1")}
				case "targets":
					resp.answers = []record{alias("test.example", 5, "a.example"), alias("test.example", 10, "b.example")}
				case "invalid":
					resp.answers = []record{alias("test.example", 5, "-invalid.example")}
				case "servfail":
					resp.flags = 2
				case "nxdomain":
					resp.flags = nameError
				case "zero":
					resp.answers = []record{alias("test.example", 0, "zero.example"), address("zero.example", 180, "1.1.1.1")}
				case "empty":
					resp.answers = []record{address("test.example", 30, "10.0.0.1")}
				}
				return resp.pack(m), nil
			})
			switch mode {
			case "zero":
				if err != nil || result.TTL != 0 || len(result.IPs) != 1 {
					t.Fatal(result, err)
				}
			case "empty":
				if err != nil || len(result.IPs) != 0 {
					t.Fatal(result, err)
				}
			case "nxdomain":
				if !errors.Is(err, ErrNXDOMAIN) {
					t.Fatal(err)
				}
			default:
				if err == nil {
					t.Fatal("invalid answer accepted")
				}
			}
		})
	}
}

func TestAuthority(t *testing.T) {
	const src = "2001:470:42::1"
	r := &Resolver{Source: src}
	n := 0
	answer, err := r.run(t.Context(), Upstream{"authority", true}, "img.site.example", 28, hint, func(_ context.Context, ep endpoint, m question, source netip.Addr) ([]byte, error) {
		n++
		if m.recursive || source.String() != src || ep.port != 53 || !ep.ip.Is6() {
			t.Fatal("wrong route")
		}
		reply := testReply{}
		checkECS(t, m, n == 3)
		switch n {
		case 1:
			reply.authority = []record{ns("example", 500, "ns.example")}
			reply.additional = []record{address("ns.example", 300, "fd00::1"), address("unrelated.example", 300, "2001:470::9"), address("ns.example", 300, "2001:470::2")}
		case 2:
			if ep.ip.String() != "2001:470::2" {
				t.Fatal("unsafe glue", ep.ip)
			}
			reply.authority = []record{ns("site.example", 500, "ns.site.example")}
			reply.additional = []record{address("ns.site.example", 300, "2001:470::3")}
		case 3:
			if ep.ip.String() != "2001:470::3" {
				t.Fatal(ep.ip)
			}
			reply.flags |= flagAA
			reply.answers = []record{address("img.site.example", 60, "2001:470::4")}
		default:
			t.Fatal("unexpected authority request")
		}
		return reply.pack(m), nil
	})
	if err != nil || len(answer.IPs) != 1 || answer.IPs[0].String() != "2001:470::4" || n != 3 {
		t.Fatal(answer, err)
	}
}

func TestQuestionValidation(t *testing.T) {
	never := func(context.Context, endpoint, question, netip.Addr) ([]byte, error) {
		t.Fatal("attempted invalid query")
		return nil, nil
	}
	for _, host := range []string{"", ".", "a..b", "bad name", "-x.test", "x-.test", "127.0.0.1", "::1", strings.Repeat("a", 64) + ".test", strings.Repeat("a.", 128)} {
		if _, err := (&Resolver{}).run(t.Context(), configured, host, TypeA, hint, never); err == nil {
			t.Fatal("invalid question", host)
		}
	}
	for _, source := range []string{"::", "0.0.0.0", "bad", "::ffff:8.8.8.8", "ff02::1", "2001:470::1%eth0"} {
		if _, err := (&Resolver{Source: source}).run(t.Context(), configured, "www.test", TypeA, hint, never); err == nil {
			t.Fatal("invalid source", source)
		}
	}
	if _, err := (&Resolver{}).run(t.Context(), configured, "www.test", typeNS, hint, never); err == nil {
		t.Fatal("accepted non-address question")
	}
	mapped := netip.MustParsePrefix("::ffff:8.8.8.8/120")
	if _, err := (&Resolver{}).run(t.Context(), configured, "www.test", TypeA, mapped, never); err == nil {
		t.Fatal("accepted mapped ECS")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (&Resolver{}).Query(ctx, configured, "www.test", TypeA, hint); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestAnswerLimits(t *testing.T) {
	calls := 0
	_, err := (&Resolver{}).run(t.Context(), configured, "first.test", TypeA, hint,
		func(_ context.Context, _ endpoint, q question, _ netip.Addr) ([]byte, error) {
			calls++
			ans := alias(q.host, 30, fmt.Sprintf("host%d.test", calls))
			return testReply{answers: []record{ans}}.pack(q), nil
		})
	if err == nil || calls != maxAliases+1 {
		t.Fatal(calls, err)
	}
	result, err := (&Resolver{}).run(t.Context(), configured, "first.test", TypeA, hint,
		func(_ context.Context, _ endpoint, q question, _ netip.Addr) ([]byte, error) {
			out := testReply{}
			for i := 1; i <= maxAnswers+10; i++ {
				out.answers = append(out.answers, address(q.host, uint32(100-i), fmt.Sprintf("8.8.8.%d", i)))
			}
			return out.pack(q), nil
		})
	if err != nil || len(result.IPs) != maxAnswers || result.TTL != (90-maxAnswers)*time.Second {
		t.Fatal(result, err)
	}
}
