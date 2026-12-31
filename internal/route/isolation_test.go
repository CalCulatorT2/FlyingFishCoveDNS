package route

import (
	"context"
	"feiyu/internal/lookup"
	"net/netip"
	"testing"
	"time"
)

func TestSiteAndHostIsolation(t *testing.T) {
	for name, want := range map[string]string{"例子。测试.": "xn--fsqu00a.xn--0zwm56d", "T.BILIBILI.COM.": "t.bilibili.com", "a..example.org": "", "com": "", "a.INTERNAL": "", "123.1": "", "192.168.0.1": "", "127。0。0。1": "", "link.Local.": ""} {
		got, err := Host(name)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%s -> %s, %v", name, got, err)
		}
	}
	p := enginePolicy()
	p.Reuse = true
	p.Groups = [][]string{{"github.io", "example.org"}}
	if p.Validate() == nil {
		t.Fatal("may not group an entire public suffix")
	}
	p.Groups = nil
	e := newEngine(p, engineQuery(func(context.Context, lookup.Upstream, string, uint16, netip.Prefix) (lookup.Result, error) {
		return lookup.Result{}, ErrUnavailable
	}), memoryDial)
	defer e.Close()
	e.put(key{"www.alice.github.io", 443}, candidate{ip: first6, until: time.Now().Add(time.Minute), hint: netip.MustParsePrefix("223.5.5.0/24")})
	for name, want := range map[string]bool{"cdn.alice.github.io": true, "cdn.bob.github.io": false, "notalice.github.io": false, "github.io": false} {
		hints, borrow := e.learned(key{name, 443})
		if (len(hints) > 0) != want || (len(borrow) > 0) != want {
			t.Errorf("unexpected site relationship for %s", name)
		}
	}
}
