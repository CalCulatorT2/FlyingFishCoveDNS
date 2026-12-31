package domain

import (
	"slices"
	"testing"
)

func TestBoundaryRules(t *testing.T) {
	if len(rows) < 9000 || !slices.IsSorted(rows) {
		t.Fatal("missing or damaged suffix data")
	}
	for input, want := range map[string]string{
		"www.bilibili.com": "bilibili.com", "i0.hdslb.com": "hdslb.com", "www.svc.co.uk": "svc.co.uk",
		"a.svc.com.cn": "svc.com.cn", "cdn.fish.github.io": "fish.github.io", "other.github.io": "other.github.io",
		"www.foo.appspot.com": "foo.appspot.com", "a.example.test": "example.test",
		"co.uk": "", "com": "", "github.io": "", "foo.ck": "", "www.ck": "www.ck", "a.www.ck": "www.ck",
		"images.city.kawasaki.jp": "city.kawasaki.jp", "city.kawasaki.jp": "city.kawasaki.jp",
		"abc.kawasaki.jp": "", "abc..jp": "", "example.com.": "", "a.b.ck": "a.b.ck",
		"www.xn--fsqu00a.xn--fiqs8s": "xn--fsqu00a.xn--fiqs8s",
	} {
		got, ok := Registered(input)
		if got != want || ok != (want != "") {
			t.Errorf("boundary for %q: %q, %v, want %q", input, got, ok, want)
		}
	}
}
