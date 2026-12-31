package domain

import (
	"strings"
	"testing"
)

func TestASCIIHostNames(t *testing.T) {
	cases := map[string]string{
		"例子。测试":                  "xn--fsqu00a.xn--0zwm56d",
		"例え．テスト｡":                "xn--r8jz45g.xn--zckzah",
		"例え.ﾃｽﾄ":                 "xn--r8jz45g.xn--zckzah",
		"ＦＯＯ.Ｃｏｍ.":               "foo.com",
		"ＦＯＯ｡中国":                 "foo.xn--fiqs8s",
		"BÜCHER.Example":         "xn--bcher-kva.example",
		"bu\u0308cher.EXAMPLE":   "xn--bcher-kva.example",
		"XN--BCHER-KVA.Example.": "xn--bcher-kva.example",
		"faß.de":                 "xn--fa-hia.de",
		"fa\u00adss.de":          "fass.de",
		"a\u094d\u200db.example": "xn--ab-fsf014u.example",
		"a\u094d\u200cb.example": "xn--ab-fsf604u.example",
		"مثال.إختبار":            "xn--mgbh0fb.xn--kgbechtv",
		"3rd.r3---cdn.example":   "3rd.r3---cdn.example",
	}
	for input, want := range cases {
		got, err := ASCII(input)
		if err != nil || got != want {
			t.Errorf("ASCII(%q) got %q, %v, want %q", input, got, err, want)
		}
		if again, err := ASCII(want); err != nil || again != want {
			t.Errorf("A-label %q: %q, %v", want, again, err)
		}
	}
}

func TestInvalidASCIIHostNames(t *testing.T) {
	for _, input := range []string{
		"", ".", ".abc", "a..b", "a.b..", "a｡。b", "-bad.example", "bad-.example",
		"_srv.example", "foo．＿srv", "abc%20.com", "a.b/c", "a.b:443", "a.b\x00c",
		"\xff.example", "\u0308abc.example", "a.\u00ad.example", "abc\u202e.example",
		"a\u200cb.test", "a\u200db.test", "xn--ab-j1t.test", "xn--ab-m1t.test",
		"aא.test", "1.test.א", "א.test.1", "א0٠.test", "xn--0ca24w.test",
		"xn--", "xn--abc-", "xn--a", "xn---a", "xn--例子", "xn--" + strings.Repeat("9", 58),
		punycode([]rune("e\u0301")) + ".de", punycode([]rune("-é")) + ".de",
		punycode([]rune("xn--é")) + ".de", punycode([]rune("Ｂ")) + ".de",
		strings.Repeat("a", 64) + ".test", strings.Repeat("例", 60) + ".test",
		strings.Repeat("\u00ad", 2048) + "example",
	} {
		if got, err := ASCII(input); err == nil || got != "" {
			t.Errorf("accepted %q as %q", input, got)
		}
	}
}

func TestDNSHostLength(t *testing.T) {
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("z", 61)
	if got, err := ASCII(longest + "."); err != nil || got != longest {
		t.Errorf("253 bytes: %q %v", got, err)
	}
	if _, err := ASCII(longest + "z"); err == nil {
		t.Error("accepted 254 bytes")
	}
}

func TestNFC(t *testing.T) {
	for src, want := range map[string]string{
		"\u1100\u1161\u11a8": "각", "가\u11a8": "각", "か\u3099": "が",
		"D\u0307\u0323": "\u1e0c\u0307", "a\u030a\u0301": "ǻ",
		"\u0308\u0323": "\u0323\u0308", "\u0344": "\u0308\u0301",
	} {
		if got := string(nfc([]rune(src))); got != want {
			t.Errorf("NFC(%q)=%q, want %q", src, got, want)
		}
	}
}

func FuzzASCII(f *testing.F) {
	for _, s := range []string{"xn--bcher-kva.de", "例子.测试", "A.。", "xn--999999999999.test", "a\u0300.test", "\xf0\x80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		name, err := ASCII(src)
		if err != nil {
			return
		}
		again, err := ASCII(name)
		if err != nil || again != name || len(name) > 253 {
			t.Fatalf("%q -> %q -> %q (%v)", src, name, again, err)
		}
		for label := range strings.SplitSeq(name, ".") {
			if len(label) < 1 || len(label) > 63 {
				t.Fatalf("label length %d", len(label))
			}
			for i := 0; i < len(label); i++ {
				if !hostByte(label[i]) {
					t.Fatalf("non-LDH %q", label)
				}
			}
		}
	})
}
