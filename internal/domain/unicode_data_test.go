package domain

import (
	"bufio"
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Optional offline checks against https://www.unicode.org/Public/17.0.0/
// ucd/NormalizationTest.txt and idna/IdnaTestV2.txt. Put both in one local
// directory and set FEIYU_UNICODE_TESTDATA to its absolute path.
func TestUnicodeData(t *testing.T) {
	dir := os.Getenv("FEIYU_UNICODE_TESTDATA")
	if dir == "" {
		t.Skip("optional Unicode 17.0.0 data")
	}
	hexRune := func(hex string) rune {
		cp, e := strconv.ParseInt(hex, 16, 32)
		if e != nil {
			t.Fatal(e)
		}
		return rune(cp)
	}
	read := func(file string, check func(int, []string)) {
		f, e := os.Open(filepath.Join(dir, file))
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		count, line := 0, 0
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line++
			s, _, _ := strings.Cut(scanner.Text(), "#")
			s = strings.Trim(s, " \t")
			if len(s) == 0 || s[0] == '@' {
				continue
			}
			count++
			fields := strings.Split(s, ";")
			for i := range fields {
				fields[i] = strings.Trim(fields[i], " \t")
			}
			check(line, fields)
		}
		if e := scanner.Err(); e != nil {
			t.Fatal(e)
		}
		if count == 0 {
			t.Fatalf("empty data file %s", file)
		}
		t.Logf("%s: %d rows", file, count)
	}
	read("NormalizationTest.txt", func(line int, f []string) {
		var cols [5]string
		for i := range cols {
			for _, cp := range strings.Fields(f[i]) {
				cols[i] += string(hexRune(cp))
			}
		}
		for i, v := range cols {
			want := cols[1]
			if i >= 3 {
				want = cols[3]
			}
			if got := string(nfc([]rune(v))); got != want {
				t.Errorf("NFC line %d column %d got %q want %q", line, i+1, got, want)
			}
		}
	})
	escape := regexp.MustCompile("\\\\(u[0-9a-fA-F]{4}|x\\{[0-9a-fA-F]+\\})")
	unescape := func(s string) string {
		if s == "\"\"" {
			return ""
		}
		return escape.ReplaceAllStringFunc(s, func(code string) string {
			return string(hexRune(strings.Trim(code[2:], "{}")))
		})
	}
	read("IdnaTestV2.txt", func(line int, f []string) {
		src := unescape(f[0])
		want := unescape(cmp.Or(f[3], f[1], f[0]))
		status := cmp.Or(f[4], f[2], "[]")
		// Our lookup profile allows internal "--" and one final root dot.
		valid := status == "[]" || status == "[V2]"
		if strings.HasSuffix(want, ".") && status == "[A4_2]" {
			valid = true
			for part := range strings.SplitSeq(strings.TrimSuffix(want, "."), ".") {
				if len(part) == 0 || len(part) > 63 {
					valid = false
				}
			}
		}
		want = strings.TrimSuffix(want, ".")
		got, err := ASCII(src)
		if (err == nil) != valid || valid && got != want {
			t.Errorf("IDNA line %d (%q) got %q, %v, expected %q %s", line, src, got, err, want, status)
		}
	})
}
