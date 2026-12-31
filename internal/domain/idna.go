package domain

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

var errHostName = errors.New("invalid DNS host name")

const (
	keepRune = iota
	mapRune
	denyRune
	skipRune
)

type mapRule struct {
	first       rune
	action      byte
	replacement string
}

func mapping(cp rune) mapRule {
	i := sort.Search(len(idnaRules), func(i int) bool { return idnaRules[i].first > cp })
	return idnaRules[i-1]
}

func sevenBit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func hostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
}

func mappedName(raw string) (string, bool) {
	// Limit preprocessing even for inputs full of ignored code points.
	// SOCKS requests carry at most 255 bytes, configuration may use more.
	if len(raw) == 0 || len(raw) > 4096 {
		return "", false
	}
	if sevenBit(raw) {
		return strings.ToLower(raw), true
	}
	if !utf8.ValidString(raw) {
		return "", false
	}
	buf := make([]rune, 0, min(len(raw), 254))
	for _, cp := range raw {
		rule := mapping(cp)
		switch rule.action {
		case keepRune:
			buf = append(buf, cp)
		case mapRune:
			buf = append(buf, []rune(rule.replacement)...)
		case skipRune:
			continue
		default:
			return "", false
		}
		// A legal DNS name has at most 254 runes including the root dot.
		// No NFC character decomposes into more than four runes.
		if len(buf) > 4*254 {
			return "", false
		}
	}
	return string(nfc(buf)), true
}

// ASCII converts a host name to lowercase DNS labels without the final
// root dot. It uses nontransitional UTS #46 mappings, STD3 syntax, ContextJ
// and the domain-wide Bidi Rule. Host policy (e.g. blocked suffixes) belongs
// to the caller. Allow internal "--" for common CDN names but reserve xn--.
func ASCII(raw string) (string, error) {
	name, ok := mappedName(raw)
	if !ok {
		return "", errHostName
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > utf8.UTFMax*253 {
		return "", errHostName
	}
	var bidi bidiCheck
	var out strings.Builder
	out.Grow(min(len(name), 253))
	for label := range strings.SplitSeq(name, ".") {
		encoded := asciiLabel(label, &bidi)
		if len(encoded) == 0 || len(encoded) > 63 {
			return "", errHostName
		}
		if out.Len() != 0 {
			out.WriteByte('.')
		}
		out.WriteString(encoded)
		if out.Len() > 253 {
			return "", errHostName
		}
	}
	if bidi.hasRTL && bidi.invalid {
		return "", errHostName
	}
	return out.String(), nil
}

func asciiLabel(label string, bidi *bidiCheck) string {
	if label == "" || label[0] == '-' || label[len(label)-1] == '-' || len(label) > utf8.UTFMax*63 {
		return ""
	}
	var plain []rune
	ace := strings.HasPrefix(label, acePrefix)
	if sevenBit(label) {
		if len(label) > 63 {
			return ""
		}
		for i := 0; i < len(label); i++ {
			if !hostByte(label[i]) {
				return ""
			}
		}
		if !ace {
			// An ASCII LDH label obeys RFC 5893 iff it starts with a letter.
			bidi.invalid = bidi.invalid || label[0] < 'a'
			return label
		}
		// A supplied A-label must decode to an already valid U-label.
		// Do not silently remap its decoded value to a different name.
		plain = decodeACE(label)
		if len(plain) == 0 || !slices.Equal(nfc(plain), plain) {
			return ""
		}
	} else {
		if ace {
			return ""
		}
		plain = []rune(label)
	}
	if len(plain) > 63 || plain[0] == '-' || plain[len(plain)-1] == '-' ||
		strings.HasPrefix(string(plain), acePrefix) || properties(plain[0]).mark {
		return ""
	}
	for i, cp := range plain {
		if cp < utf8.RuneSelf {
			if !hostByte(byte(cp)) {
				return ""
			}
		} else if mapping(cp).action != keepRune {
			return ""
		}
		if (cp == 0x200c || cp == 0x200d) && !joinerOK(plain, i) {
			return ""
		}
	}
	bidi.check(plain)
	encoded := punycode(plain)
	if ace && encoded != label {
		return ""
	}
	return encoded
}

// RFC 5892 Appendix A.1 and A.2. A virama permits both joiners.
// Otherwise only ZWNJ may appear, between compatible joining types.
func joinerOK(label []rune, at int) bool {
	if at > 0 && properties(label[at-1]).ccc == 9 {
		return true
	}
	if label[at] != 0x200c {
		return false
	}
	neighbor := func(step int) byte {
		for i := at + step; i >= 0 && i < len(label); i += step {
			j := properties(label[i]).joining
			if j != 'T' {
				return j
			}
		}
		return 'U'
	}
	left, right := neighbor(-1), neighbor(1)
	return (left == 'L' || left == 'D') && (right == 'R' || right == 'D')
}

// RFC 5893 section 2 applies to every label if any one contains R, AL or AN.
// Accumulate both facts independently, including for earlier ASCII labels.
type bidiCheck struct{ hasRTL, invalid bool }

func (b *bidiCheck) check(label []rune) {
	first := properties(label[0]).direction
	rtl := first == 'R'
	if !rtl && first != 'L' {
		b.invalid = true
	}
	var last byte
	var arabic, european bool
	for _, cp := range label {
		dir := properties(cp).direction
		switch dir {
		case 'M':
			continue // nonspacing mark
		case 'N': // neutral, terminator or separator
		case 'R', 'A': // R or AL, or Arabic number
			b.hasRTL = true
			if !rtl {
				b.invalid = true
			}
			if dir == 'A' {
				arabic = true
			}
		case 'E':
			european = true
		case 'L':
			if rtl {
				b.invalid = true
			}
		default:
			b.invalid = true
		}
		last = dir
	}
	if last == 'N' || (arabic && european) {
		b.invalid = true
	}
}
