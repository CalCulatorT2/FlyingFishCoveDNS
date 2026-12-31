package domain

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// RFC 3492 sections 3-6, with a lowercase alphabet for DNS lookups.
const (
	acePrefix   = "xn--"
	digits      = "abcdefghijklmnopqrstuvwxyz0123456789"
	radix       = len(digits)
	initialBias = 72
)

func threshold(column, bias int) int {
	return min(26, max(1, column*radix-bias))
}

func nextBias(distance, width int, first bool) int {
	damp := 2
	if first {
		damp = 700
	}
	n := distance / damp
	n += n / width
	offset := 0
	for n > 35*26/2 {
		n /= 35
		offset += radix
	}
	return offset + radix*n/(n+38)
}

// Encode a previously validated label with at least one non-ASCII rune.
// The DNS bound of 63 runes keeps all distances below 64*0x110000.
func punycode(label []rune) string {
	var out strings.Builder
	out.WriteString(acePrefix)
	positions := make([]int, 0, len(label))
	for pos, cp := range label {
		if cp < utf8.RuneSelf {
			out.WriteByte(byte(cp))
		} else {
			positions = append(positions, pos)
		}
	}
	basic := len(label) - len(positions)
	if basic != 0 {
		out.WriteByte('-')
	}

	// Visit insertions in code point order. For equal values retain their
	// order in the input. Counting only the already inserted characters
	// gives the exact destination index in the decoder's partial label.
	slices.SortStableFunc(positions, func(a, b int) int { return int(label[a] - label[b]) })
	cursor, previous, bias := 0, utf8.RuneSelf, initialBias
	for seq, pos := range positions {
		width := basic + seq + 1
		at := 0
		for _, cp := range label[:pos] {
			if cp <= label[pos] {
				at++
			}
		}
		distance := (int(label[pos])-previous)*width + at - cursor
		cursor, previous = at+1, int(label[pos])
		n := distance
		for col := 1; ; col++ {
			t := threshold(col, bias)
			if n < t {
				out.WriteByte(digits[n])
				break
			}
			out.WriteByte(digits[t+(n-t)%(radix-t)])
			n = (n - t) / (radix - t)
		}
		bias = nextBias(distance, width, seq == 0)
	}
	return out.String()
}

// Read one bounded variable-length distance. Guard both products before
// converting to int, including on 32-bit builds and arbitrary wire input.
func readDistance(s string, bias int) (int, string, bool) {
	const limit = (utf8.MaxRune + 1) * 64
	weight, distance := uint64(1), uint64(0)
	for i := 0; i < len(s); i++ {
		d := strings.IndexByte(digits, s[i])
		if d < 0 || uint64(d) > (limit-distance)/weight {
			return 0, "", false
		}
		distance += weight * uint64(d)
		t := threshold(i+1, bias)
		if d < t {
			return int(distance), s[i+1:], true
		}
		// A nonterminal digit is positive, so weight here is at most limit.
		weight *= uint64(radix - t)
	}
	return 0, "", false
}

// The caller has checked the ACE prefix and ASCII LDH syntax.
func decodeACE(label string) []rune {
	s := label[len(acePrefix):]
	decoded := make([]rune, 0, len(s))
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		if i == 0 {
			return nil
		}
		decoded = append(decoded, []rune(s[:i])...)
		s = s[i+1:]
	}
	if len(s) == 0 {
		return nil
	}
	cursor, cp, bias := 0, utf8.RuneSelf, initialBias
	first := true
	for len(s) > 0 {
		distance, rest, ok := readDistance(s, bias)
		if !ok {
			return nil
		}
		s = rest
		width := len(decoded) + 1
		bias = nextBias(distance, width, first)
		first = false
		cp += (cursor + distance) / width
		if !utf8.ValidRune(rune(cp)) {
			return nil
		}
		at := (cursor + distance) % width
		decoded = slices.Insert(decoded, at, rune(cp))
		cursor = at + 1
	}
	return decoded
}
