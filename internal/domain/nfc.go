package domain

import (
	"slices"
	"sort"
)

// Unicode 17.0 data. The last boundary <= cp determines its properties.
type traits struct {
	first     rune
	ccc       uint8 // canonical combining class
	direction byte  // grouped bidi class, see gen_unicode.py
	joining   byte
	mark      bool
}

func properties(cp rune) traits {
	n := sort.Search(len(charTraits), func(i int) bool { return charTraits[i].first > cp })
	return charTraits[n-1]
}

// Hangul syllable arithmetic as defined by the Unicode Standard, section 3.12.
const (
	hangul    = 0xac00
	leadJamo  = 0x1100
	vowelJamo = 0x1161
	tailJamo  = 0x11a7
	leads     = 19
	vowels    = 21
	tails     = 28
	syllables = leads * vowels * tails
)

func decompose(dst []rune, cp rune) []rune {
	if s := cp - hangul; s >= 0 && s < syllables {
		dst = append(dst, leadJamo+s/(vowels*tails), vowelJamo+s/tails%vowels)
		if s%tails != 0 {
			dst = append(dst, tailJamo+s%tails)
		}
		return dst
	}
	if seq, ok := canonicalParts[cp]; ok {
		return append(dst, []rune(seq)...)
	}
	return append(dst, cp)
}

func combine(a, b rune) (rune, bool) {
	if a >= leadJamo && a < leadJamo+leads && b >= vowelJamo && b < vowelJamo+vowels {
		return hangul + ((a-leadJamo)*vowels+b-vowelJamo)*tails, true
	}
	if a >= hangul && a < hangul+syllables && (a-hangul)%tails == 0 && b > tailJamo && b < tailJamo+tails {
		return a + b - tailJamo, true
	}
	cp, ok := canonicalPairs[[2]rune{a, b}]
	return cp, ok
}

// NFC per UAX #15. Start with fully expanded canonical decompositions,
// then stably order each run of non-starters by combining class.
func nfc(src []rune) []rune {
	buf := make([]rune, 0, len(src))
	for _, cp := range src {
		buf = decompose(buf, cp)
	}
	start := 0
	for i := 0; i <= len(buf); i++ {
		if i < len(buf) && properties(buf[i]).ccc != 0 {
			continue
		}
		if i-start > 1 {
			slices.SortStableFunc(buf[start:i], func(a, b rune) int {
				return int(properties(a).ccc) - int(properties(b).ccc)
			})
		}
		start = i + 1
	}

	// Reuse the decomposed buffer. Only surviving intervening characters
	// of equal or greater combining class can block a composition.
	dst := buf[:0]
	starter := -1
	var last uint8
	for _, cp := range buf {
		cc := properties(cp).ccc
		if starter >= 0 && (last == 0 || last < cc) {
			if combined, ok := combine(dst[starter], cp); ok {
				dst[starter] = combined
				continue
			}
		}
		if cc == 0 {
			starter = len(dst)
		}
		dst = append(dst, cp)
		last = cc
	}
	return dst
}
