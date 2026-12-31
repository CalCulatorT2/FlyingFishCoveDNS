package domain

import (
	_ "embed"
	"slices"
	"strings"
)

// Rules contains only sorted ASCII suffix data. No external lookup, no
// inference from geography, and no sharing across private suffix tenants.
//
//go:embed rules.txt
var rules string

var rows = strings.Split(strings.TrimSpace(rules), "\n")

func listed(s string) bool {
	_, ok := slices.BinarySearch(rows, s)
	return ok
}

// Registered expects a canonical ASCII host. The longest matching literal
// or wildcard sets the boundary, unless the name is an explicit exception.
// For an unknown TLD the implicit single-label "*" rule applies.
func Registered(host string) (string, bool) {
	if host == "" || strings.Contains(host, "..") || host[0] == '.' || host[len(host)-1] == '.' {
		return "", false
	}
	start, prior := 0, -1
	for {
		suffix := host[start:]
		dot := strings.IndexByte(suffix, '.')
		if listed("!" + suffix) {
			return suffix, true
		}
		if dot < 0 || listed(suffix) || listed("*."+suffix[dot+1:]) {
			if prior < 0 {
				return "", false
			}
			return host[prior:], true
		}
		prior = start
		start += dot + 1
	}
}
