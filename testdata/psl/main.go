// Offline generation from the official public suffix rules, not Go packages.
package main

import (
	"feiyu/internal/domain"
	"fmt"
	"os"
	"slices"
	"strings"
)

func main() {
	if len(os.Args) != 3 {
		panic("input PSL data file and output path required")
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var rows []string
	for _, line := range strings.Split(string(raw), "\n") {
		name, _, _ := strings.Cut(line, "//")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		var prefix string
		if strings.HasPrefix(name, "*.") {
			prefix = "*."
		} else if strings.HasPrefix(name, "!") {
			prefix = "!"
		}
		host, err := domain.ASCII(name[len(prefix):])
		if err != nil {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		rows = append(rows, prefix+host)
	}
	if len(rows) < 9000 {
		panic("incomplete suffix list")
	}
	slices.Sort(rows)
	rows = slices.Compact(rows)
	if err := os.WriteFile(os.Args[2], []byte(strings.Join(rows, "\n")+"\n"), 0644); err != nil {
		panic(err)
	}
	fmt.Println("Suffixes:", len(rows))
}
