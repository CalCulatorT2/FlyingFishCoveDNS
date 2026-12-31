// Offline dependency audit. Run from the root of the source tree,
// optionally followed by paths to one or more Linux release binaries.
package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func check(ok bool, msg string) {
	if !ok {
		must(fmt.Errorf("%s", msg))
	}
}
func list(target string, args ...string) []string {
	c := exec.Command("go", append([]string{"list"}, args...)...)
	c.Env = append(os.Environ(), "GOOS="+target, "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local")
	c.Stderr = os.Stderr
	data, err := c.Output()
	must(err)
	return strings.Fields(string(data))
}
func main() {
	mods := list("linux", "-m", "all")
	check(slices.Equal(mods, []string{"feiyu"}), "unexpected dependency module")
	for _, f := range []string{"vendor", "go.sum", "go.work"} {
		_, err := os.Stat(f)
		check(os.IsNotExist(err), "unexpected "+f)
	}
	std := map[string]bool{}
	for _, target := range []string{"linux", "windows"} {
		for _, name := range list(target, "std") {
			std[name] = true
		}
	}
	count := 0
	must(filepath.WalkDir(".", func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(p) != ".go" {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, dep := range f.Imports {
			name, err := strconv.Unquote(dep.Path.Value)
			if err != nil {
				return err
			}
			check(strings.HasPrefix(name, "feiyu/internal/") || std[name] && !strings.HasPrefix(name, "vendor/"), p+" imports "+name)
		}
		count++
		return nil
	}))
	fmt.Printf("PASS: %d Go files, main module feiyu, no external project imports or vendor tree\n", count)
	internals := list("linux", "-deps", "-f", "{{if .Standard}}{{.ImportPath}}{{else}}{{if not .Module.Main}}EXTERNAL{{end}}{{end}}", ".")
	fmt.Println("Go toolchain internal packages (not direct project imports):")
	for _, name := range internals {
		check(name != "EXTERNAL", "external package in Linux build")
		if strings.HasPrefix(name, "vendor/") {
			fmt.Println(" ", name)
		}
	}
	for _, p := range os.Args[1:] {
		v, err := buildinfo.ReadFile(p)
		must(err)
		check(v.Main.Path == "feiyu" && len(v.Deps) == 0, "unexpected binary or third-party dependencies")
		var arch string
		for _, item := range v.Settings {
			if item.Key == "GOARCH" {
				arch = item.Value
			}
		}
		binary, err := elf.Open(p)
		must(err)
		for _, h := range binary.Progs {
			check(h.Type != elf.PT_INTERP && h.Type != elf.PT_DYNAMIC, "dynamic ELF dependency")
		}
		must(binary.Close())
		b, err := os.Open(p)
		must(err)
		sum := sha256.New()
		size, err := io.Copy(sum, b)
		must(err)
		must(b.Close())
		fmt.Printf("PASS: %s %s, %d bytes, static ELF, 0 external modules, sha256 %x\n", arch, v.GoVersion, size, sum.Sum(nil))
	}
}
