package main

import (
	"bytes"
	"context"
	"encoding/json"
	"feiyu/internal/route"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLifecycle(t *testing.T) {
	dir := t.TempDir()
	conf, profile := filepath.Join(dir, "server.json"), filepath.Join(dir, "client.yaml")
	runCmd := func(args ...string) error { return run(context.Background(), args) }
	args := []string{"init", "-config", conf, "-server", "192.0.2.18", "-source", "2001:470:ffff::1"}
	if e := runCmd(args...); e != nil {
		t.Fatal(e)
	}
	c, e := readConfig(conf)
	if e != nil {
		t.Fatal(e)
	}
	if c.Port != 8388 || c.Max != 128 || c.Policy.Interface != "he6" || len(c.Password) != 32 {
		t.Fatal("defaults")
	}
	if runCmd(args...) == nil {
		t.Fatal("overwrote configuration")
	}
	if e := runCmd("check", "-config", conf); e != nil {
		t.Fatal(e)
	}
	if e := runCmd("client", "-config", conf, "-out", profile); e != nil {
		t.Fatal(e)
	}
	if runCmd("client", "-config", conf, "-out", profile) == nil {
		t.Fatal("overwrote profile")
	}
	b, _ := os.ReadFile(profile)
	for _, item := range []string{"\nhosts:", "use-hosts:", "IP-CIDR", "GEOIP", "bilibili", "external-controller:", "hosts.yaml", "DIRECT"} {
		if bytes.Contains(b, []byte(item)) {
			t.Fatal("unwanted client option")
		}
	}
	for _, item := range []string{"type: ss", "udp: false", "- MATCH,FEIYU", c.Password, c.Server, "port: 8388", "mode: rule", "enhanced-mode: fake-ip"} {
		if !bytes.Contains(b, []byte(item)) {
			t.Fatal("missing client setting")
		}
	}
	if runtime.GOOS == "linux" {
		for _, f := range []string{profile, conf} {
			if st, er := os.Stat(f); er != nil || st.Mode().Perm() != 0600 {
				t.Fatal("unsafe permissions")
			}
		}
		if e := os.Chmod(conf, 0644); e != nil {
			t.Fatal(e)
		}
		if _, e := readConfig(conf); e == nil {
			t.Fatal("world readable credentials accepted")
		}
	}
}
func TestImportSS(t *testing.T) {
	dir := t.TempDir()
	old, newfile := filepath.Join(dir, "old.json"), filepath.Join(dir, "server.json")
	ss := map[string]any{"server_port": 8388, "password": "qa-only:a'quote #123456", "method": "aes-256-gcm"}
	data, _ := json.Marshal(ss)
	if e := os.WriteFile(old, data, 0600); e != nil {
		t.Fatal(e)
	}
	args := []string{"init", "-server", "192.0.2.18", "-source", "2001:470:ffff::1", "-ss-json", old, "-config", newfile}
	if e := run(context.Background(), args); e != nil {
		t.Fatal(e)
	}
	c, e := readConfig(newfile)
	if e != nil || c.Password != ss["password"] || c.Cipher != "aes-256-gcm" {
		t.Fatal("legacy SS import")
	}
	if b, _ := os.ReadFile(old); !bytes.Equal(data, b) {
		t.Fatal("legacy config modified")
	}
}
func TestInvalidProfile(t *testing.T) {
	if _, err := clientYAML("8.8.8.8", 8388, "aes-128-gcm", "bad-password\nnew: key", 7890); err == nil {
		t.Fatal("accepted newline")
	}
	bad := config{Server: "127.0.0.1", Port: 8388, Cipher: "aes-256-gcm", Password: "qa-only-1234567890", Max: 64, Idle: 45, Policy: route.Default("::1", "lo")}
	if bad.validate() == nil {
		t.Fatal("invalid source")
	}
	if e := run(context.Background(), []string{"check", "-config", "missing.json"}); e == nil {
		t.Fatal("empty config")
	}
}
