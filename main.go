// Feiyu DNS, Linux edition. One authenticated Shadowsocks listener with
// per-destination server-side resolution. It never changes host networking.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"feiyu/internal/route"
	"feiyu/internal/ss"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const version = "0.2.0"
const usage = `飞鱼湾 DNS · Linux 0.2.0   (Shadowsocks TCP / HE IPv6)
  feiyu init   -config server.json -server <入口IPv4> -source <出口IPv6> -interface he6 [-port 8388] [-ss-json 旧SS配置]
  feiyu check  -config server.json                 校验配置，不发出请求
  feiyu client -config server.json -out client.yaml [-mixed 7890]
  feiyu serve  -config server.json                 前台运行
  feiyu probe  -config server.json -host example.org [-details]
  feiyu version
init 与 client 均不覆盖已有文件。client 导出的 YAML 含密码，请勿公开。`

type config struct {
	Server   string       `json:"server_ipv4"`
	Port     int          `json:"port"`
	Cipher   string       `json:"cipher"`
	Password string       `json:"password"`
	Max      int          `json:"max_clients"`
	Idle     int          `json:"idle_seconds"`
	Policy   route.Policy `json:"routing"`
}

func (c config) validate() error {
	if _, err := clientYAML(c.Server, c.Port, c.Cipher, c.Password, 7890); err != nil {
		return err
	}
	if c.Max < 1 || c.Max > 2048 || c.Idle < 15 || c.Idle > 3600 {
		return errors.New("invalid max_clients or idle_seconds")
	}
	return c.Policy.Validate()
}
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
func readFile(path string, strict bool) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil, errors.New("expected regular JSON file up to 64 KiB")
	}
	if strict && runtime.GOOS == "linux" && info.Mode().Perm()&0037 != 0 {
		return nil, errors.New("insecure permissions, use 0600 or 0640")
	}
	return io.ReadAll(io.LimitReader(f, 65537))
}
func readConfig(path string) (config, error) {
	var c config
	b, err := readFile(path, true)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return config{}, errors.New("invalid configuration JSON or unknown field")
	}
	return c, c.validate()
}
func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Println("Feiyu DNS", version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	command := args[0]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("config", "server.json", "")
	if command == "init" {
		ip := fs.String("server", "", "")
		port := fs.Int("port", 8388, "")
		source := fs.String("source", "", "")
		iface := fs.String("interface", "he6", "")
		legacy := fs.String("ss-json", "", "")
		cipher := fs.String("cipher", "aes-128-gcm", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return errors.New(usage)
		}
		entropy := make([]byte, 24)
		if _, e := rand.Read(entropy); e != nil {
			return e
		}
		c := config{Server: *ip, Port: *port, Cipher: *cipher, Password: base64.RawURLEncoding.EncodeToString(entropy), Max: 128, Idle: 180, Policy: route.Default(*source, *iface)}
		if *legacy != "" {
			b, err := readFile(*legacy, false)
			if err != nil {
				return err
			}
			var old struct {
				Method   string `json:"method"`
				Password string `json:"password"`
				Port     int    `json:"server_port"`
				Plugin   string `json:"plugin"`
			}
			if json.Unmarshal(b, &old) != nil || old.Method == "" || old.Password == "" || old.Plugin != "" || old.Port != 0 && old.Port != *port {
				return errors.New("expected single SS JSON, no plugin and same port")
			}
			c.Cipher = strings.ToLower(old.Method)
			c.Password = old.Password
		}
		if e := c.validate(); e != nil {
			return e
		}
		b, e := json.MarshalIndent(c, "", "  ")
		if e != nil {
			return e
		}
		return writeNew(*file, append(b, '\n'))
	}
	var details bool
	var out, host string
	var mixed int
	switch command {
	case "client":
		fs.StringVar(&out, "out", "client.yaml", "")
		fs.IntVar(&mixed, "mixed", 7890, "")
	case "probe":
		fs.StringVar(&host, "host", "", "")
		fs.BoolVar(&details, "details", false, "")
	case "serve", "check":
	default:
		return errors.New(usage)
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return errors.New(usage)
	}
	c, err := readConfig(*file)
	if err != nil {
		return err
	}
	switch command {
	case "check":
		fmt.Println("OK: configuration only, TCP 80/443 -> IPv6")
		return nil
	case "client":
		data, e := clientYAML(c.Server, c.Port, c.Cipher, c.Password, mixed)
		if e != nil {
			return e
		}
		return writeNew(out, data)
	}
	if runtime.GOOS != "linux" {
		return errors.New("serve/probe require Linux")
	}
	if err = c.Policy.CheckSource(); err != nil {
		return err
	}
	router, err := route.New(c.Policy)
	if err != nil {
		return err
	}
	defer router.Close()
	if command == "probe" {
		if details {
			router.EnableTrace(log.New(os.Stderr, "", 0))
		}
		h, err := route.Host(host)
		if err != nil {
			return err
		}
		con, path, err := router.Connect(ctx, h, 443)
		if err != nil {
			return err
		}
		defer con.Close()
		fmt.Printf("TLS verified for %s via %s; TCP %v -> %v\n", h, path, con.LocalAddr(), con.RemoteAddr())
		return nil
	}
	s, err := ss.New(c.Cipher, c.Password, c.Max, time.Duration(c.Idle)*time.Second, router.Dial)
	if err != nil {
		return err
	}
	addr := netip.AddrPortFrom(netip.MustParseAddr(c.Server), uint16(c.Port))
	ln, err := net.Listen("tcp4", addr.String())
	if err != nil {
		return err
	}
	log.Printf("Feiyu %s ready, port=%d, TCP 80/443, IPv6 only", version, c.Port)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		tick := time.NewTicker(5 * time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				log.Print(router.Stats())
			}
		}
	}()
	return s.Serve(ctx, ln)
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
