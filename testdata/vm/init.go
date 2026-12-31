//go:build linux && amd64

// Minimal PID 1 for a network-isolated Linux test VM. No shell or disk is needed.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func main() {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "test init requires PID 1")
		os.Exit(2)
	}
	if tty, err := os.OpenFile("/dev/console", os.O_RDWR, 0); err == nil {
		for fd := 0; fd < 3; fd++ {
			_ = syscall.Dup2(int(tty.Fd()), fd)
		}
		if tty.Fd() > 2 {
			tty.Close()
		}
	}
	ok := false
	defer func() {
		if x := recover(); x != nil {
			fmt.Printf("init failed: %v\n", x)
			ok = false
		}
		if ok {
			fmt.Println("FEIYU_LINUX_PASS")
		} else {
			fmt.Println("FEIYU_LINUX_FAIL")
		}
		_ = os.Stdout.Sync()
		time.Sleep(300 * time.Millisecond)
		_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
		_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
		for {
			time.Sleep(time.Hour)
		}
	}()
	ok = run()
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func utext(x [65]int8) string {
	b := make([]byte, 0, len(x))
	for _, n := range x {
		if n == 0 {
			break
		}
		b = append(b, byte(n))
	}
	return string(b)
}

func setupLoopback() {
	// Linux amd64 ifreq is IFNAMSIZ plus 24 bytes of union storage.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	must(err)
	defer syscall.Close(fd)
	var req [syscall.IFNAMSIZ + 24]byte
	copy(req[:], "lo")
	ctl := func(cmd uintptr) error {
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), cmd, uintptr(unsafe.Pointer(&req[0])))
		if e != 0 {
			return fmt.Errorf("loopback ioctl %#x: %w", cmd, e)
		}
		return nil
	}
	if b, e := os.ReadFile("/proc/sys/net/ipv6/conf/lo/disable_ipv6"); e == nil && strings.TrimSpace(string(b)) == "1" {
		must(os.WriteFile("/proc/sys/net/ipv6/conf/lo/disable_ipv6", []byte("0\n"), 0644))
	}
	must(ctl(syscall.SIOCGIFFLAGS))
	binary.LittleEndian.PutUint16(req[16:], binary.LittleEndian.Uint16(req[16:])|syscall.IFF_UP)
	must(ctl(syscall.SIOCSIFFLAGS))
	// Linux normally adds both 127.0.0.1/8 and ::1/128 on NETDEV_UP.
	if _, err := net.InterfaceByName("lo"); err != nil {
		panic(err)
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		var ln net.Listener
		for retry := 0; retry < 40; retry++ {
			ln, err = net.Listen("tcp", addr)
			if err == nil {
				break
			}
			if retry == 0 && addr == "127.0.0.1:0" {
				clear(req[16:])
				binary.LittleEndian.PutUint16(req[16:], syscall.AF_INET)
				copy(req[20:], []byte{127, 0, 0, 1})
				must(ctl(syscall.SIOCSIFADDR))
			}
			time.Sleep(50 * time.Millisecond)
		}
		must(err)
		ln.Close()
		udp, e := net.ListenPacket("udp", addr)
		must(e)
		udp.Close()
		fmt.Println("loopback OK tcp+udp", addr)
	}
}
func run() bool {
	var u syscall.Utsname
	must(syscall.Uname(&u))
	fmt.Printf("Feiyu local test VM: Linux %s %s\n", utext(u.Release), utext(u.Machine))
	must(syscall.Mount("proc", "/proc", "proc", 0, ""))
	must(syscall.Mount("sysfs", "/sys", "sysfs", 0, ""))
	// /dev/console, /dev/null, /dev/urandom and friends come from the initramfs.
	must(syscall.Sethostname([]byte("feiyu-lab")))
	must(os.Setenv("HOME", "/root"))
	must(os.Setenv("TMPDIR", "/tmp"))
	must(os.Setenv("TZ", "UTC"))
	must(os.Setenv("LANG", "C"))
	f, err := os.CreateTemp("/tmp", "init-")
	must(err)
	f.Close()
	must(os.Remove(f.Name()))
	rand, err := os.Open("/dev/urandom")
	must(err)
	_, err = io.ReadFull(rand, make([]byte, 8))
	must(err)
	rand.Close()
	fmt.Println("proc sysfs tmp urandom OK")
	setupLoopback()
	tests, err := os.ReadDir("/tests")
	must(err)
	_, statErr := os.Stat("/feiyu")
	if statErr != nil && !os.IsNotExist(statErr) {
		panic(statErr)
	}
	if len(tests) == 0 && statErr != nil {
		panic("no test executables")
	}
	failures := 0
	for _, t := range tests {
		test := filepath.Join("/tests", t.Name())
		fmt.Println("=== BEGIN", test)
		ctx, cancel := context.WithTimeout(context.Background(), 140*time.Second)
		c := exec.CommandContext(ctx, test, "-test.v", "-test.timeout=120s")
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		err := c.Run()
		cancel()
		if err != nil {
			failures++
			fmt.Println("=== FAIL", test, err)
		} else {
			fmt.Println("=== PASS", test)
		}
	}
	fmt.Printf("Feiyu Linux: %d test executables, %d failures\n", len(tests), failures)
	if statErr == nil {
		releaseSmoke()
	}
	return failures == 0
}

// The release test runs only inside the RAM-only, no-NIC guest. Its example
// IPv6 address exists exclusively on lo, and no external lookup is made.
func releaseSmoke() {
	if os.Getpid() != 1 {
		panic("release smoke requires guest PID 1")
	}
	interfaces, err := net.Interfaces()
	must(err)
	for _, n := range interfaces {
		if n.Flags&net.FlagUp != 0 && n.Flags&net.FlagLoopback == 0 {
			panic("release smoke requires offline guest")
		}
	}
	lo, err := net.InterfaceByName("lo")
	must(err)
	if lo.Flags&net.FlagLoopback == 0 {
		panic("guest lo is not loopback")
	}
	const v6 = "2001:470:ffff::1"
	in6ifreq := struct {
		Addr   [16]byte
		Prefix uint32
		Index  int32
	}{
		Addr: netip.MustParseAddr(v6).As16(), Prefix: 128, Index: int32(lo.Index),
	}
	sock, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	must(err)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(sock), syscall.SIOCSIFADDR, uintptr(unsafe.Pointer(&in6ifreq)))
	syscall.Close(sock)
	if errno != 0 && errno != syscall.EEXIST {
		panic(fmt.Errorf("assign isolated IPv6 fixture: %w", errno))
	}
	v6check, err := net.Listen("tcp6", "["+v6+"]:0")
	must(err)
	must(v6check.Close())
	dir, err := os.MkdirTemp("/tmp", "feiyu-release-")
	must(err)
	defer os.RemoveAll(dir)
	config := filepath.Join(dir, "server.json")
	yaml := filepath.Join(dir, "client.yaml")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	address := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	must(ln.Close())
	fmt.Println("=== BEGIN /feiyu Linux ELF offline smoke")
	run := func(args ...string) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "/feiyu", args...)
		c.Dir = dir
		c.Stderr = os.Stderr
		out, err := c.Output()
		if err != nil {
			panic(fmt.Errorf("/feiyu %s: %w", args[0], err))
		}
		fmt.Println("=== PASS /feiyu", args[0])
		return out
	}
	ver := run("version")
	if !bytes.Contains(ver, []byte("linux amd64")) {
		panic("wrong release platform")
	}
	fmt.Println(strings.TrimSpace(string(ver)))
	run("init", "-config", config, "-server", "127.0.0.1", "-interface", "lo", "-source", v6, "-port", strconv.Itoa(port))
	run("check", "-config", config)
	run("client", "-config", config, "-out", yaml)
	for _, path := range []string{config, yaml} {
		st, e := os.Stat(path)
		must(e)
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			panic("release smoke: unsafe file permissions")
		}
	}
	raw, err := os.ReadFile(config)
	must(err)
	var setting struct {
		Password string `json:"password"`
	}
	must(json.Unmarshal(raw, &setting))
	body, err := os.ReadFile(yaml)
	must(err)
	if len(setting.Password) < 12 || !bytes.Contains(body, []byte(setting.Password)) ||
		!bytes.Contains(body, []byte("127.0.0.1")) || !bytes.Contains(body, []byte("port: "+strconv.Itoa(port))) ||
		!bytes.Contains(body, []byte("MATCH,FEIYU")) {
		panic("release client YAML mismatch")
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "hosts:") {
			panic("unexpected hosts mapping")
		}
	}
	fmt.Println("=== PASS /feiyu generated 0600 config and matching YAML without hosts")
	sites := openGuestSites(dir, config, v6)
	srvCtx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	srv := exec.CommandContext(srvCtx, "/feiyu", "serve", "-config", config)
	srv.Dir = dir
	srv.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 61281, Gid: 61281}}
	srv.Env = append(os.Environ(), "SSL_CERT_FILE="+sites.certPath)
	srv.Stdout = os.Stdout
	srv.Stderr = os.Stderr
	must(srv.Start())
	done := make(chan error, 1)
	go func() { done <- srv.Wait() }()
	ready := false
	for i := 0; i < 250; i++ {
		select {
		case e := <-done:
			panic(fmt.Sprintf("release exited before readiness: %v", e))
		default:
		}
		conn, e := net.DialTimeout("tcp4", address, 200*time.Millisecond)
		if e == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !ready {
		cancel()
		<-done
		panic("release never opened the loopback listener")
	}
	sites.test(address, setting.Password)
	must(srv.Process.Signal(syscall.SIGTERM))
	if e := <-done; e != nil {
		panic(fmt.Errorf("release shutdown: %w", e))
	}
	reopened, err := net.Listen("tcp4", address)
	must(err)
	must(reopened.Close())
	fmt.Println("=== PASS /feiyu serve loopback TCP ready, SIGTERM exited 0, port released")
}
