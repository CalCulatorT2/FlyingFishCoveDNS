package route

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"feiyu/internal/lookup"
	"feiyu/internal/ss"
)

// Optional integration test. No public DNS or public sites are dialed. Only
// the DNS data and the mapping of logical IPs to ::1 are simulated.
// The SS code, route selection, TLS, Mihomo and browser are real.
type browserDNS struct {
	a, b, c            netip.Addr
	old                *originTLSFixture
	once               sync.Once
	changed, recovered atomic.Bool
}

func (q *browserDNS) Query(ctx context.Context, u lookup.Upstream, h string, typ uint16, ecs netip.Prefix) (lookup.Result, error) {
	if typ != 28 || ecs.String() != "240e:978:90d::/48" {
		return lookup.Result{}, nil
	}
	var ip netip.Addr
	switch h {
	case "www.feiyu.test":
		ip = q.a
		if q.changed.Load() {
			ip = q.b
			q.recovered.Store(true)
		}
	case "new.fish.test":
		// The second domain is first discovered while the original 600s TTL is still valid.
		q.once.Do(func() { q.changed.Store(true); _ = q.old.server.Close() })
		ip = q.c
	default:
		return lookup.Result{}, ErrBlocked
	}
	return lookup.Result{IPs: []netip.Addr{ip}, TTL: 600 * time.Second}, nil
}
func TestChromeFullPath(t *testing.T) {
	chrome, cli, mihomo := os.Getenv("FEIYU_TEST_CHROME"), os.Getenv("FEIYU_TEST_CLI"), os.Getenv("FEIYU_TEST_MIHOMO")
	if chrome == "" || cli == "" || mihomo == "" {
		t.Skip("optional Chrome + Mihomo interop")
	}
	for _, s := range []string{chrome, cli, mihomo} {
		if !filepath.IsAbs(s) {
			t.Fatal("use absolute fixture paths")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	roots := x509.NewCertPool()
	a := openOriginTLS(t, "www.feiyu.test", "alpha", roots)
	b := openOriginTLS(t, "www.feiyu.test", "beta", roots)
	c := openOriginTLS(t, "new.fish.test", "gamma", roots)
	q := &browserDNS{a: netip.MustParseAddr("2001:470:ffff::101"), b: netip.MustParseAddr("2001:470:ffff::102"), c: netip.MustParseAddr("2001:470:ffff::103"), old: a}
	dial := localTLSDial(map[netip.Addr]*originTLSFixture{q.a: a, q.b: b, q.c: c})
	open := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	ln, reserve := open(), open()
	defer ln.Close()
	defer reserve.Close()
	dir := t.TempDir()
	call := func(args ...string) {
		cmd := exec.CommandContext(ctx, cli, args...)
		cmd.Dir = dir
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
	}
	call("init", "-server", "127.0.0.1", "-port", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), "-source", "2001:470:ffff::1")
	var conf struct {
		Password string
		Cipher   string
		Routing  Policy
	}
	cf, err := os.ReadFile(filepath.Join(dir, "server.json"))
	if err != nil || json.Unmarshal(cf, &conf) != nil || conf.Routing.Validate() != nil {
		t.Fatal("invalid fixture config")
	}
	e := newEngine(conf.Routing, q, dial)
	defer e.Close()
	e.check = func(ctx context.Context, h string, ip netip.Addr, port uint16) error {
		return verifyWithRoots(ctx, dial, h, ip, port, roots)
	}
	srv, err := ss.New(conf.Cipher, conf.Password, 32, time.Minute, func(ctx context.Context, h string, p uint16) (net.Conn, error) {
		if h != "www.feiyu.test" && h != "new.fish.test" || p != 443 {
			return nil, ErrBlocked
		}
		return e.Dial(ctx, h, p)
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	}()
	proxy := reserve.Addr().String()
	call("client", "-mixed", strconv.Itoa(reserve.Addr().(*net.TCPAddr).Port))
	yamlPath := filepath.Join(dir, "client.yaml")
	before, err := os.ReadFile(yamlPath)
	if err != nil || regexp.MustCompile(`(?im)^\s*hosts\s*:|\.test`).Match(before) {
		t.Fatal("unexpected static route")
	}
	m := exec.CommandContext(ctx, mihomo, "-d", dir, "-f", yamlPath)
	m.Dir = dir
	m.Env = []string{"HOME=" + dir, "USERPROFILE=" + dir, "TMP=" + dir, "TEMP=" + dir, "SystemRoot=" + os.Getenv("SystemRoot"), "PATH=" + os.Getenv("PATH")}
	if reserve.Close() != nil || m.Start() != nil {
		t.Fatal("isolated Mihomo startup")
	}
	defer func() { _ = m.Process.Kill(); _ = m.Wait() }()
	for start := time.Now(); ; {
		conn, err := net.DialTimeout("tcp4", proxy, time.Second/4)
		if err == nil {
			conn.Close()
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("no isolated listener")
		}
		time.Sleep(80 * time.Millisecond)
	}
	// Trust just the three one-use test keys, in this one headless browser only.
	script := `
 const {chromium}=require("playwright");
 (async()=>{
 const b=await chromium.launch({executablePath:process.env.FEIYU_TEST_CHROME,headless:true,proxy:{server:"http://"+process.argv[1]},args:[
 "--disable-background-networking","--disable-sync","--no-first-run","--no-default-browser-check","--ignore-certificate-errors-spki-list="+process.argv[2]
 ]});
 try {
 const p=await b.newPage();
 await p.route("**/*",r=>/^https:\/\/(www\.feiyu|new\.fish)\.test\/watch/.test(r.request().url())?r.continue():r.abort());
 for(const [h,n] of [["www.feiyu.test","alpha"],["new.fish.test","gamma"],["www.feiyu.test","beta"]]){
 const r=await p.goto("https://"+h+"/watch?"+n,{timeout:14000});
 const data=await p.locator("body").innerText({timeout:2000});
 if(!r||r.status()!==200||data.trim()!==n)throw Error(h+" unexpected body "+data.slice(0,20));
 console.log(h,r.status(),n);
 }
 }finally{await b.close()}
 })().catch(err=>{console.error(err.message);process.exitCode=1})`
	node := exec.CommandContext(ctx, "node", "-e", script, proxy, fmt.Sprintf("%s,%s,%s", a.pin, b.pin, c.pin))
	node.WaitDelay = 3 * time.Second
	output, err := node.CombinedOutput()
	t.Logf("%s\n%s", output, e.Stats())
	if err != nil || !q.recovered.Load() || a.dials.Load() < 3 || b.requests.Load() < 1 || c.requests.Load() < 1 {
		t.Fatalf("browser recovery not observed: %v, first dials=%d", err, a.dials.Load())
	}
	after, err := os.ReadFile(yamlPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("YAML changed")
	}
}
