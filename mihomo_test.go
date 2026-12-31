package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"feiyu/internal/ss"
)

// TestMihomoLoopback is opt-in: use a separate executable copy, work directory,
// and loopback-only proxy. No installed client settings or real nodes are used.
// The route tests cover DNS rotation separately. Here the SS dial callback is
// the fixture boundary, so both the proxy and the browser see one stable name.
func TestMihomoLoopback(t *testing.T) {
	if os.Getenv("FEIYU_TEST_MIHOMO") == "" {
		t.Skip("set FEIYU_TEST_MIHOMO to run external interop")
	}
	for _, method := range []string{"aes-128-gcm", "aes-256-gcm"} {
		t.Run(method, func(t *testing.T) { runMihomoInterop(t, method) })
	}
}
func runMihomoInterop(t *testing.T, cipher string) {
	exe := os.Getenv("FEIYU_TEST_MIHOMO")
	if exe == "" {
		t.Skip("set FEIYU_TEST_MIHOMO to an isolated Mihomo binary for loopback interop")
	}
	if !filepath.IsAbs(exe) {
		t.Fatal("FEIYU_TEST_MIHOMO must be an absolute path")
	}
	const host = "feiyu-lab.test"
	const target = host + ":443"
	cert, roots := mihomoLabCert(t, host)
	origins := []string{}
	for _, body := range []string{"origin-one", "origin-two"} {
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != host || r.TLS == nil || r.TLS.ServerName != host || r.URL.Path != "/probe" {
				http.Error(w, "Host, TLS SNI or path mismatch", http.StatusBadRequest)
				return
			}
			io.WriteString(w, body)
		}))
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		ts.StartTLS()
		defer ts.Close()
		origins = append(origins, ts.Listener.Addr().String())
	}
	var which atomic.Int32
	received := make(chan string, 16)
	password := make([]byte, 20)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	secret := hex.EncodeToString(password)
	// The real Mihomo binary runs as a separate client for each method.
	srv, err := ss.New(cipher, secret, 8, 10*time.Second, func(ctx context.Context, h string, p uint16) (net.Conn, error) {
		dest := fmt.Sprintf("%s:%d", h, p)
		select {
		case received <- dest:
		default:
			return nil, fmt.Errorf("too many dials")
		}
		if dest != target {
			return nil, fmt.Errorf("unexpected target %s", dest)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", origins[which.Load()])
	})
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		ln, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		return ln
	}
	ln := listen()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Serve(ctx, ln) }()
	defer func() {
		cancel()
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(4 * time.Second):
			t.Error("SS listener did not shut down")
		}
	}()

	reserve := listen()
	defer reserve.Close()
	mixed := reserve.Addr().(*net.TCPAddr)
	original, err := clientYAML("127.0.0.1", ln.Addr().(*net.TCPAddr).Port, cipher, secret, mixed.Port)
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile("(?im)^\\s*['\"]?hosts['\"]?\\s*:").Match(original) || bytes.Contains(original, []byte(host)) {
		t.Fatal("profile unexpectedly pins hosts or the test domain")
	}
	dir := t.TempDir()
	profile := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(profile, original, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-d", dir, "-f", profile)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "USERPROFILE=" + dir, "LOCALAPPDATA=" + dir, "APPDATA=" + dir, "TMP=" + dir, "TEMP=" + dir, "TMPDIR=" + dir}
	for _, key := range []string{"SystemRoot", "WINDIR", "PATH"} {
		if v := os.Getenv(key); v != "" {
			cmd.Env = append(cmd.Env, key+"="+v)
		}
	}
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	cmd.WaitDelay = 2 * time.Second
	if err := reserve.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var endErr error
	go func() { endErr = cmd.Wait(); close(done) }()
	defer func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
		}
		<-done
		if t.Failed() {
			t.Logf("isolated Mihomo output: %.2000s", strings.ReplaceAll(logs.String(), secret, "[redacted]"))
		}
	}()
	readyBy := time.Now().Add(14 * time.Second)
	for {
		select {
		case <-done:
			t.Fatalf("Mihomo exited during startup: %v", endErr)
		default:
		}
		c, e := net.DialTimeout("tcp4", mixed.String(), 100*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(readyBy) {
			t.Fatal("Mihomo did not open its loopback proxy")
		}
		time.Sleep(80 * time.Millisecond)
	}
	for i, want := range []string{"origin-one", "origin-two"} {
		which.Store(int32(i))
		mh := &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: mixed.String()}),
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, req *http.Request, res *http.Response) error {
				if req.Method != "CONNECT" || req.Host != target || res.StatusCode != http.StatusOK {
					return fmt.Errorf("CONNECT %q: %s", req.Host, res.Status)
				}
				return nil
			},
		}
		client := &http.Client{Transport: mh, Timeout: 9 * time.Second}
		response, err := client.Get("https://" + host + "/probe")
		if err != nil {
			t.Fatalf("origin %d: %v", i+1, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 300))
		response.Body.Close()
		mh.CloseIdleConnections()
		if readErr != nil || string(data) != want || response.StatusCode != 200 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatalf("origin %d: HTTP %s, body %q, read error %v", i+1, response.Status, data, readErr)
		}
		select {
		case dest := <-received:
			if dest != target {
				t.Fatalf("server received %s, want %s", dest, target)
			}
			t.Logf("CONNECT -> SS %s -> verified HTTPS %s, status %d", dest, want, response.StatusCode)
		default:
			t.Fatal("browser request did not reach the SS server as a domain")
		}
	}
	final, err := os.ReadFile(profile)
	if err != nil || !bytes.Equal(original, final) {
		t.Fatalf("client profile changed during test: %v", err)
	}
}

func mihomoLabCert(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{host}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, roots
}
