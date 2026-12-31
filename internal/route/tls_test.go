package route

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"feiyu/internal/lookup"
)

const originTLSName = "origin-tls.example.org"

// Every fixture owns a short-lived CA and leaf certificate. Nothing is
// installed into the OS trust store or persisted to the filesystem.
func makeOriginTLSCert(t *testing.T, host string, roots *x509.CertPool) tls.Certificate {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	start := time.Now().Add(-time.Hour)
	caKey, leafKey := key(), key()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: start.Add(2 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	cert, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(parent)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: start, NotAfter: start.Add(2 * time.Hour),
		DNSNames: []string{host}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}
}

type originTLSFixture struct {
	addr, pin       string
	server          *http.Server
	dials, requests atomic.Int32
}

func openOriginTLS(t *testing.T, host, body string, roots *x509.CertPool) *originTLSFixture {
	t.Helper()
	cert := makeOriginTLSCert(t, host, roots)
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	f := &originTLSFixture{addr: listener.Addr().String(), pin: base64.StdEncoding.EncodeToString(spki[:])}
	f.server = &http.Server{
		ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.requests.Add(1)
			if r.Host != host || r.TLS == nil || r.TLS.ServerName != host || r.Method != http.MethodGet || r.URL.Path != "/watch" {
				http.Error(w, "unexpected Host, TLS SNI or HTTP request", 400)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Connection", "close")
			_, _ = io.WriteString(w, body)
		}),
	}
	ready := make(chan struct{})
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"},
	})
	go func() { defer close(ready); _ = f.server.Serve(tlsListener) }()
	t.Cleanup(func() { _ = f.server.Close(); <-ready })
	return f
}

// DNS answers are logical addresses, never dialed. The sole network transport
// used by this test maps the two addresses to loopback IPv6 fixtures.
func localTLSDial(origins map[netip.Addr]*originTLSFixture) DialFunc {
	return func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
		f := origins[ip]
		if f == nil || port != 443 {
			return nil, ErrBlocked
		}
		f.dials.Add(1)
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp6", f.addr)
	}
}

func TestOriginTLSVerification(t *testing.T) {
	roots := x509.NewCertPool()
	f := openOriginTLS(t, originTLSName, "ok", roots)
	ip := netip.MustParseAddr("2001:470:abcd::1")
	dial := localTLSDial(map[netip.Addr]*originTLSFixture{ip: f})
	for _, tc := range []struct {
		label, host string
		pool        *x509.CertPool
		accept      bool
	}{
		{"trusted matching name", originTLSName, roots, true},
		{"trusted wrong name", "other.example.org", roots, false},
		{"untrusted matching name", originTLSName, x509.NewCertPool(), false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := verifyWithRoots(ctx, dial, tc.host, ip, 443, tc.pool)
			if (err == nil) != tc.accept {
				t.Fatalf("unexpected TLS result: %v", err)
			}
		})
	}
	if f.dials.Load() != 3 || f.requests.Load() != 0 {
		t.Fatal("TLS probes must not send an HTTP request")
	}
}

type originTLSDNS struct {
	answer atomic.Value
	hits   atomic.Int32
}

func (d *originTLSDNS) Query(_ context.Context, _ lookup.Upstream, h string, typ uint16, _ netip.Prefix) (lookup.Result, error) {
	if h != originTLSName || typ != 28 {
		return lookup.Result{}, errors.New("unexpected DNS request")
	}
	d.hits.Add(1)
	return lookup.Result{IPs: []netip.Addr{d.answer.Load().(netip.Addr)}, TTL: 10 * time.Minute}, nil
}

func TestOriginTLSAutomaticAddressChange(t *testing.T) {
	roots := x509.NewCertPool()
	a := openOriginTLS(t, originTLSName, "first", roots)
	b := openOriginTLS(t, originTLSName, "second", roots)
	ipA := netip.MustParseAddr("2001:470:abcd::1")
	ipB := netip.MustParseAddr("2001:470:abcd::2")
	d := localTLSDial(map[netip.Addr]*originTLSFixture{ipA: a, ipB: b})
	q := &originTLSDNS{}
	q.answer.Store(ipA)
	p := Default("2001:470:abcd::100", "")
	p.Upstreams = []lookup.Upstream{{Address: "udp://[2606:4700:4700::1111]:53"}}
	p.Sample = false
	p.ECS = nil
	engine := newEngine(p, q, d)
	defer engine.Close()
	engine.check = func(ctx context.Context, h string, ip netip.Addr, port uint16) error {
		return verifyWithRoots(ctx, d, h, ip, port, roots)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != originTLSName+":443" {
				return nil, ErrBlocked
			}
			return engine.Dial(ctx, originTLSName, 443)
		},
	}}
	defer client.CloseIdleConnections()
	get := func(want string) {
		t.Helper()
		r, err := client.Get("https://" + originTLSName + "/watch")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		if err != nil || r.StatusCode != 200 || string(body) != want {
			t.Fatalf("HTTPS %d, body %q, err %v", r.StatusCode, body, err)
		}
	}
	get("first")
	if a.dials.Load() != 2 || a.requests.Load() != 1 || q.hits.Load() != 1 {
		t.Fatal("preflight and browser must use separate streams")
	}
	get("first")
	if a.dials.Load() != 3 || q.hits.Load() != 1 {
		t.Fatal("cache hit repeated the discovery probe")
	}
	// Retire the live address while its long TTL is still valid. The next GET
	// must re-resolve, verify a new candidate, then create a fresh TLS stream.
	q.answer.Store(ipB)
	if err := a.server.Close(); err != nil {
		t.Fatal(err)
	}
	get("second")
	if q.hits.Load() != 2 || a.dials.Load() != 4 || a.requests.Load() != 2 || b.dials.Load() != 2 || b.requests.Load() != 1 {
		t.Fatalf("unexpected retry: lookups=%d dial=(%d,%d) requests=(%d,%d)", q.hits.Load(), a.dials.Load(), b.dials.Load(), a.requests.Load(), b.requests.Load())
	}
}
