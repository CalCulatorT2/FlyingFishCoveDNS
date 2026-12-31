package ss

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadTarget(t *testing.T) {
	for _, host := range []string{"API.Example.test", "10.0.0.1", "2001:db8::10", "::ffff:127.0.0.1"} {
		addr, err := encodeTarget(host, 8443)
		if err != nil {
			t.Fatal(err)
		}
		got, p, err := readTarget(bytes.NewReader(addr))
		if err != nil || p != 8443 || got != strings.TrimPrefix(host, "::ffff:") {
			t.Fatalf("target %q %d %v", got, p, err)
		}
	}
	for _, addr := range [][]byte{{}, {5}, {3, 0, 1, 1}, {3, 1, 0, 1, 1}, {3, 3, 'a', ' ', 'b', 1, 1}, {3, 7, 'x'}, {1, 1, 2, 3, 4, 0, 0}} {
		if _, _, err := readTarget(bytes.NewReader(addr)); err == nil {
			t.Fatalf("accepted malformed %v", addr)
		}
	}
}

func TestConfiguration(t *testing.T) {
	dial := func(context.Context, string, uint16) (net.Conn, error) { return nil, errors.New("unused") }
	for _, method := range []string{"dummy", "", "chacha20-ietf-poly1305", "aes-128-cfb"} {
		if _, err := New(method, "test-only", 8, time.Minute, dial); err == nil {
			t.Fatalf("accepted %q", method)
		}
	}
	if _, err := New("aes-128-gcm", "", 1, time.Minute, dial); err == nil {
		t.Fatal("empty password")
	}
	if _, err := New("aes-128-gcm", "test-only", 0, time.Minute, dial); err == nil {
		t.Fatal("unbounded service")
	}
	if _, err := New("aes-128-gcm", "test-only", 1, time.Minute, nil); err == nil {
		t.Fatal("missing dialer")
	}
}

func TestConcurrentReplayProtection(t *testing.T) {
	var gate replayWindow
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if gate.accept(salt{9, 21, 7}) {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d duplicate admissions", ok.Load())
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}
func connect(t *testing.T, address string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}
func start(t *testing.T, server *Server) (string, context.CancelFunc) {
	t.Helper()
	ln := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("shutdown blocked")
		}
	})
	return ln.Addr().String(), cancel
}
func mustClose(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	n, err := c.Read(b[:])
	if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected closed connection, got %d %v", n, err)
	}
}

func TestBoundedHandshakeAndShutdown(t *testing.T) {
	server, err := New("aes-128-gcm", "test-only", 1, 400*time.Millisecond, func(context.Context, string, uint16) (net.Conn, error) {
		t.Error("unauthenticated input reached dialer")
		return nil, errors.New("rejected")
	})
	if err != nil {
		t.Fatal(err)
	}
	address, stop := start(t, server)
	first := connect(t, address)
	first.Write([]byte{1, 2})
	second := connect(t, address)
	mustClose(t, second)
	mustClose(t, first)
	last := connect(t, address)
	stop()
	mustClose(t, last)
}

type recordConn struct {
	net.Conn
	wire bytes.Buffer
}

func (c *recordConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.wire.Write(p[:n])
	return n, err
}

// Exercise two independent peers over TCP on the loopback interface.
func testClientProcess(t *testing.T) {
	addr := os.Getenv("FEIYU_SS_LISTENER")
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatal("non-loopback address")
	}
	method := os.Getenv("FEIYU_SS_METHOD")
	header, err := encodeTarget("News.Example.test", 443)
	if err != nil {
		t.Fatal(err)
	}
	wrong := connect(t, addr)
	if _, err = Client(wrong, method, "different-test-password", "News.Example.test", 443); err != nil {
		t.Fatal(err)
	}
	mustClose(t, wrong)

	key, err := masterKey(method, "test-only")
	if err != nil {
		t.Fatal(err)
	}
	raw := connect(t, addr)
	wire := &recordConn{Conn: raw}
	secure := newStream(wire, key, new(replayWindow))
	// Exercise multiple nonce carries and both upload and download chunking.
	payload := bytes.Repeat([]byte("feiyu local test "), 1<<18)
	// Fragment the address and put part of the body in the same SS record.
	if _, err = secure.Write(header[:3]); err != nil {
		t.Fatal(err)
	}
	if _, err = secure.Write(append(header[3:], payload...)); err != nil {
		t.Fatal(err)
	}
	if err = raw.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(secure)
	if err != nil || !bytes.Equal(got, append([]byte("reply:"), payload...)) {
		t.Fatalf("reply length %d: %v", len(got), err)
	}
	replay := connect(t, addr)
	replay.Write(wire.wire.Bytes())
	mustClose(t, replay)
}

func TestInterop(t *testing.T) {
	if os.Getenv("FEIYU_SS_CLIENT") == "local-test" {
		testClientProcess(t)
		return
	}
	for _, method := range []string{"aes-128-gcm", "aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			target := listen(t)
			done := make(chan error, 1)
			go func() {
				c, err := target.Accept()
				if err != nil {
					done <- err
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(6 * time.Second))
				data, err := io.ReadAll(c)
				if err == nil {
					_, err = c.Write(append([]byte("reply:"), data...))
				}
				done <- err
			}()
			var calls atomic.Int32
			srv, err := New(method, "test-only", 8, 5*time.Second, func(ctx context.Context, h string, p uint16) (net.Conn, error) {
				if h != "News.Example.test" || p != 443 || calls.Add(1) != 1 {
					t.Error("unexpected destination or repeated request")
					return nil, errors.New("rejected")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp4", target.Addr().String())
			})
			if err != nil {
				t.Fatal(err)
			}
			address, stop := start(t, srv)
			defer stop()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInterop$")
			cmd.Env = append(os.Environ(), "FEIYU_SS_CLIENT=local-test", "FEIYU_SS_METHOD="+method, "FEIYU_SS_LISTENER="+address)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("client: %v %s", err, out)
			}
			if calls.Load() != 1 {
				t.Fatalf("dial count %d", calls.Load())
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRelayIdle(t *testing.T) {
	client, a := net.Pipe()
	server, b := net.Pipe()
	defer client.Close()
	defer server.Close()
	defer a.Close()
	defer b.Close()
	done := make(chan struct{})
	go func() { defer close(done); relay(a, a, b, 100*time.Millisecond) }()
	mustClose(t, client)
	mustClose(t, server)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle tunnel not released")
	}
}
