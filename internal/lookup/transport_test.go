package lookup

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDoH(t *testing.T) {
	ep, err := parseUpstream(Upstream{Address: "https://1.1.1.1"})
	if err != nil || ep.url != "https://1.1.1.1/dns-query" {
		t.Fatal(ep, err)
	}
	const media = "application/dns-message"
	q := message("www.example", TypeAAAA, true, netip.Prefix{})
	for _, tc := range []struct {
		status int
		typ    string
		size   int
		ok     bool
	}{
		{200, media, 0, true},
		{200, media + "; custom=value", 0, true},
		{302, media, 0, false},
		{500, media, 0, false},
		{200, "text/html", 0, false},
		{200, media + "; invalid", 0, false},
		{200, media, maxPacket + 1, false},
	} {
		calls := 0
		got, err := doh(t.Context(), ep, q, roundTrip(func(req *http.Request) (*http.Response, error) {
			calls++
			defer req.Body.Close()
			if req.Method != "POST" || req.Header.Get("Content-Type") != media || req.Header.Get("Accept") != media {
				t.Fatal(req)
			}
			raw, err := io.ReadAll(req.Body)
			if err != nil || !bytes.Equal(raw, q.pack()) {
				t.Fatal("DoH wire question")
			}
			body := testReply{}.pack(q)
			if tc.size != 0 {
				body = make([]byte, tc.size)
			}
			return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.typ}, "Location": {"https://127.0.0.1"}}, Body: io.NopCloser(bytes.NewReader(body))}, nil
		}))
		if calls != 1 || (err == nil) != tc.ok {
			t.Fatal(tc, calls, err)
		}
		if tc.ok {
			if _, err := parseReply(q, got); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Exercise TLS and ALPN with a test-only local certificate. The real
// transport keeps its default trust store and never follows a redirect.
func TestDoHTLS(t *testing.T) {
	for _, major := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP%d", major), func(t *testing.T) {
			q := message("www.example", TypeA, true, hint)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, err := io.ReadAll(r.Body)
				if err != nil || r.ProtoMajor != major || r.URL.Path != "/dns-query" || !bytes.Equal(data, q.pack()) {
					t.Errorf("unexpected TLS request %s %s %v", r.Proto, r.URL.Path, err)
				}
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(testReply{answers: []record{address(q.host, 10, "1.1.1.1")}}.pack(q))
			}))
			server.EnableHTTP2 = major == 2
			server.StartTLS()
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			tr := httpsTransport(ctx, &net.Dialer{}, server.Listener.Addr().String())
			defer tr.CloseIdleConnections()
			if tr.Proxy != nil || !tr.DisableKeepAlives || !tr.DisableCompression {
				t.Fatal("unexpected DoH transport policy")
			}
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			tr.TLSClientConfig = &tls.Config{RootCAs: roots}
			raw, err := doh(ctx, endpoint{url: server.URL + "/dns-query"}, q, tr)
			if err != nil {
				t.Fatal(err)
			}
			r, err := parseReply(q, raw)
			if err != nil || len(r.answers) != 1 {
				t.Fatal(r, err)
			}
		})
	}
}

// Only this fixture bypasses public endpoint validation. Both transports
// use a real, source-bound loopback socket and an ephemeral local port.
func TestLoopback(t *testing.T) {
	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			host := netip.MustParseAddr("127.0.0.1")
			q := message("www.example", TypeA, true, netip.Prefix{})
			want := address(q.host, 5, "8.8.8.8")
			body := testReply{answers: []record{want}}.pack(q)
			ep := endpoint{ip: host, proto: proto}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			until, _ := ctx.Deadline()
			done := make(chan error, 1)
			if proto == "tcp" {
				listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: host.AsSlice()})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				listener.SetDeadline(until)
				ep.port = uint16(listener.Addr().(*net.TCPAddr).Port)
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						done <- err
						return
					}
					defer conn.Close()
					conn.SetDeadline(until)
					request := make([]byte, 2+len(q.pack()))
					if _, err := io.ReadFull(conn, request); err != nil {
						done <- err
						return
					}
					if int(binary.BigEndian.Uint16(request)) != len(request)-2 || !bytes.Equal(request[2:], q.pack()) {
						done <- errors.New("invalid query frame")
						return
					}
					// Write one byte at a time so the prefix and payload
					// need not arrive in a single Read.
					frame := binary.BigEndian.AppendUint16(nil, uint16(len(body)))
					frame = append(frame, body...)
					for i := range frame {
						if _, err := conn.Write(frame[i : i+1]); err != nil {
							done <- err
							return
						}
					}
					done <- nil
				}()
			} else {
				conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(until)
				ep.port = uint16(conn.LocalAddr().(*net.UDPAddr).Port)
				go func() {
					buf := make([]byte, 2048)
					n, src, err := conn.ReadFrom(buf)
					if err != nil {
						done <- err
						return
					}
					if !bytes.Equal(buf[:n], q.pack()) {
						done <- errors.New("wrong UDP question")
						return
					}
					other := bytes.Clone(body)
					other[0] ^= 1
					if _, err := conn.WriteTo(other, src); err != nil {
						done <- err
						return
					}
					_, err = conn.WriteTo(body, src)
					done <- err
				}()
			}
			raw, err := exchange(ctx, ep, q, host, "")
			if serverErr := <-done; serverErr != nil {
				t.Fatal(serverErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			r, err := parseReply(q, raw)
			if err != nil || len(r.answers) != 1 || r.answers[0] != want {
				t.Fatal(r, err)
			}
		})
	}
}

func TestExchangeCancel(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	host := netip.MustParseAddr("127.0.0.1")
	ep := endpoint{ip: host, port: uint16(conn.LocalAddr().(*net.UDPAddr).Port), proto: "udp"}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	until, _ := ctx.Deadline()
	conn.SetDeadline(until)
	done := make(chan error, 1)
	go func() {
		_, err := exchange(ctx, ep, sampleQuestion, host, "")
		done <- err
	}()
	if _, _, err := conn.ReadFrom(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestTruncated(t *testing.T) {
	for _, proto := range []string{"udp", "tcp", "https"} {
		for _, wrongID := range []bool{false, true} {
			calls := 0
			q := query{budget: 3, exchange: func(_ context.Context, ep endpoint, m question, _ netip.Addr) ([]byte, error) {
				calls++
				if calls > 1 && ep.proto != "tcp" {
					t.Fatal("wrong retry", ep)
				}
				msg := testReply{flags: flagTC}.pack(m)
				msg[7] = 1 // the advertised answer is incomplete
				if wrongID {
					msg[0] ^= 1
				}
				return append(msg, 0xc0), nil
			}}
			_, err := q.ask(t.Context(), endpoint{proto: proto, ip: rootHints[0]}, sampleQuestion)
			want := 1
			if proto == "udp" && !wrongID {
				want = 2
			}
			if err == nil || calls != want {
				t.Fatal(proto, calls, err)
			}
		}
	}
}
