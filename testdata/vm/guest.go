//go:build linux && amd64

// Additional end-to-end fixture, only inside the no-NIC, RAM-only test VM.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"feiyu/internal/ss"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

// Linux IPv6 per-socket freebind (only the isolated fixture, never the daemon).
const guestIPv6FreeBind = 78
const labDNS = "2001:470:ffff:1::53"
const labA = "2001:470:ffff:1::11"
const labB = "2001:470:ffff:1::12"
const labC = "2001:470:ffff:1::13"

// Local route for synthetic origins, without adding them to any NIC.
func guestRoute() {
	if os.Getpid() != 1 {
		panic("guest only")
	}
	l, err := net.Interfaces()
	must(err)
	if len(l) != 1 || l[0].Name != "lo" {
		panic("guest must be isolated")
	}
	sock, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	must(err)
	defer syscall.Close(sock)
	h := make([]byte, 56)
	b := binary.LittleEndian
	b.PutUint32(h, 56)
	b.PutUint16(h[4:], syscall.RTM_NEWROUTE)
	b.PutUint16(h[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE|syscall.NLM_F_EXCL|syscall.NLM_F_ACK)
	b.PutUint32(h[8:], 1)
	h[16], h[17], h[20], h[21], h[22], h[23] = syscall.AF_INET6, 64, syscall.RT_TABLE_LOCAL, syscall.RTPROT_STATIC, syscall.RT_SCOPE_HOST, syscall.RTN_LOCAL
	b.PutUint16(h[28:], 20)
	b.PutUint16(h[30:], syscall.RTA_DST)
	copy(h[32:], net.ParseIP("2001:470:ffff:1::").To16())
	b.PutUint16(h[48:], 8)
	b.PutUint16(h[50:], syscall.RTA_OIF)
	b.PutUint32(h[52:], uint32(l[0].Index))
	must(syscall.Sendto(sock, h, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}))
	msg := make([]byte, 1024)
	n, _, err := syscall.Recvfrom(sock, msg, 0)
	must(err)
	if n < 20 || b.Uint32(msg[16:]) != 0 {
		panic(fmt.Sprintf("unexpected RTM response: %x", msg[:n]))
	}
}

type guestSites struct {
	roots    *x509.CertPool
	old      net.Listener
	retired  atomic.Bool
	hits     atomic.Int32
	certPath string
}

func openGuestSites(dir, config, src string) *guestSites {
	guestRoute()
	lc := &net.ListenConfig{Control: func(netw, address string, raw syscall.RawConn) error {
		var e error
		if err := raw.Control(func(fd uintptr) { e = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, guestIPv6FreeBind, 1) }); err != nil {
			return err
		}
		return e
	}}
	g := &guestSites{roots: x509.NewCertPool(), certPath: filepath.Join(dir, "ca.pem")}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(11), DNSNames: []string{"www.feiyu.test", "new.fish.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	must(err)
	cert, err := x509.ParseCertificate(der)
	must(err)
	g.roots.AddCert(cert)
	must(os.WriteFile(g.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644))
	for i, ip := range []string{labA, labB, labC} {
		ln, err := lc.Listen(context.Background(), "tcp6", net.JoinHostPort(ip, "443"))
		must(err)
		if i == 0 {
			g.old = ln
		}
		tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		go http.Serve(tlsLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			remote, _, _ := net.SplitHostPort(r.RemoteAddr)
			host := "www.feiyu.test"
			if i == 2 {
				host = "new.fish.test"
			}
			if r.Host != host || r.TLS == nil || r.TLS.ServerName != host || remote != src {
				panic("origin source / Host / SNI")
			}
			w.Header().Set("Connection", "close")
			fmt.Fprint(w, ip)
		}))
	}
	pc, err := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort(labDNS, "53"))
	must(err)
	go serveFixtureDNS(pc, g, src)
	data, err := os.ReadFile(config)
	must(err)
	var conf map[string]any
	must(json.Unmarshal(data, &conf))
	conf["routing"].(map[string]any)["upstreams"] = []any{map[string]any{"address": "udp://[" + labDNS + "]:53", "ecs": true}}
	raw, err := json.Marshal(conf)
	must(err)
	must(os.WriteFile(config, raw, 0600))
	must(os.Chown(dir, 61281, 61281))
	must(os.Chown(config, 61281, 61281))
	return g
}
func (g *guestSites) test(addr, secret string) {
	get := func(host, want string) {
		c, e := net.DialTimeout("tcp4", addr, 2*time.Second)
		must(e)
		defer c.Close()
		c.SetDeadline(time.Now().Add(18 * time.Second))
		stream, e := ss.Client(c, "aes-128-gcm", secret, host, 443)
		must(e)
		conn := tls.Client(stream, &tls.Config{RootCAs: g.roots, ServerName: host})
		must(conn.Handshake())
		req, e := http.NewRequest("GET", "https://"+host+"/watch", nil)
		must(e)
		req.Close = true
		must(req.Write(conn))
		res, e := http.ReadResponse(bufio.NewReader(conn), req)
		must(e)
		body, e := io.ReadAll(res.Body)
		must(e)
		res.Body.Close()
		if res.StatusCode != 200 || string(body) != want {
			panic("guest HTTP result mismatch")
		}
		fmt.Println("=== PASS /feiyu SS -> DNS ECS + CNAME -> IPv6 TLS", host, res.StatusCode, want)
	}
	get("www.feiyu.test", labA)
	get("new.fish.test", labC)
	g.retired.Store(true)
	must(g.old.Close())
	get("www.feiyu.test", labB)
	if g.hits.Load() != 3 {
		panic("unexpected valid ECS answers")
	}
}

// Two fixed questions, independently encoded expected ECS data and compressed
// CNAME answers. The fixture does not use the production DNS encoder/decoder.
func serveFixtureDNS(pc net.PacketConn, sites *guestSites, src string) {
	var buf [4096]byte
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 14, 0, 8, 0, 10, 0, 2, 48, 0, 0x24, 0x0e, 0x09, 0x78, 0x09, 0x0d}
	for {
		n, peer, err := pc.ReadFrom(buf[:])
		must(err)
		if peer.(*net.UDPAddr).AddrPort().Addr() != netip.MustParseAddr(src) {
			panic("unexpected DNS source")
		}
		q := buf[:n]
		if n < 12 || binary.BigEndian.Uint16(q[4:]) != 1 {
			panic("invalid question")
		}
		end := bytes.IndexByte(q[12:], 0) + 12
		if end < 12 || end+5 > n {
			panic("question length")
		}
		name := string(q[12 : end+1])
		dest := labA
		if sites.retired.Load() {
			dest = labB
		}
		switch name {
		case "\x03www\x05feiyu\x04test\x00":
		case "\x03new\x04fish\x04test\x00":
			dest = labC
		default:
			panic("unexpected DNS host")
		}
		ans := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end+5]...)
		if bytes.Equal(q[end+1:end+5], []byte{0, 28, 0, 1}) && bytes.Equal(q[end+5:], opt) {
			ans[7] = 2
			alias := len(ans) + 12
			ans = append(ans, 0xc0, 12, 0, 5, 0, 1, 0, 0, 2, 88, 0, 6, 3, 'c', 'd', 'n', 0xc0, 12)
			ans = append(ans, 0xc0, byte(alias), 0, 28, 0, 1, 0, 0, 2, 88, 0, 16)
			ans = append(ans, netip.MustParseAddr(dest).AsSlice()...)
			sites.hits.Add(1)
		}
		_, err = pc.WriteTo(ans, peer)
		must(err)
	}
}
