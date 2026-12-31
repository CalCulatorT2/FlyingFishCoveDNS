package lookup

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type endpoint struct {
	proto string
	ip    netip.Addr
	port  uint16
	url   string
}

func Validate(up Upstream) error { _, err := parseUpstream(up); return err }

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("2620:4f:8000::/48"),
}

func PublicTarget(ip netip.Addr) bool { return public(ip) }
func public(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && (ip.As16()[0]&0xe0) != 0x20 {
		return false
	}
	for _, r := range reserved {
		if r.Contains(ip) {
			return false
		}
	}
	return true
}
func compatible(src, dst netip.Addr) bool {
	return public(dst) && dst != src && (!src.IsValid() || src.Is4() == dst.Is4())
}

func parseUpstream(up Upstream) (endpoint, error) {
	s := up.Address
	if s == "authority" || s == "authority+tcp" {
		return endpoint{proto: s}, nil
	}
	bad := errors.New("DNS upstream must be authority, authority+tcp, or a public IP literal with udp, tcp or https scheme")
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return endpoint{}, bad
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !public(ip) || (ip.Is6() && !strings.HasPrefix(u.Host, "[")) {
		return endpoint{}, bad
	}
	ep := endpoint{proto: u.Scheme, ip: ip, port: 53}
	switch ep.proto {
	case "udp", "tcp":
		if u.Path != "" {
			return endpoint{}, bad
		}
	case "https":
		if u.Path == "" || u.Path == "/" {
			u.Path = "/dns-query"
		}
		ep.port = 443
		ep.url = u.String()
	default:
		return endpoint{}, bad
	}
	if u.Port() != "" {
		p, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || p == 0 {
			return endpoint{}, bad
		}
		ep.port = uint16(p)
	}
	return ep, nil
}

// Only a numeric, already policy-checked endpoint is dialed. A response header,
// HTTP redirect, OS proxy variable or CNAME cannot redirect a DoH connection.
func exchange(ctx context.Context, ep endpoint, m question, source netip.Addr, device string) ([]byte, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	if device != "" {
		if err := bindDevice(d, device); err != nil {
			return nil, err
		}
	}
	if source.IsValid() {
		if ep.proto == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: source.AsSlice()}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: source.AsSlice()}
		}
	}
	addr := netip.AddrPortFrom(ep.ip, ep.port).String()
	if ep.proto == "https" {
		return doh(ctx, ep, m, httpsTransport(ctx, d, addr))
	}
	conn, err := d.DialContext(ctx, ep.proto, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	until, ok := ctx.Deadline()
	if !ok {
		until = time.Now().Add(3 * time.Second)
	}
	if err := conn.SetDeadline(until); err != nil {
		return nil, err
	}
	data, err := transact(conn, ep.proto, m)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return data, err
}

func transact(conn net.Conn, proto string, q question) ([]byte, error) {
	data := q.pack()
	if proto == "tcp" {
		// A single frame per connection, with a two-octet length prefix.
		data = append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	}
	n, err := conn.Write(data)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, io.ErrShortWrite
	}
	if proto == "tcp" {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, err := io.ReadFull(conn, buf)
		return buf, err
	}
	// The UDP socket is connected to one upstream. Ignore unrelated
	// transaction IDs until its read deadline or context cancellation.
	buf := make([]byte, udpSize+1)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && binary.BigEndian.Uint16(buf) == q.id {
			if n > udpSize {
				return nil, errors.New("oversized UDP DNS response")
			}
			return buf[:n], nil
		}
	}
}
