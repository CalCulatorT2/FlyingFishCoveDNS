package ss

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
)

// The TCP stream starts with an address in the SOCKS5 wire format.
// See https://shadowsocks.org/doc/what-is-shadowsocks.html#addressing
const (
	ipv4   = 1
	domain = 3
	ipv6   = 4
)

func validDomain(name string) bool {
	return len(name) > 0 && len(name) <= 255 && strings.IndexFunc(name, func(c rune) bool {
		return c <= 32 || c == 127
	}) < 0
}

// Leave name normalization, DNS and access policy to the caller's dialer.
func readTarget(r io.Reader) (string, uint16, error) {
	var buf [255 + 2]byte
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return "", 0, err
	}
	kind := buf[0]
	var size int
	switch kind {
	case ipv4:
		size = 4
	case ipv6:
		size = 16
	case domain:
		if _, err := io.ReadFull(r, buf[:1]); err != nil {
			return "", 0, err
		}
		size = int(buf[0])
	default:
		return "", 0, errors.New("ss: unsupported address type")
	}
	if _, err := io.ReadFull(r, buf[:size+2]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(buf[size:])
	if port == 0 {
		return "", 0, errors.New("ss: invalid port")
	}
	if kind == domain {
		host := string(buf[:size])
		if !validDomain(host) {
			return "", 0, errors.New("ss: invalid host")
		}
		return host, port, nil
	}
	ip, ok := netip.AddrFromSlice(buf[:size])
	if !ok {
		return "", 0, errors.New("ss: invalid address")
	}
	return ip.Unmap().String(), port, nil
}
