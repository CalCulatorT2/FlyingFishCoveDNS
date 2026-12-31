package ss

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

// Client is a test peer for offline interoperability checks. The caller owns
// raw and its deadlines. On success the target has already been sent. This
// helper has a single connection's salt history and is not used by the server.
func Client(raw net.Conn, method, password, host string, port uint16) (net.Conn, error) {
	if raw == nil {
		return nil, errors.New("ss: missing connection")
	}
	key, err := masterKey(method, password)
	if err != nil {
		return nil, err
	}
	addr, err := encodeTarget(host, port)
	if err != nil {
		return nil, err
	}
	c := newStream(raw, key, new(replayWindow))
	if _, err = c.Write(addr); err != nil {
		return nil, err
	}
	return c, nil
}

func encodeTarget(host string, port uint16) ([]byte, error) {
	if port == 0 {
		return nil, errors.New("ss: invalid port")
	}
	var addr []byte
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return nil, errors.New("ss: scoped IP address")
		}
		kind := byte(ipv6)
		if ip.Is4() {
			kind = ipv4
		}
		addr = append([]byte{kind}, ip.AsSlice()...)
	} else {
		if !validDomain(host) {
			return nil, errors.New("ss: invalid host")
		}
		addr = append([]byte{domain, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(addr, port), nil
}
