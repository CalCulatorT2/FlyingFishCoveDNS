// Package route implements outbound policy and validated address selection.
package route

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"feiyu/internal/domain"
	"feiyu/internal/lookup"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var ErrBlocked = errors.New("destination or port denied")
var ErrUnavailable = errors.New("no usable public IPv6 within budget")
var ErrConnect = errors.New("IPv6 connection failed")
var ErrEgress = errors.New("configured source not present on the egress interface")

type Policy struct {
	Source    string            `json:"source_ipv6"`
	Interface string            `json:"interface"`
	DNSPath   string            `json:"dns_path"`
	Upstreams []lookup.Upstream `json:"upstreams"`
	ECS       []string          `json:"ecs_presets"`
	Sample    bool              `json:"sample_ipv4"`
	Reuse     bool              `json:"reuse_verified_ip"`
	Groups    [][]string        `json:"related_sites"`
	BudgetMS  int               `json:"budget_ms"`
	MaxTTL    int               `json:"max_ttl_seconds"`
}

func Default(source, device string) Policy {
	return Policy{Source: source, Interface: device, DNSPath: "same", BudgetMS: 9500, MaxTTL: 600, Sample: true, Reuse: true,
		Upstreams: []lookup.Upstream{
			{Address: "udp://[2400:3200::1]:53", ECS: true},
			{Address: "https://[2606:4700:4700::1111]/dns-query"},
			{Address: "udp://[2001:4860:4860::8888]:53", ECS: true},
			{Address: "authority", ECS: true}},
		ECS: []string{"240e:978:90d::/48", "223.5.5.0/24"}}
}

// Apply the same public destination exclusions to both paths.
func Public6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && lookup.PublicTarget(ip)
}
func Host(raw string) (string, error) {
	s, err := domain.ASCII(raw)
	if err != nil {
		return "", ErrBlocked
	}
	dot := strings.LastIndexByte(s, '.')
	if dot < 1 {
		return "", ErrBlocked
	}
	suffix := s[dot+1:]
	switch suffix {
	case "local", "internal", "localhost", "onion", "arpa", "invalid", "lan":
		return "", ErrBlocked
	}
	if strings.Trim(suffix, "0123456789") == "" {
		return "", ErrBlocked
	}
	return s, nil
}
func (p Policy) Validate() error {
	if !Public6(parseIP(p.Source)) {
		return errors.New("source_ipv6 must be a public IPv6 address")
	}
	if len(p.Interface) > 15 || strings.ContainsAny(p.Interface, " /\\\t\n\x00") {
		return errors.New("invalid interface")
	}
	if p.DNSPath != "same" && p.DNSPath != "system_network" {
		return errors.New("dns_path must be same or system_network")
	}
	if len(p.Upstreams) < 1 || len(p.Upstreams) > 6 || len(p.ECS) > 6 || p.BudgetMS < 1000 || p.BudgetMS > 20000 || p.MaxTTL < 1 || p.MaxTTL > 3600 {
		return errors.New("check upstreams, ECS preset count, budget_ms or max_ttl_seconds")
	}
	seen := map[string]bool{}
	for _, u := range p.Upstreams {
		if err := lookup.Validate(u); err != nil {
			return err
		}
		if seen[u.Address] {
			return errors.New("duplicate DNS source")
		}
		seen[u.Address] = true
		if p.DNSPath == "same" && u.Address != "authority" && u.Address != "authority+tcp" && !strings.Contains(u.Address, "[") {
			return errors.New("same-path DNS requires IPv6 upstreams")
		}
	}
	for _, v := range p.ECS {
		pr, e := netip.ParsePrefix(v)
		if e != nil || pr != pr.Masked() || pr.Addr().Is4In6() || pr.Bits() < 1 || !lookup.PublicTarget(pr.Addr()) {
			return errors.New("ECS must be a public network in CIDR notation")
		}
	}
	for _, group := range p.Groups {
		for _, site := range group {
			h, e := Host(site)
			reg, ok := domain.Registered(h)
			if e != nil || h != site || !ok || reg != site {
				return fmt.Errorf("related_sites must contain lower-case registrable domains")
			}
		}
	}
	return nil
}
func parseIP(s string) netip.Addr { ip, _ := netip.ParseAddr(s); return ip }
func localIPs(dev string) (map[netip.Addr]bool, error) {
	self := map[netip.Addr]bool{}
	var list []net.Addr
	var err error
	if dev != "" {
		iface, e := net.InterfaceByName(dev)
		if e != nil || iface.Flags&net.FlagUp == 0 {
			return nil, ErrEgress
		}
		list, err = iface.Addrs()
	} else {
		list, err = net.InterfaceAddrs()
	}
	if err != nil {
		return nil, ErrEgress
	}
	for _, a := range list {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			self[p.Addr().Unmap()] = true
		}
	}
	return self, nil
}
func (p Policy) CheckSource() error {
	ips, err := localIPs(p.Interface)
	if err != nil || !ips[parseIP(p.Source)] {
		return ErrEgress
	}
	return nil
}
func (p Policy) dial(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
	if !Public6(ip) {
		return nil, ErrBlocked
	}
	if err := p.CheckSource(); err != nil {
		return nil, err
	}
	self, err := localIPs("")
	if err != nil || self[ip] {
		return nil, ErrBlocked
	}
	src := parseIP(p.Source)
	d := &net.Dialer{Timeout: 2800 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.IP(src.AsSlice())}}
	if err := bindDevice(d, p.Interface); err != nil {
		return nil, ErrEgress
	}
	c, err := d.DialContext(ctx, "tcp6", netip.AddrPortFrom(ip, port).String())
	if err != nil {
		return nil, ErrConnect
	}
	if c.LocalAddr().(*net.TCPAddr).AddrPort().Addr() != src {
		c.Close()
		return nil, ErrEgress
	}
	return c, nil
}
func verify(ctx context.Context, dial DialFunc, h string, ip netip.Addr, port uint16) error {
	return verifyWithRoots(ctx, dial, h, ip, port, nil)
}
func verifyWithRoots(ctx context.Context, dial DialFunc, h string, ip netip.Addr, port uint16, roots *x509.CertPool) error {
	c, e := dial(ctx, ip, port)
	if e != nil {
		return e
	}
	defer c.Close()
	if port == 80 {
		return nil
	}
	t := tls.Client(c, &tls.Config{RootCAs: roots, ServerName: h, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}})
	if err := t.HandshakeContext(ctx); err != nil {
		return errors.New("TLS name or handshake failed")
	}
	return nil
}
