package lookup

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// Numeric root hints (A, F, D, I). No recursive resolver is consulted in
// authority mode, even when NS addresses or alias targets need extra lookups.
var rootHints = []netip.Addr{
	netip.MustParseAddr("198.41.0.4"), netip.MustParseAddr("2001:503:ba3e::2:30"),
	netip.MustParseAddr("192.5.5.241"), netip.MustParseAddr("2001:500:2f::f"),
	netip.MustParseAddr("199.7.91.13"), netip.MustParseAddr("2001:500:2d::d"),
	netip.MustParseAddr("192.36.148.17"), netip.MustParseAddr("2001:7fe::53"),
}

func inZone(zone, host string) bool {
	return zone == "" || host == zone || strings.HasSuffix(host, "."+zone)
}

func (q *query) iterate(ctx context.Context, host string, typ uint16, hint netip.Prefix, level int) (*reply, string, error) {
	var zone string
	proto := "udp"
	if q.up.proto == "authority+tcp" {
		proto = "tcp"
	}
	servers := rootHints
	// Delegations are reused only inside one bounded query.
	for z, ips := range q.zones {
		if len(z) > len(zone) && inZone(z, host) {
			zone, servers = z, ips
		}
	}
	for hop := 0; hop < 14; hop++ {
		var next string
		var ips []netip.Addr
		last := errors.New("no usable authoritative DNS server")
		tried := 0
		for _, ip := range servers {
			if !compatible(q.source, ip) {
				continue
			}
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			if q.budget <= 0 || tried >= 4 {
				break
			}
			tried++
			h := netip.Prefix{}
			if strings.Contains(zone, ".") {
				h = hint
			} // Never send ECS to root or TLD servers.
			one, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
			resp, err := q.ask(one, endpoint{proto: proto, ip: ip, port: 53}, message(host, typ, false, h))
			cancel()
			if err != nil {
				last = err
				continue
			}
			if resp.authoritative {
				return resp, zone, nil
			}
			if resp.rcode != 0 {
				continue
			}
			next, ips = q.delegation(ctx, resp, host, zone, level)
			if len(ips) > 0 {
				break
			}
		}
		if len(ips) == 0 {
			return nil, "", last
		}
		q.zones[next] = ips
		zone, servers = next, ips
	}
	return nil, "", errors.New("too many DNS referrals")
}

func (q *query) delegation(ctx context.Context, resp *reply, host, parent string, level int) (string, []netip.Addr) {
	zone := ""
	names := make([]string, 0, 10)
	for _, rr := range resp.authority {
		if rr.typ != typeNS {
			continue
		}
		z, name := rr.name, rr.target
		if !validName(z) || !validName(name) || z == parent || !inZone(parent, z) || !inZone(z, host) || len(z) < len(zone) {
			continue
		}
		if z != zone {
			zone = z
			names = names[:0]
		}
		if len(names) < 16 {
			names = append(names, name)
		}
	}
	if zone == "" {
		return "", nil
	}
	var ips []netip.Addr
	// Ignore all unrelated and out-of-bailiwick additional records.
	for _, name := range names {
		if !inZone(zone, name) {
			continue
		}
		for _, rr := range resp.additional {
			if rr.name != name {
				continue
			}
			ip := rr.ip
			if compatible(q.source, ip) {
				ips = appendUnique(ips, ip)
			}
		}
	}
	if len(ips) > 0 {
		return zone, ips
	}
	if level >= 4 {
		return "", nil
	}
	for i, name := range names {
		if i >= 4 || ctx.Err() != nil || q.budget <= 0 {
			break
		}
		if q.busy[name] || inZone(zone, name) {
			continue
		}
		q.busy[name] = true
		for _, typ := range []uint16{TypeA, TypeAAAA} {
			if q.source.IsValid() && (typ == TypeA) != q.source.Is4() {
				continue
			}
			a, err := q.resolve(ctx, name, typ, false, level+1)
			if err == nil {
				for _, ip := range a.IPs {
					if compatible(q.source, ip) {
						ips = appendUnique(ips, ip)
					}
				}
				if len(ips) > 0 {
					break
				}
			}
		}
		delete(q.busy, name)
		if len(ips) > 0 {
			return zone, ips
		}
	}
	return "", nil
}
