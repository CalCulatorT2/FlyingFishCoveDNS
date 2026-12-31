// Package lookup resolves website addresses exclusively through configured DNS
// transports. It never delegates endpoint, CNAME or NS lookups to the OS.
package lookup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

type Upstream struct {
	Address string `json:"address"`
	ECS     bool   `json:"ecs"`
}

type Resolver struct {
	Source    string
	Interface string
	Timeout   time.Duration
}

type Result struct {
	IPs   []netip.Addr
	TTL   time.Duration
	Chain []string
}

var ErrNXDOMAIN = errors.New("DNS name does not exist")

const (
	maxAliases = 12
	maxLookups = 48
	maxAnswers = 64
)

type query struct {
	source   netip.Addr
	up       endpoint
	hint     netip.Prefix
	budget   int
	zones    map[string][]netip.Addr
	busy     map[string]bool
	exchange func(context.Context, endpoint, question, netip.Addr) ([]byte, error)
}

func (r *Resolver) Query(ctx context.Context, up Upstream, host string, qtype uint16, ecs netip.Prefix) (Result, error) {
	// A globally routable local address is also an unsafe NS destination.
	// Take one snapshot per lookup, reused across nested referrals.
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	assigned, err := net.InterfaceAddrs()
	if err != nil {
		return Result{}, errors.New("cannot inspect DNS source interfaces")
	}
	self := make(map[netip.Addr]bool, len(assigned))
	for _, a := range assigned {
		if p, e := netip.ParsePrefix(a.String()); e == nil {
			self[p.Addr().Unmap()] = true
		}
	}
	return r.run(ctx, up, host, qtype, ecs, func(c context.Context, ep endpoint, m question, src netip.Addr) ([]byte, error) {
		if self[ep.ip.Unmap()] {
			return nil, errors.New("DNS self referral denied")
		}
		return exchange(c, ep, m, src, r.Interface)
	})
}

func (r *Resolver) run(ctx context.Context, up Upstream, host string, qtype uint16, ecs netip.Prefix,
	send func(context.Context, endpoint, question, netip.Addr) ([]byte, error)) (Result, error) {
	var none Result
	endpoint, err := parseUpstream(up)
	if err != nil {
		return none, err
	}
	host = canonical(host)
	if !validName(host) || (qtype != TypeA && qtype != TypeAAAA) {
		return none, errors.New("invalid DNS question")
	}
	q := &query{up: endpoint, budget: maxLookups, zones: make(map[string][]netip.Addr), busy: make(map[string]bool), exchange: send}
	if r.Source != "" {
		q.source, err = netip.ParseAddr(r.Source)
		if err != nil || q.source.Zone() != "" || q.source.IsUnspecified() || q.source.IsMulticast() || q.source.Is4In6() {
			return none, errors.New("invalid DNS source address")
		}
	}
	if up.ECS && ecs.IsValid() {
		if ecs.Addr().Is4In6() {
			return none, errors.New("invalid ECS family")
		}
		q.hint = ecs.Masked()
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return q.resolve(ctx, host, qtype, true, 0)
}

func canonical(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func validName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func (q *query) ask(ctx context.Context, ep endpoint, m question) (*reply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q.budget <= 0 {
		return nil, errors.New("DNS request budget exceeded")
	}
	q.budget--
	if ep.ip.IsValid() && !compatible(q.source, ep.ip) {
		return nil, errors.New("incompatible DNS endpoint or source family")
	}
	raw, err := q.exchange(ctx, ep, m, q.source)
	if err != nil {
		return nil, err
	}
	reply, err := parseReply(m, raw)
	if err != nil {
		return nil, err
	}
	if reply.truncated {
		if ep.proto != "udp" {
			return nil, errors.New("truncated DNS answer")
		}
		ep.proto = "tcp"
		return q.ask(ctx, ep, m)
	}
	if reply.rcode != 0 && reply.rcode != nameError {
		return nil, fmt.Errorf("DNS response code %d", reply.rcode)
	}
	return reply, nil
}

// Preserve the conservative minimum lifetime across all links, including zero.
// For iterative resolution, do not trust out-of-zone data bundled with a CNAME.
func (q *query) resolve(ctx context.Context, host string, typ uint16, withHint bool, level int) (Result, error) {
	var result Result
	var deadline time.Time
	seen := make(map[string]bool)
	var response *reply
	var zone string
	var received time.Time
	for {
		if seen[host] || len(seen) > maxAliases {
			return Result{}, errors.New("CNAME loop or depth exceeded")
		}
		if response == nil {
			var err error
			hint := netip.Prefix{}
			if withHint {
				hint = q.hint
			}
			if q.up.proto == "authority" || q.up.proto == "authority+tcp" {
				response, zone, err = q.iterate(ctx, host, typ, hint, level)
			} else {
				response, err = q.ask(ctx, q.up, message(host, typ, true, hint))
			}
			if err != nil {
				return result, err
			}
			if response.rcode == nameError {
				return result, ErrNXDOMAIN
			}
			received = time.Now()
		}
		seen[host] = true
		result.Chain = append(result.Chain, host)
		var alias string
		hasAddress := false
		for _, rr := range response.answers {
			if rr.name != host || (rr.typ != typ && rr.typ != typeCNAME) {
				continue
			}
			expiry := received.Add(time.Duration(rr.ttl) * time.Second)
			if deadline.IsZero() || expiry.Before(deadline) {
				deadline = expiry
			}
			if rr.typ == typeCNAME {
				target := rr.target
				if !validName(target) || alias != "" && alias != target {
					return Result{}, errors.New("invalid CNAME")
				}
				alias = target
			} else {
				hasAddress = true
				if public(rr.ip) {
					result.IPs = appendUnique(result.IPs, rr.ip)
				}
			}
		}
		if alias == "" {
			if len(result.IPs) > 0 {
				// Preserve a literal TTL of zero, even across aliases.
				result.TTL = max(time.Duration(0), deadline.Sub(received))
			}
			return result, nil
		}
		if hasAddress {
			return Result{}, errors.New("conflicting DNS records")
		}
		host = alias
		bundled := false
		if inZone(zone, host) {
			for _, rr := range response.answers {
				if rr.name == host && (rr.typ == typ || rr.typ == typeCNAME) {
					bundled = true
					break
				}
			}
		}
		if !bundled {
			response = nil
		}
	}
}

func appendUnique(out []netip.Addr, ip netip.Addr) []netip.Addr {
	if len(out) >= maxAnswers {
		return out
	}
	for _, p := range out {
		if p == ip {
			return out
		}
	}
	return append(out, ip)
}
