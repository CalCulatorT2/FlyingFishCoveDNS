package route

import (
	"context"
	"feiyu/internal/lookup"
	"net/netip"
	"strings"
	"time"
)

type question struct {
	up  lookup.Upstream
	ecs netip.Prefix
	typ uint16
}
type answer struct {
	question
	data     lookup.Result
	err      error
	received time.Time
}
type checked struct {
	c   candidate
	err error
}

func (e *Engine) ask(ctx context.Context, k key, q question, delay time.Duration, out chan<- answer) {
	if delay > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
	select {
	case e.dnsSlots <- struct{}{}:
	case <-ctx.Done():
		return
	}
	e.queries.Add(1)
	result, err := e.query.Query(ctx, q.up, k.host, q.typ, q.ecs)
	<-e.dnsSlots
	select {
	case out <- answer{q, result, err, e.now()}:
	case <-ctx.Done():
	}
}
func (e *Engine) probe(ctx context.Context, k key, c candidate, out chan<- checked) {
	select {
	case e.probeSlots <- struct{}{}:
	case <-ctx.Done():
		return
	}
	e.probes.Add(1)
	verifyCtx, cancel := context.WithTimeout(ctx, 2800*time.Millisecond)
	err := e.check(verifyCtx, k.host, c.ip, k.port)
	cancel()
	<-e.probeSlots
	select {
	case out <- checked{c, err}:
	case <-ctx.Done():
	}
}

// find is a single event loop per in-flight key. A slow A lookup cannot prevent
// ordinary AAAA lookups, saved hints, or configured prefixes from making progress.
func (e *Engine) find(parent context.Context, k key) (candidate, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	answers := make(chan answer, 8)
	results := make(chan checked, 4)
	learned, borrow := e.learned(k)
	jobs := map[question]bool{}
	active, checking := 0, 0
	enqueue := func(q question, delay time.Duration) {
		if jobs[q] || len(jobs) >= 52 || q.ecs.IsValid() && !q.up.ECS {
			return
		}
		jobs[q] = true
		active++
		go e.ask(ctx, k, q, delay, answers)
	}
	var presets []netip.Prefix
	for _, s := range e.policy.ECS {
		p, _ := netip.ParsePrefix(s)
		presets = append(presets, p)
	}
	sampling := 0
	for i, up := range e.policy.Upstreams {
		initial := time.Duration(i) * 90 * time.Millisecond
		enqueue(question{up, netip.Prefix{}, lookup.TypeAAAA}, initial)
		if !up.ECS {
			continue
		}
		for _, p := range learned {
			enqueue(question{up, p, lookup.TypeAAAA}, initial)
		}
		for j, p := range presets {
			enqueue(question{up, p, lookup.TypeAAAA}, initial+time.Duration(240+j*230)*time.Millisecond)
		}
		if e.policy.Sample && sampling < 2 && !strings.HasPrefix(up.Address, "authority") {
			enqueue(question{up, netip.Prefix{}, lookup.TypeA}, initial+520*time.Millisecond)
			sampling++
		}
	}
	if sampling == 0 && e.policy.Sample {
		for _, u := range e.policy.Upstreams {
			if u.ECS {
				enqueue(question{u, netip.Prefix{}, lookup.TypeA}, 520*time.Millisecond)
				break
			}
		}
	}
	unique := map[netip.Addr]bool{}
	samples := map[netip.Prefix]bool{}
	pending := []candidate{}
	// Keep a per-answer slice of candidates in play. A slow route from one CDN
	// shouldn't suppress a later, healthier answer from another resolver.
	add := func(c candidate) {
		if len(unique) >= 36 && !c.borrowed || unique[c.ip] || !e.eligible(k, c.ip) {
			return
		}
		unique[c.ip] = true
		if c.borrowed {
			pending = append([]candidate{c}, pending...)
		} else {
			pending = append(pending, c)
		}
	}
	var zero candidate
	var reuseC <-chan time.Time
	if len(borrow) > 0 {
		reuseC = time.After(750 * time.Millisecond)
	}
	for {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		if active == 0 && checking == 0 && len(pending) == 0 && len(borrow) > 0 {
			for _, c := range borrow {
				add(c)
			}
			borrow = nil
			reuseC = nil
		}
		for checking < 4 && len(pending) > 0 {
			c := pending[0]
			pending = pending[1:]
			if !c.until.IsZero() && !e.now().Before(c.until) {
				continue
			}
			checking++
			go e.probe(ctx, k, c, results)
		}
		if checking == 0 && active == 0 && len(pending) == 0 {
			return zero, ErrUnavailable
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-reuseC:
			// A failed AAAA should not strand related addresses behind a
			// slow resolver or a full candidate list. Probe with the new SNI.
			for _, c := range borrow {
				add(c)
			}
			borrow = nil
			reuseC = nil
		case a := <-answers:
			active--
			if e.trace != nil {
				hint := "off"
				if a.ecs.IsValid() {
					hint = a.ecs.String()
				}
				qtype := "AAAA"
				if a.typ == lookup.TypeA {
					qtype = "A sample"
				}
				if a.err != nil {
					e.tracef("DNS %s %s ECS=%s error=%v", a.up.Address, qtype, hint, a.err)
				} else {
					e.tracef("DNS %s %s ECS=%s chain=%s ttl=%s candidates=%v", a.up.Address, qtype, hint, strings.Join(a.data.Chain, " -> "), a.data.TTL.Round(time.Millisecond), a.data.IPs)
				}
			}
			if a.err != nil {
				continue
			}
			if a.typ == lookup.TypeA {
				for _, ip := range a.data.IPs {
					if !ip.Is4() || !lookup.PublicTarget(ip) || len(samples) >= 4 {
						continue
					}
					p := netip.PrefixFrom(ip, 24).Masked()
					if samples[p] {
						continue
					}
					samples[p] = true
					for _, up := range e.policy.Upstreams {
						enqueue(question{up, p, lookup.TypeAAAA}, time.Duration(len(samples)-1)*130*time.Millisecond)
					}
				}
				continue
			}
			var until time.Time
			if a.data.TTL > 0 {
				until = a.received.Add(min(a.data.TTL, time.Duration(e.policy.MaxTTL)*time.Second))
			}
			via := a.up.Address
			if a.ecs.IsValid() {
				via += " ECS " + a.ecs.String()
			}
			prior := len(pending)
			for _, ip := range a.data.IPs {
				add(candidate{ip, until, a.ecs, via, false})
				if len(pending)-prior >= 24 {
					break
				}
			}
			if prior > 0 && len(pending) > prior {
				item := pending[prior]
				copy(pending[1:prior+1], pending[:prior])
				pending[0] = item
			}
		case v := <-results:
			checking--
			if v.err != nil {
				e.tracef("probe %s via %s failed: %v", v.c.ip, v.c.origin, v.err)
			}
			if v.err == nil {
				// Very short CDN TTLs can expire during TLS. This result
				// was fresh when probed. Use it just once, never cache it.
				if !v.c.until.IsZero() && !e.now().Before(v.c.until) {
					v.c.until = time.Time{}
				}
				return v.c, nil
			}
			if v.err == ErrEgress {
				return zero, v.err
			}
		}
	}
}
