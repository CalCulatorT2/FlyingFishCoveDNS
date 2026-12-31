package lookup

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Internet address questions supported by Resolver.Query.
const (
	TypeA    uint16 = 1
	TypeAAAA uint16 = 28
)

const (
	typeNS    = 2
	typeCNAME = 5
	typeOPT   = 41
	classIN   = 1
	ecsCode   = 8

	flagQR    = 1 << 15
	flagAA    = 1 << 10
	flagTC    = 1 << 9
	flagRD    = 1 << 8
	nameError = 3

	headerSize = 12
	udpSize    = 1232
	maxPacket  = 65535
)

type question struct {
	id        uint16
	host      string
	typ       uint16
	recursive bool
	hint      netip.Prefix
}

type record struct {
	name   string
	typ    uint16
	ttl    uint32
	target string
	ip     netip.Addr
}

type reply struct {
	authoritative, truncated       bool
	rcode                          uint16
	answers, authority, additional []record
}

func message(host string, typ uint16, recursive bool, hint netip.Prefix) question {
	var id [2]byte
	rand.Read(id[:])
	return question{binary.BigEndian.Uint16(id[:]), host, typ, recursive, hint.Masked()}
}

// The caller has already checked that host is a non-empty, canonical name.
func (q question) pack() []byte {
	b := make([]byte, headerSize, 320)
	binary.BigEndian.PutUint16(b, q.id)
	if q.recursive {
		binary.BigEndian.PutUint16(b[2:], flagRD)
	}
	b[5], b[11] = 1, 1 // one question and one additional OPT record
	for label := range strings.SplitSeq(q.host, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, q.typ)
	b = binary.BigEndian.AppendUint16(b, classIN)

	// RFC 6891. Root owner, advertised UDP size, zero extended RCODE,
	// EDNS version 0 and no flags. RDLENGTH includes all option headers.
	b = append(b, 0, 0, typeOPT)
	b = binary.BigEndian.AppendUint16(b, udpSize)
	b = append(b, 0, 0, 0, 0)
	if !q.hint.IsValid() {
		return append(b, 0, 0)
	}
	// RFC 7871. Only the significant whole and partial octets go on
	// the wire. The scope prefix is zero in a question.
	bits := q.hint.Bits()
	n := (bits + 7) / 8
	family := byte(2)
	if q.hint.Addr().Is4() {
		family = 1
	}
	b = append(b, 0, byte(8+n), 0, ecsCode, 0, byte(4+n), 0, family, byte(bits), 0)
	return append(b, q.hint.Addr().AsSlice()[:n]...)
}

var malformed = errors.New("malformed DNS response")

type decoder struct {
	wire []byte
	pos  int
	// Each key is a label boundary of a previously completed name. Cache
	// the expanded suffix so following a pointer is a single lookup, even
	// for pointer chains. No header, label interior, or cycle is reachable.
	suffix map[int]string
}

// limit bounds the encoded name (e.g. the end of CNAME RDATA), while a
// compressed suffix can refer to an earlier name anywhere in the packet.
func (d *decoder) name(limit int) (string, error) {
	start := d.pos
	var labels [254]byte // each label ends in '.', plus the implicit root octet
	n := 0
	var tail string
	for {
		if d.pos >= limit {
			return "", malformed
		}
		size := int(d.wire[d.pos])
		d.pos++
		if size == 0 {
			break
		}
		if size&0xc0 == 0xc0 {
			if d.pos >= limit {
				return "", malformed
			}
			ptr := (size&63)<<8 | int(d.wire[d.pos])
			d.pos++
			var ok bool
			tail, ok = d.suffix[ptr]
			if !ok || n+len(tail) > len(labels) {
				return "", malformed
			}
			break
		}
		if size > 63 || d.pos+size > limit || n+size+1 > len(labels) {
			return "", malformed
		}
		for _, c := range d.wire[d.pos : d.pos+size] {
			// A literal dot is valid in an SOA mailbox, but must never
			// turn one label into two. Mark such a label as unsuitable
			// for host matching without changing its byte length.
			if c == '.' {
				c = 0
			}
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			labels[n] = c
			n++
		}
		labels[n] = '.'
		n++
		d.pos += size
	}
	full := tail
	if n > 0 {
		n += copy(labels[n:], tail)
		full = string(labels[:n])
	}
	// A label's length octet occupies the same space as its trailing
	// dot in full. Thus every uncompressed prefix keeps its byte length.
	for i := start; i < 1<<14; {
		d.suffix[i] = full[i-start:]
		size := int(d.wire[i])
		if size == 0 || size > 63 {
			break
		}
		i += size + 1
	}
	return strings.TrimSuffix(full, "."), nil
}

func parseReply(q question, wire []byte) (*reply, error) {
	if len(wire) < headerSize || len(wire) > maxPacket {
		return nil, malformed
	}
	u16 := binary.BigEndian.Uint16
	flags := u16(wire[2:])
	// QR=1, opcode QUERY, reserved Z bit clear. AD and CD are allowed.
	if u16(wire) != q.id || flags&0xf840 != flagQR || u16(wire[4:]) != 1 {
		return nil, errors.New("unexpected DNS response")
	}
	d := decoder{wire: wire, pos: headerSize, suffix: make(map[int]string)}
	host, err := d.name(len(wire))
	if err != nil || d.pos+4 > len(wire) {
		return nil, malformed
	}
	if host != q.host || u16(wire[d.pos:]) != q.typ || u16(wire[d.pos+2:]) != classIN {
		return nil, errors.New("mismatched DNS question")
	}
	d.pos += 4
	r := &reply{authoritative: flags&flagAA != 0, truncated: flags&flagTC != 0, rcode: flags & 15}
	if r.truncated {
		// TC may leave even the first record incomplete. Only the
		// verified header and question can trigger a transport retry.
		return r, nil
	}

	seenOPT := false
	for section, out := range []*[]record{&r.answers, &r.authority, &r.additional} {
		// Do not allocate slices based on untrusted header counts.
		for range u16(wire[6+2*section:]) {
			name, err := d.name(len(wire))
			if err != nil || d.pos+10 > len(wire) {
				return nil, malformed
			}
			h := wire[d.pos : d.pos+10]
			d.pos += 10
			typ, class := u16(h), u16(h[2:])
			ttl := binary.BigEndian.Uint32(h[4:])
			end := d.pos + int(u16(h[8:]))
			if end > len(wire) {
				return nil, malformed
			}
			if typ == typeOPT {
				if section != 2 || seenOPT || name != "" || byte(ttl>>16) != 0 || !validOptions(wire[d.pos:end], q.hint) {
					return nil, malformed
				}
				r.rcode |= uint16(ttl>>24) << 4
				seenOPT = true
			} else if class == classIN {
				rr, err := d.record(name, typ, ttl, end)
				if err != nil {
					return nil, err
				}
				if rr.typ != 0 {
					*out = append(*out, rr)
				}
			}
			d.pos = end
		}
	}
	if d.pos != len(wire) {
		return nil, malformed
	}
	return r, nil
}

func (d *decoder) record(name string, typ uint16, ttl uint32, end int) (record, error) {
	// RFC 2181 section 8 limits TTL to 31 bits.
	if ttl >= 1<<31 {
		ttl = 0
	}
	rr := record{name: name, typ: typ, ttl: ttl}
	switch typ {
	case TypeA, TypeAAAA:
		addr, ok := netip.AddrFromSlice(d.wire[d.pos:end])
		if !ok || addr.Is4() != (typ == TypeA) {
			return record{}, malformed
		}
		rr.ip = addr
	case typeCNAME, typeNS:
		target, err := d.name(end)
		if err != nil || d.pos != end {
			return record{}, malformed
		}
		rr.target = target
	case 6: // SOA names may be referenced by later records.
		if _, err := d.name(end); err != nil {
			return record{}, err
		}
		if _, err := d.name(end); err != nil || d.pos+20 != end {
			return record{}, malformed
		}
		return record{}, nil
	default:
		// Other types are opaque. Skip them using their checked RDLENGTH.
		return record{}, nil
	}
	return rr, nil
}

func validOptions(b []byte, hint netip.Prefix) bool {
	seenECS := false
	for len(b) != 0 {
		if len(b) < 4 {
			return false
		}
		code := binary.BigEndian.Uint16(b)
		n := int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if n > len(b) {
			return false
		}
		// A returned client subnet must echo the query's family,
		// source prefix length and masked prefix, with a valid scope.
		if code == ecsCode {
			if seenECS || !hint.IsValid() || n != 4+(hint.Bits()+7)/8 {
				return false
			}
			seenECS = true
			family := binary.BigEndian.Uint16(b)
			addr := hint.Addr()
			if (family != 1 && family != 2) || (family == 1) != addr.Is4() ||
				int(b[2]) != hint.Bits() || int(b[3]) > addr.BitLen() {
				return false
			}
			if !bytes.Equal(addr.AsSlice()[:n-4], b[4:n]) {
				return false
			}
		}
		b = b[n:]
	}
	return true
}
