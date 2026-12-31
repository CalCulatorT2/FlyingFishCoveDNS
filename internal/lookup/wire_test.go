package lookup

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

// Small uncompressed fixtures for exercising the resolver through parseReply.
// Separate byte-for-byte vectors below cover compression and EDNS.
type testReply struct {
	flags                          uint16
	answers, authority, additional []record
}

func address(name string, ttl uint32, ip string) record {
	r := record{name: name, typ: TypeA, ttl: ttl, ip: netip.MustParseAddr(ip)}
	if r.ip.Is6() {
		r.typ = TypeAAAA
	}
	return r
}

func alias(name string, ttl uint32, target string) record {
	return record{name: name, typ: typeCNAME, ttl: ttl, target: target}
}

func ns(name string, ttl uint32, target string) record {
	return record{name: name, typ: typeNS, ttl: ttl, target: target}
}

func plainName(name string) []byte {
	var buf []byte
	for label := range strings.SplitSeq(name, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return append(buf, 0)
}

func (r testReply) pack(q question) []byte {
	var b bytes.Buffer
	word := func(v uint16) { b.WriteByte(byte(v >> 8)); b.WriteByte(byte(v)) }
	word(q.id)
	word(flagQR | r.flags)
	word(1)
	sections := [][]record{r.answers, r.authority, r.additional}
	for _, section := range sections {
		word(uint16(len(section)))
	}
	b.Write(plainName(q.host))
	word(q.typ)
	word(1)
	for _, section := range sections {
		for _, rr := range section {
			b.Write(plainName(rr.name))
			word(rr.typ)
			word(1)
			word(uint16(rr.ttl >> 16))
			word(uint16(rr.ttl))
			data := rr.ip.AsSlice()
			if !rr.ip.IsValid() {
				data = plainName(rr.target)
			}
			word(uint16(len(data)))
			b.Write(data)
		}
	}
	return b.Bytes()
}

func vector(hexText string) []byte {
	b, err := hex.DecodeString(strings.Join(strings.Fields(hexText), ""))
	if err != nil {
		panic(err)
	}
	return b
}

func TestQueryVectors(t *testing.T) {
	for _, tc := range []struct {
		typ  uint16
		rd   bool
		hint string
		want string
	}{
		{TypeA, true, "", "1234 0100 0001 0000 0000 0001 03777777 076578616d706c65 00 0001 0001 00 0029 04d0 00000000 0000"},
		{TypeAAAA, false, "223.5.5.65/24", "1234 0000 0001 0000 0000 0001 03777777 076578616d706c65 00 001c 0001 00 0029 04d0 00000000 000b 0008 0007 0001 18 00 df0505"},
		{TypeA, false, "1.2.3.255/25", "1234 0000 0001 0000 0000 0001 03777777 076578616d706c65 00 0001 0001 00 0029 04d0 00000000 000c 0008 0008 0001 19 00 01020380"},
		{TypeAAAA, true, "240e:978:90d:ffff::1234/51", "1234 0100 0001 0000 0000 0001 03777777 076578616d706c65 00 001c 0001 00 0029 04d0 00000000 000f 0008 000b 0002 33 00 240e0978090de0"},
		{TypeA, false, "::/0", "1234 0000 0001 0000 0000 0001 03777777 076578616d706c65 00 0001 0001 00 0029 04d0 00000000 0008 0008 0004 0002 00 00"},
	} {
		var prefix netip.Prefix
		if tc.hint != "" {
			prefix = netip.MustParsePrefix(tc.hint)
		}
		q := message("www.example", tc.typ, tc.rd, prefix)
		q.id = 0x1234
		if got := q.pack(); !bytes.Equal(got, vector(tc.want)) {
			t.Fatalf("%s: %x", tc.hint, got)
		}
	}
}

var sampleQuestion = question{id: 0x1234, host: "www.example", typ: TypeA}

const compressed = "1234 85a0 0001 0002 0000 0001 " +
	"03575757 076578616d706c65 00 0001 0001 " + // WWW.example
	"c00c 0005 0001 0000000c 0006 0343444e c010 " + // CDN.example
	"c029 0001 0001 0000003c 0004 08080808 " +
	"c02f 001c 0001 80000000 0010 26064700000000000000000000000001"

func TestCompressedNames(t *testing.T) {
	r, err := parseReply(sampleQuestion, vector(compressed))
	if err != nil || !r.authoritative || len(r.answers) != 2 || len(r.additional) != 1 {
		t.Fatal(r, err)
	}
	if r.answers[0] != alias("www.example", 12, "cdn.example") ||
		r.answers[1] != address("cdn.example", 60, "8.8.8.8") ||
		r.additional[0] != address("cdn.example", 0, "2606:4700::1") {
		t.Fatal(r)
	}
}

func TestInvalidPackets(t *testing.T) {
	data := vector(compressed)
	for n := 0; n < len(data); n++ {
		if _, err := parseReply(sampleQuestion, data[:n]); err == nil {
			t.Fatalf("accepted incomplete packet of %d octets", n)
		}
	}
	for _, tc := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"id", 1, 0}, {"missing QR", 2, 1}, {"opcode", 2, 0x88}, {"reserved bit", 3, 0x40},
		{"no question", 5, 0}, {"multiple questions", 5, 2}, {"question name", 13, 'b'},
		{"question type", 26, 28}, {"question class", 28, 3}, {"literal separator", 14, '.'},
		{"label too long", 12, 64}, {"reserved label", 12, 128}, {"count overflow", 6, 255},
		{"header pointer", 30, 4}, {"self pointer", 30, 29}, {"forward pointer", 30, 47},
		{"pointer inside label", 30, 13}, {"out of range pointer", 30, 255},
		{"cycle inside CNAME", 46, 41}, {"short CNAME", 40, 5}, {"long CNAME", 40, 7},
		{"short address", 58, 3}, {"wrong family", 50, 28}, {"long address", 58, 5},
		{"pointer into IP", 64, 59}, {"missing additional", 11, 2}, {"trailing data", 11, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := bytes.Clone(data)
			msg[tc.offset] = tc.value
			if _, err := parseReply(sampleQuestion, msg); err == nil {
				t.Fatal("accepted malformed response")
			}
		})
	}
	if _, err := parseReply(sampleQuestion, make([]byte, maxPacket+1)); err == nil {
		t.Fatal("accepted oversized response")
	}
}

func TestNameLength(t *testing.T) {
	name := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("z", 61)
	q := question{host: name, typ: TypeA}
	b := testReply{}.pack(q)
	if _, err := parseReply(q, b); err != nil {
		t.Fatal(err)
	}
	// A prefix plus a pointer can exceed 255 octets after expansion.
	b[7] = 1
	b = append(b, vector("0161 c00c 0001 0001 0000003c 0004 08080808")...)
	if _, err := parseReply(q, b); err == nil {
		t.Fatal("excessive expanded name")
	}
}

func TestEDNSReply(t *testing.T) {
	q := sampleQuestion
	q.hint = hint.Masked()
	const valid = "00 0029 04d0 00000000 000b 0008 0007 0001 18 10 df0505"
	for _, tc := range []struct {
		name, opt string
		count     byte
		rcode     int
	}{
		{"none", "", 0, 0},
		{"echo", valid, 1, 0},
		{"unknown", "00 0029 04d0 00000000 0005 0101 0001 ff", 1, 0},
		{"extended RCODE", "00 0029 04d0 01000000 0000", 1, 16},
		{"version", "00 0029 04d0 00010000 0000", 1, -1},
		{"owner", "c00c 0029 04d0 00000000 0000", 1, -1},
		{"duplicate OPT", valid + valid, 2, -1},
		{"short option", "00 0029 04d0 00000000 0003 000800", 1, -1},
		{"invalid length", "00 0029 04d0 00000000 0004 0008 0001", 1, -1},
		{"duplicate ECS", "00 0029 04d0 00000000 0016 0008 0007 0001 18 10 df0505 0008 0007 0001 18 10 df0505", 1, -1},
		{"wrong family", "00 0029 04d0 00000000 000b 0008 0007 0002 18 10 df0505", 1, -1},
		{"wrong subnet", "00 0029 04d0 00000000 000b 0008 0007 0001 18 10 df0506", 1, -1},
		{"wrong scope", "00 0029 04d0 00000000 000b 0008 0007 0001 18 21 df0505", 1, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := testReply{}.pack(q)
			packet[11] = tc.count
			r, err := parseReply(q, append(packet, vector(tc.opt)...))
			if tc.rcode < 0 {
				if err == nil {
					t.Fatal("accepted invalid OPT")
				}
			} else if err != nil || int(r.rcode) != tc.rcode {
				t.Fatal(r, err)
			}
		})
	}
}

func TestNegativeAndOpaque(t *testing.T) {
	packet := testReply{flags: nameError}.pack(sampleQuestion)
	packet[9] = 1
	packet[11] = 3
	packet = append(packet, vector("c010 0006 0001 00000078 0027 026e73c010 0b686f73742e6d6173746572c010 00000001 00000002 00000003 00000004 00000005")...)
	// The first additional record points to the first SOA name. The
	// remaining two records are an unknown type and a non-IN address.
	packet = append(packet, vector("c029 0001 0001 0000000a 0004 08080808 c00c ffee 0001 00000001 0002 ffff c00c 0001 0003 00000001 0004 01020304")...)
	r, err := parseReply(sampleQuestion, packet)
	if err != nil || r.rcode != nameError || len(r.authority) != 0 || len(r.additional) != 1 || r.additional[0].name != "ns.example" {
		t.Fatal(r, err)
	}
}

func FuzzParseReply(f *testing.F) {
	f.Add(vector(compressed))
	f.Add(testReply{}.pack(sampleQuestion))
	f.Add(vector("1234 8000 0001 0000 0000 0000 c00c 0001 0001"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < headerSize {
			return
		}
		// Keep the fixed header valid often enough to exercise RDATA
		// and label decoding while varying counts, flags and pointers.
		packet := bytes.Clone(b)
		binary.BigEndian.PutUint16(packet, sampleQuestion.id)
		packet[2] = 0x80
		packet[3] &= 0x3f
		packet[4], packet[5] = 0, 1
		_, _ = parseReply(sampleQuestion, packet)
	})
}
