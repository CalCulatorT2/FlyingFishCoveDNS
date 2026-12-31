package ss

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
)

// Deterministic local fixtures calculated directly with the standard
// cryptographic primitives. The password is "example", salt bytes count up
// from 0, and the four AEAD inputs are 0007, 010a00000101bb, 0004, 01020304.
const (
	fixture128 = "000102030405060708090a0b0c0d0e0f" +
		"2feed1ec128c8edf0d0b8ba1dadd75804f62c0ab28315d32fdad051e9380359ca8dcaf669a34dd8a88" +
		"aaddfbbdffc291767099d6e721559fd3d9eeb7746fc427d5dc38fc8ed428c6a058dbfd445d43"
	fixture256 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
		"7a455b92ca32819a055fe924cfde758c1a9cdc320541604f824b6801295d0b67fdea492dae5a0b9b77" +
		"a28f9cfdacce44b2cf9a191f4b6a5f17323d5cec767bf5c93b4a04422a65df43add505e15990"
)

type memoryConn struct {
	net.Conn
	source io.Reader
	sink   io.Writer
}

func (m *memoryConn) Read(p []byte) (int, error)  { return m.source.Read(p) }
func (m *memoryConn) Write(p []byte) (int, error) { return m.sink.Write(p) }

func fixture(t *testing.T, method string) ([]byte, []byte) {
	t.Helper()
	key, err := masterKey(method, "example")
	if err != nil {
		t.Fatal(err)
	}
	encoded := fixture128
	if method == "aes-256-gcm" {
		encoded = fixture256
	}
	wire, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return key, wire
}

func TestFixedFrames(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-256-gcm"} {
		key, wire := fixture(t, method)
		c := newStream(&memoryConn{source: iotest.OneByteReader(bytes.NewReader(wire))}, key, new(replayWindow))
		host, port, err := readTarget(c)
		if err != nil || host != "10.0.0.1" || port != 443 {
			t.Fatalf("%s: %s %d %v", method, host, port, err)
		}
		payload, err := io.ReadAll(c)
		if err != nil || !bytes.Equal(payload, []byte{1, 2, 3, 4}) {
			t.Fatalf("%s: %x %v", method, payload, err)
		}
	}
}

func TestAuthenticationAndTruncation(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-256-gcm"} {
		key, wire := fixture(t, method)
		firstEnd := len(key) + 2 + 2*tagSize + 7
		var recent replayWindow
		for i := 0; i < len(wire); i++ {
			// Flip one bit in each position including salt, lengths and tags.
			damaged := bytes.Clone(wire)
			damaged[i] ^= 1
			gate := &recent
			want := 0
			if i >= firstEnd {
				gate = new(replayWindow)
				want = 7 // only the first authenticated record may be exposed
			}
			c := newStream(&memoryConn{source: bytes.NewReader(damaged)}, key, gate)
			got, err := io.ReadAll(c)
			if err == nil || errors.Is(err, errReplay) || len(got) != want {
				t.Fatalf("%s: corruption at %d returned %d bytes, %v", method, i, len(got), err)
			}
			if n, next := c.Read(make([]byte, 1)); n != 0 || next != err {
				t.Fatalf("resumed failed stream: %d, %v", n, next)
			}
			if i == 0 || i == firstEnd {
				continue // EOF between complete records is allowed
			}
			c = newStream(&memoryConn{source: bytes.NewReader(wire[:i])}, key, new(replayWindow))
			got, err = io.ReadAll(c)
			if !errors.Is(err, io.ErrUnexpectedEOF) || len(got) != want {
				t.Fatalf("%s: truncation at %d returned %d bytes, %v", method, i, len(got), err)
			}
		}
		c := newStream(&memoryConn{source: bytes.NewReader(wire)}, key, &recent)
		if _, err := io.ReadAll(c); err != nil {
			t.Fatalf("invalid input poisoned replay cache: %v", err)
		}
	}
}

func TestRejectReservedLength(t *testing.T) {
	key, _ := fixture(t, "aes-128-gcm")
	random := bytes.Repeat([]byte{0xda}, len(key))
	aead, err := sessionCipher(key, random)
	if err != nil {
		t.Fatal(err)
	}
	wire := aead.Seal(random, make([]byte, 12), []byte{0x40, 0}, nil)
	c := newStream(&memoryConn{source: bytes.NewReader(wire)}, key, new(replayWindow))
	if _, err := io.ReadAll(c); err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("reserved bits should reject the entire frame before payload read")
	}
}

func TestConcurrentReplayAndReflection(t *testing.T) {
	key, wire := fixture(t, "aes-256-gcm")
	var gate replayWindow
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := newStream(&memoryConn{source: bytes.NewReader(wire)}, key, &gate)
			buf, err := io.ReadAll(c)
			if err == nil {
				admitted.Add(1)
			} else if !errors.Is(err, errReplay) || len(buf) != 0 {
				t.Errorf("unexpected replay result: %x %v", buf, err)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 1 {
		t.Fatalf("accepted %d streams", admitted.Load())
	}
	var reply bytes.Buffer
	sender := newStream(&memoryConn{sink: &reply}, key, &gate)
	if _, err := sender.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	reflected := newStream(&memoryConn{source: &reply}, key, &gate)
	if got, err := io.ReadAll(reflected); !errors.Is(err, errReplay) || len(got) != 0 {
		t.Fatalf("accepted reflected response: %x %v", got, err)
	}
}

func TestReplayWindowBounds(t *testing.T) {
	var gate replayWindow
	out := salt{255, 255, 255, 255}
	if !gate.issue(out) {
		t.Fatal("failed to reserve outgoing salt")
	}
	for i := range replayLimit + 1 {
		var s salt
		binary.LittleEndian.PutUint32(s[:], uint32(i))
		if !gate.accept(s) {
			t.Fatalf("rejected unique salt %d", i)
		}
	}
	if len(gate.seen) != replayLimit+1 || gate.accept(out) || gate.issue(salt{1}) || !gate.accept(salt{}) {
		t.Fatal("unexpected eviction or cross-direction admission")
	}
}

type shortWriter struct{ calls int }

func (w *shortWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == 1 {
		return len(p), nil
	}
	return len(p) - 1, nil
}

func TestShortWriteIsTerminal(t *testing.T) {
	key, _ := fixture(t, "aes-128-gcm")
	w := new(shortWriter)
	c := newStream(&memoryConn{sink: w}, key, new(replayWindow))
	if n, err := c.Write(make([]byte, maxPayload+1)); n != maxPayload || err != io.ErrShortWrite {
		t.Fatalf("partial frame: %d %v", n, err)
	}
	if n, err := c.Write([]byte{1}); n != 0 || err != io.ErrShortWrite || w.calls != 2 {
		t.Fatalf("resumed after short write: %d %v", n, err)
	}
}

func TestClientTargets(t *testing.T) {
	for _, host := range []string{"192.0.2.3", "2001:db8::a", "Cloud.test", strings.Repeat("a", 255)} {
		var buf bytes.Buffer
		if _, err := Client(&memoryConn{sink: &buf}, "aes-128-gcm", "example", host, 65535); err != nil {
			t.Fatal(err)
		}
		key, _ := fixture(t, "aes-128-gcm")
		got, port, err := readTarget(newStream(&memoryConn{source: &buf}, key, new(replayWindow)))
		if got != host || port != 65535 || err != nil {
			t.Fatalf("%q %d %v", got, port, err)
		}
	}
	for _, host := range []string{"", "bad name", "fe80::1%eth0", strings.Repeat("a", 256)} {
		if _, err := encodeTarget(host, 443); err == nil {
			t.Fatalf("invalid host accepted: %q", host)
		}
	}
}
