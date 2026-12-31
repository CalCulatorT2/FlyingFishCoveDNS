package ss

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
)

// Classic Shadowsocks AEAD TCP. See https://shadowsocks.org/doc/aead.html
const (
	maxPayload = 0x3fff
	tagSize    = 16
)

var errReplay = errors.New("ss: salt already used")

// The classic password format requires EVP_BytesToKey with MD5, one
// iteration and no salt. This derivation is only for wire compatibility.
func masterKey(method, password string) ([]byte, error) {
	var size int
	switch strings.ToLower(method) {
	case "aes-128-gcm":
		size = 16
	case "aes-256-gcm":
		size = 32
	default:
		return nil, errors.New("ss: unsupported cipher")
	}
	if strings.TrimSpace(password) == "" {
		return nil, errors.New("ss: missing password")
	}
	key := make([]byte, 0, size)
	h := md5.New()
	for len(key) < size {
		h.Reset()
		if len(key) != 0 {
			if _, err := h.Write(key[len(key)-md5.Size:]); err != nil {
				return nil, err
			}
		}
		if _, err := h.Write([]byte(password)); err != nil {
			return nil, err
		}
		key = h.Sum(key)
	}
	return key, nil
}

func sessionCipher(key, random []byte) (cipher.AEAD, error) {
	subkey, err := hkdf.Key(sha1.New, key, random, "ss-subkey", len(key))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(subkey)
	clear(subkey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// The two halves have independent session keys, counters and locks. Once
// framing or authentication fails, that direction cannot be resumed.
type stream struct {
	net.Conn
	key     []byte
	recent  *replayWindow
	rx, tx  direction
	pending []byte
}

type direction struct {
	mu     sync.Mutex
	err    error
	aead   cipher.AEAD
	nonce  [12]byte
	length [2 + tagSize]byte
	buf    []byte
}

func newStream(raw net.Conn, key []byte, recent *replayWindow) *stream {
	return &stream{Conn: raw, key: key, recent: recent}
}

// Length and payload each consume one little-endian 96-bit nonce.
func (d *direction) advance() error {
	for i := range d.nonce {
		d.nonce[i]++
		if d.nonce[i] != 0 {
			return nil
		}
	}
	return errors.New("ss: nonce exhausted")
}

func (c *stream) Read(p []byte) (int, error) {
	d := &c.rx
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(p) == 0 {
		return 0, d.err
	}
	for len(c.pending) == 0 && d.err == nil {
		c.pending, d.err = c.readChunk()
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, d.err
}

func (c *stream) readChunk() ([]byte, error) {
	d := &c.rx
	first := d.aead == nil
	var random salt
	if first {
		header := random[:len(c.key)]
		if _, err := io.ReadFull(c.Conn, header); err != nil {
			return nil, err
		}
		aead, err := sessionCipher(c.key, header)
		if err != nil {
			return nil, err
		}
		d.aead = aead
	}
	length, err := d.open(c.Conn, d.length[:], !first)
	if err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(length))
	if n > maxPayload {
		return nil, errors.New("ss: reserved length bits set")
	}
	if d.buf == nil {
		d.buf = make([]byte, maxPayload+tagSize)
	}
	payload, err := d.open(c.Conn, d.buf[:n+tagSize], false)
	if err != nil {
		return nil, err
	}
	// Unauthenticated traffic must never consume a slot in the history.
	if first && !c.recent.accept(random) {
		return nil, errReplay
	}
	return payload, nil
}

func (d *direction) open(r io.Reader, buf []byte, allowEOF bool) ([]byte, error) {
	if _, err := io.ReadFull(r, buf); err != nil {
		if err == io.EOF && !allowEOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	plain, err := d.aead.Open(buf[:0], d.nonce[:], buf, nil)
	if err != nil {
		return nil, err
	}
	if err := d.advance(); err != nil {
		return nil, err
	}
	return plain, nil
}

func (c *stream) Write(p []byte) (int, error) {
	d := &c.tx
	d.mu.Lock()
	defer d.mu.Unlock()
	written := 0
	for len(p) > 0 && d.err == nil {
		n := min(len(p), maxPayload)
		d.err = c.writeChunk(p[:n])
		if d.err == nil {
			written += n
			p = p[n:]
		}
	}
	return written, d.err
}

func (c *stream) writeChunk(p []byte) error {
	d := &c.tx
	wire := d.buf[:0]
	if d.aead == nil {
		var random salt
		header := random[:len(c.key)]
		if _, err := rand.Read(header); err != nil {
			return err
		}
		if !c.recent.issue(random) {
			return errReplay
		}
		aead, err := sessionCipher(c.key, header)
		if err != nil {
			return err
		}
		d.aead = aead
		d.buf = make([]byte, 0, len(header)+2+maxPayload+2*tagSize)
		wire = append(d.buf, header...)
	}
	binary.BigEndian.PutUint16(d.length[:], uint16(len(p)))
	wire = d.aead.Seal(wire, d.nonce[:], d.length[:2], nil)
	if err := d.advance(); err != nil {
		return err
	}
	wire = d.aead.Seal(wire, d.nonce[:], p, nil)
	if err := d.advance(); err != nil {
		return err
	}
	n, err := c.Conn.Write(wire)
	if err == nil && n != len(wire) {
		return io.ErrShortWrite
	}
	return err
}
