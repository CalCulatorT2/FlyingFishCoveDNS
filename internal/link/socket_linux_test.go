package link

import (
	"net"
	"testing"
	"time"
)

func TestStrictSocketBinding(t *testing.T) {
	for _, bad := range []string{"abc\x00other", "bad name", "noninterface-1234567"} {
		if Bind(&net.Dialer{}, bad) == nil {
			t.Fatalf("bad name %q", bad)
		}
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := &net.Dialer{Timeout: time.Second}
	if err := Bind(d, "lo"); err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp6", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if Bind(d, "no-nic-feiyu") != nil {
		t.Fatal("option install")
	}
	if c, err = d.Dial("tcp6", ln.Addr().String()); err == nil {
		c.Close()
		t.Fatal("unexpected device fallback")
	}
}
