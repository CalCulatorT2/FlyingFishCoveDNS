// Package link restricts outgoing Linux sockets to the chosen interface.
package link

import (
	"errors"
	"net"
	"strings"
	"syscall"
)

// Bind installs the restriction on each newly created socket before connect.
// A failed kernel option must fail the dial, never silently choose another NIC.
func Bind(d *net.Dialer, name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 15 || strings.ContainsAny(name, "\x00/ \t\r\n") {
		return errors.New("invalid egress device")
	}
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var option error
		err := c.Control(func(fd uintptr) {
			option = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name)
		})
		if err != nil {
			return err
		}
		return option
	}
	return nil
}
