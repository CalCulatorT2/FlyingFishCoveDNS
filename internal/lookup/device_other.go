//go:build !linux

package lookup

import (
	"errors"
	"net"
)

func bindDevice(d *net.Dialer, name string) error {
	return errors.New("DNS interface binding requires Linux")
}
