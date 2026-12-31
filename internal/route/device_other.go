//go:build !linux

package route

import "net"

func bindDevice(_ *net.Dialer, name string) error {
	if name != "" {
		return ErrEgress
	}
	return nil
}
