package lookup

import (
	"feiyu/internal/link"
	"net"
)

func bindDevice(d *net.Dialer, name string) error { return link.Bind(d, name) }
