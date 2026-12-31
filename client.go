package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

func validSecret(cipher, password string) bool {
	return (cipher == "aes-128-gcm" || cipher == "aes-256-gcm") && len(password) >= 12 && len(password) <= 1024 && strings.TrimSpace(password) == password && !strings.ContainsAny(password, "\r\n\x00")
}

// clientYAML intentionally avoids IP-based routing, static address overrides,
// bootstrap for an endpoint hostname, system proxy changes and any TUN hooks.
func clientYAML(server string, port int, cipher, password string, mixed int) ([]byte, error) {
	ip, err := netip.ParseAddr(server)
	if err != nil || !ip.Is4() || ip.IsMulticast() || ip.IsUnspecified() || port < 1 || port > 65535 || mixed < 1 || mixed > 65535 || !validSecret(cipher, password) {
		return nil, errors.New("invalid SS endpoint, cipher, password or mixed port")
	}
	secret, _ := json.Marshal(password)
	return []byte(fmt.Sprintf(`# 飞鱼湾 DNS · Linux VPS · 仅 TCP 网页
# 本文件包含节点密码，请私下保存。使用规则模式，关闭 TUN 后启用系统代理。
mixed-port: %d
allow-lan: false
bind-address: '127.0.0.1'
mode: rule
log-level: warning
ipv6: true
tun:
  enable: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-system-hosts: false
  ipv6: true
  nameserver:
    - 'https://[2606:4700:4700::1111]/dns-query#FEIYU&disable-ipv4=true'
    - 'https://[2606:4700:4700::1001]/dns-query#FEIYU&disable-ipv4=true'
proxies:
  - name: '飞鱼湾 · HE IPv6'
    type: ss
    server: '%s'
    port: %d
    cipher: %s
    password: %s
    udp: false
proxy-groups:
  - name: FEIYU
    type: select
    proxies:
      - '飞鱼湾 · HE IPv6'
rules:
  - NETWORK,UDP,REJECT
  - MATCH,FEIYU
`, mixed, server, port, cipher, secret)), nil
}
