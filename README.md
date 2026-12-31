# Flying Fish Cove DNS（飞鱼湾 DNS）

**Linux 0.2.0 · Ubuntu / Debian · 兼容 Shadowsocks 的独立服务端**

用于有 HE IPv6 出口的 VPS。服务端部署完成后，Clash 导入一次完整 YAML，打开系统代理，普通浏览器即可访问。客户端无需 Windows 飞鱼湾、浏览器扩展、证书安装或网站 IP 清单。程序按访问请求即时选址，无需提前输入网址。

项目以圣诞岛的 [Flying Fish Cove（飞鱼湾）](https://christmasislandnationalpark.gov.au/things-do/activities/beaches/flying-fish-cove/) 命名。仓库名为 `FlyingFishCoveDNS`。Linux 0.2.0 沿用 `feiyu` 命令和 `FEIYU` 节点名，已有配置无需更改。

```text
普通浏览器
 └─ Clash / Mihomo   规则模式，系统代理，保留域名
     └─ Shadowsocks TCP   入口 IPv4 和节点密码
         └─ 飞鱼湾服务端
             ├─ 新域名   查 AAAA → 跟随 CNAME → 必要时试 ECS
             ├─ 找地址   从指定 HE 源 IPv6 验证 TCP 或原域名 TLS
             ├─ 建连接   绑定源地址和网卡，连接已选 IPv6
             └─ 换地址   到期重查，TCP 建连失败时暂避旧地址并重试
```

## 一键安装（Debian / Ubuntu）

适用于 AMD64 和 ARM64。使用 SSH 登录具有 root 或 sudo 权限的账户。需要 systemd、curl、可访问 GitHub 的网络、网卡上已分配的公网 IPv4，以及已配置并能在重启后恢复的 HE 6in4 隧道。脚本会按需通过 APT 补齐依赖，需要 Python 3.8 或更高版本。

```bash
curl -fsSL https://raw.githubusercontent.com/CalCulatorT2/FlyingFishCoveDNS/49541a1d0d089804137802ae70fea145151b6c44/install.sh | bash
```

[查看安装脚本](install.sh) · 对应脚本的 SHA-256 为 `a3e2648f6ecf298ae4ffe7926d195ba908746ffb6587bca2ba30386392d511ab`。

1. **选择出入口。** 脚本检查启用的 SIT 隧道和接口上的稳定 `2001:470::/32` 地址，使用专用账户 `ffcdns` 逐一实测 DNS、TLS 和 TCP。不会申请新隧道，也不改动原有路由、系统 DNS 或旧节点。检测不到可用出口时停止。仅 IPv6、NAT 映射、未配置隧道或仅有原生 IPv6 的主机不适用。
2. **安装服务。** 脚本从 v0.2.0 下载对应架构，校验安装包及可执行文件，生成随机密码，自动选择 8388 至 8407 中首个空闲 TCP 端口。系统服务为 `flyingfishcove.service`，启用开机自启和失败重试。已开启 UFW 时会放行选定入口 IPv4 的该 TCP 端口。云安全组或其他防火墙须另行允许客户端连接该端口。
3. **导入配置。** 用 SFTP 从登录账户的主目录取回 `FlyingFishCoveDNS.yaml`，如有同名文件请以脚本显示的文件名为准。导入 Clash Verge，选用该配置和 FEIYU，开启系统代理、使用规则模式，首次测试先关闭 TUN。客户端连接 VPS 入口 IPv4，服务端通过选定的 HE IPv6 访问支持 IPv6 的网站。仅支持目标 TCP 80/443。
4. **检查与重跑。** 用 `systemctl status flyingfishcove --no-pager` 查看状态。原入口和出口未变时，重复运行会检查已有安装并导出原节点的 YAML，保留密码。服务器配置保存在 `/opt/flyingfishcove/server.json`。请勿分享配置、YAML 或含地址的诊断输出。

如需手动指定参数，将命令末尾的 `| bash` 改为 `| bash -s -- --port 8443 --interface he6`，并替换对应值。还可使用 `--server` 选择本机公网 IPv4，`--source` 选择已配置的 HE 地址，`--no-ufw` 跳过 UFW 设置。若系统没有 curl，先用管理员权限安装 `curl` 和 `ca-certificates`。

可在源码目录用 `python3 -B testdata/test_install.py` 运行离线模拟测试。测试不操作本机网络、账户或 systemd。

## 0.2.0 兼容范围

项目不再导入任何外部 Go 模块。Shadowsocks 线格式、DNS 报文、域名转换、主域边界、查询合并与 Linux 设备绑定由本项目实现。密码学原语和 TLS 沿用 Go 标准库。详见 `DEPENDENCIES.md`。

0.1.0 的 server.json 和无 hosts 客户端 YAML 格式保持不变。服务端入口、端口、加密方式、密码四项保持一致时可原样沿用。请把私用 YAML 与可分享的程序包分开保存。

## 一次导入与日常使用

1. 先在服务器完成部署并验证该入口由飞鱼湾接管。旧版 Shadowsocks 单独运行时不会获得这些能力。
2. Clash Verge 导入服务端生成的完整 YAML，选择该配置与 FEIYU 节点。保留规则模式，使用系统代理，首次验收关闭 TUN。仅复制节点到其它订阅时，原有规则可能提前解析域名或直连。此配置将所有接入的 TCP 请求发送到该节点，服务端只接受目标端口 80 和 443。
3. 在普通浏览器打开网站。网页、图片、脚本和视频 CDN 都按各自的域名选择地址。新地址不会写回 YAML。浏览器若自己使用直连、其它代理扩展或仅传 IP，效果会不同。
4. 网站换 IP 后保持原配置。已建立的下载或视频流断开时，可能需要重新加载页面。节点自身的入口、端口、算法或密码改变时须更新客户端。

**隐私**　服务端 JSON 和客户端 YAML 均含密码，仅限本人。程序包不含真实节点凭据。默认日志只输出启动状态和每五分钟的计数。手动诊断会在终端显示目标、DNS、ECS 和选址结果。公开分享前请脱敏。

## 服务端命令

服务端使用静态可执行文件 `feiyu`。选择 amd64（x86_64）或 arm64（aarch64）对应包。系统需有可用的 CA 根证书及正确时间、已配置的 HE 源地址和路由。程序不会创建隧道、安装依赖或改动系统 DNS、路由和防火墙。`deploy/feiyu.service.example` 是待核对的 systemd 示例，解压不会启用它。

下列命令供未来部署使用。`VPS_IPV4` 要填在本机网卡上可监听的入口 IPv4，`HE_IPV6` 填已分配的公网 IPv6，`he6` 替换为实际接口。命令示例假定当前目录已解压且私有。

`8388` 是示例端口。新建节点时可以用 `-port` 指定其他可用端口。导入已有节点时，请把 `-port` 改为原节点的实际端口。

```sh
./feiyu version
# 两种初始化方式二选一。新节点随机生成密码。
./feiyu init -server "$VPS_IPV4" -source "$HE_IPV6" -interface he6 -port 8388 -config server.json
# 或从旧的单节点 SS JSON 读取 method 和 password，须核对端口相同、无插件。
./feiyu init -server "$VPS_IPV4" -source "$HE_IPV6" -interface he6 -port 8388 -ss-json "$OLD_SS_JSON" -config server.json

./feiyu check -config server.json
./feiyu client -config server.json -out client.yaml
./feiyu probe -config server.json -host www.bilibili.com -details
# 确认监听端口空闲、账户和网络规则正确后才启动
./feiyu serve -config server.json
```

- `init` 和 `client` 均拒绝覆盖已有文件。生成权限 0600，Linux 也允许受信任专用组读取的 0640。请确保服务账户能遍历配置目录并可读取配置。`check` 只做静态校验。`client -mixed 7890` 可指定客户端本地端口。
- `probe` 以当前进程身份实测 HTTPS 443，独立验证域名证书并再建 TCP 连接，不发网页请求。`-details` 显示此次探索过程中已返回的查询链和候选。请用实际服务账户运行，以免 UID 路由不同。
- `serve` 前台运行，SIGTERM 结束。配置由启动时读取，重启后缓存和已学习的 ECS 提示清空，下次访问会自动重建。无额外公开 DNS 端口或管理端口。
- 适配普通 AES-128-GCM / AES-256-GCM Shadowsocks TCP。单节点配置，密码 12 至 1024 字节，无插件。HTTP 80 探测仅检查 TCP。HTTPS 443 使用独立的 TLS 握手校验原域名和系统证书链，随后另开连接转发浏览器原始字节，不解密网页。

## 设置与限制

| server.json 内字段 | 默认行为与调节 |
|---|---|
| `max_clients` / `idle_seconds` | 最多 128 个并发代理连接，双向无数据 180 秒断开 |
| `routing.source_ipv6` / `interface` | 每次网页连接都绑定指定源地址。保留非空 HE 接口名以锁定设备。接口缺失、地址丢失或路由不可达时停止相应连接，不自动改走 IPv4 |
| `dns_path` | `same` 使用指定 HE IPv6 查询。`system_network` 仅让 DNS 使用系统网络路由，须防火墙允许，并配置 IPv4 上游或权威直查才能使用 IPv4 查询。网页仍只走指定 IPv6 |
| `upstreams` | 可保留 1 至 6 项，默认组合为 AliDNS UDP、Cloudflare DoH、Google UDP、权威迭代。支持 `udp://[IPv6]:53`、`tcp://[IPv6]:53`、`https://[IPv6]/dns-query`、`authority` 和 `authority+tcp`。端点使用 IP 字面量。UDP 收到截断时改试 TCP |
| `ecs_presets` / `sample_ipv4` | 先查无提示及历史提示。可对允许 ECS 的上游试预设 CIDR，并并行从 A 记录抽取 /24。A 结果不用于网页连接。关闭取样并清空预设可禁用自动探索。默认给 Cloudflare 上游关闭 ECS |
| `related_sites` / `reuse_verified_ip` | 同一注册主域可继承成功提示，跨主域只接受显式分组，如 `[["example.org","example.net"]]`。借用地址只适用于 443，必须用新域名重验 TLS。要禁止借用可将 `reuse_verified_ip` 设为 false |
| `budget_ms` / `max_ttl_seconds` | 单轮选址默认 9500 毫秒，另给实际建连预留时间。按别名链最短 TTL 缓存，最长 600 秒。TTL 为零或探测中到期只用当次。ECS 提示记 20 分钟 |

同一域名和端口的并发探索会合并。DNS 无结果时短暂记忆失败 2 秒。旧 IP 在转发前 TCP 建连失败会暂避 30 秒，单次连接总计最多尝试 3 次。正在传输的数据不会被重放。可用地址受 DNS 答案、时间预算和 HE 连通性影响。只有 IPv4 的目标、纯 UDP、HTTP/3、非 80/443 端口不在本版支持范围。已知 IP 字面量不会被反推成域名。TLS 成功不能保证没有网页权限、区域限制、内容错误或视频播放限制。

## 接管与回退顺序

现有节点应先保留原服务、配置和路由，核对可恢复性。若凭据只在旧进程运行期间存在，先读取并生成私有配置。先用同一服务账户校验和探测，再用只监听 127.0.0.1 的隔离配置及空闲端口检查转发。切换前核对 HE 接口、按 UID 的分流和防火墙是否跟旧服务绑定。不能让两个程序同时占用同一地址端口，也不能因停旧服务一起撤掉必要路由。切换完成再导入完整 YAML。回退时恢复原入口、网络规则和旧版订阅。不要改动其它业务端口。

服务单元示例中的 `User=feiyu` 需要替换成服务器上已创建的专用服务账户。请核实该账户的配置文件权限、出站路由和防火墙规则。

详见[本地测试记录](TESTS.md)、[构建和复测说明](BUILD.md)及[依赖和数据来源](DEPENDENCIES.md)。

## 许可证

本项目的原创代码和文档采用 [MIT 许可证](LICENSE)，包括 v0.2.0 的原创部分。你可以商用、修改和再分发，分发副本或实质性部分时须保留版权和许可声明。

Go 运行时与标准库、公共后缀表和 Unicode 数据各自保留原许可。详见[第三方许可与数据来源](THIRD_PARTY_NOTICES.md)。
