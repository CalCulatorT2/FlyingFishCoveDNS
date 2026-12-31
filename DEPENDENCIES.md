# Flying Fish Cove DNS · Linux 0.2.0 依赖核对

**结论**　项目外部 Go 模块从 8 个降至 0 个。模块清单仅声明 `feiyu` 和 Go 语言版本。开发、编译及单元测试不需要下载第三方模块。保留 0.1.0 自己的选路逻辑和配置格式，针对原先委托给第三方的任务另写实现。未将原模块源码复制、改名或放进源码包。

| 0.1.0 运行程序中的外部模块 | 0.2.0 如何处理 |
|---|---|
| `github.com/miekg/dns` | `internal/lookup` 只实现地址查询需要的报文、压缩名称、资源记录、EDNS/ECS、截断回退、权威委派、别名和 UDP/TCP/DoH 传输。不提供通用 DNS 服务器和 DNSSEC 验签 |
| `github.com/shadowsocks/go-shadowsocks2` | `internal/ss` 实现入站地址解析、传统 AEAD TCP 帧、收发和流转发。仅支持 AES-128-GCM、AES-256-GCM，无插件及 UDP。测试客户端辅助方法不由发布入口调用 |
| `github.com/riobard/go-bloom` | 用互斥锁保护的精确集合和两条定长队列去重。入站和出站各保留最近 65,536 个盐值，跨方向检查。记录随进程退出清空 |
| `golang.org/x/crypto` | 自行组织协议所需的口令处理、会话与帧计数，标准算法使用 Go 自带的 AES、GCM、HKDF 等实现。传统 Shadowsocks 所需的旧式口令派生只用于兼容已有节点 |
| `golang.org/x/net` | `internal/domain` 自行实现 Punycode、域名转 ASCII、注册域边界判断、通配与例外规则。包含私有后缀，避免将不同托管租户误分为同站 |
| `golang.org/x/sync` | `internal/route` 按规范化域名和端口共享探索任务，每个请求独立取消和等待，任务受服务生命周期及超时限制 |
| `golang.org/x/sys` | `internal/link` 通过标准库系统调用在连接前限制网卡，绑定失败不降级为其它接口。虚拟机夹具也已迁移 |
| `golang.org/x/text` | `internal/domain` 实现域名需要的映射、NFC 规范化、双向文字和上下文检查。按查询用途允许内部双连字符和一个末尾根点，不提供通用文字排版或注册审核 |

## 标准库与数据来源

- 网络、HTTPS、随机数和加密原语依赖 Go 1.27.5 标准库。该工具链内部使用了 `vendor/golang.org/x/crypto`、`x/net`、`x/sys`、`x/text` 下的部分组件。项目没有直接导入这些包。`go version -m` 的外部模块数为 0，不代表底层标准库完全不含上述代码。详细清单见 `dependency-audit.txt` 或源码的 `testdata/results/dependency-audit.txt`。Go 及这些工具链内置组件的许可见 [Go 许可原文](third_party/go/LICENSE.txt)。v0.2.0 发行包内对应文件名为 `GO-LICENSE.txt`。
- 后缀判断按照[公共后缀表格式](https://github.com/publicsuffix/list/wiki/Format)实现。使用[官方纯数据](https://publicsuffix.org/list/public_suffix_list.dat) 2026-12-23 快照，处理后得到 10,637 条规则。源表、生成器及 MPL 2.0 许可见源码中的 `testdata/psl`，程序包中附可读的转换结果 `data/rules.txt` 和许可。未来更新该表需要重建程序。
- 使用 [Unicode 17.0.0 公共数据](https://www.unicode.org/Public/17.0.0/) 生成域名字符属性表。对应许可随附。生成器 `internal/domain/gen_unicode.py` 记录文件来源与校验和。运行时不会联网下载数据。
- 协议依据包括 [DNS 报文规范](https://www.rfc-editor.org/rfc/rfc1035)、[ECS](https://www.rfc-editor.org/rfc/rfc7871)、[Shadowsocks AEAD](https://shadowsocks.org/doc/aead.html) 和 [Punycode](https://www.rfc-editor.org/rfc/rfc3492)。
- Mihomo、Chrome、Playwright、QEMU 用于独立测试，未打入服务端。VPS 不需要安装这些测试软件。

## 可复核的范围

在源码根目录执行 `go run ./testdata/audit`，可附加解压出的一个或多个 Linux 程序路径。检查器解析项目源码的 import、核对模块与程序中的构建信息、检查 ELF 动态依赖，并列出工具链依赖。此检查能证明导入和链接情况，不能独立证明代码创作过程，也不代替外部安全审计。
