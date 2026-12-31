# 第三方许可与数据来源

Flying Fish Cove DNS 的原创代码和文档采用 [MIT 许可证](LICENSE)。这项授权也适用于 v0.2.0 标签、源码包和 Linux 发行包中的原创部分。下列第三方组件和数据各自保留原许可。

## Go 运行时与标准库

Linux 可执行文件包含 [Go](https://go.dev/) 运行时、标准库及工具链内置的部分组件。对应的 BSD 三条款许可与版权声明见 [Go 许可原文](third_party/go/LICENSE.txt)。v0.2.0 的源码包和两个 Linux 发行包将同一份声明放在包内根目录的 `GO-LICENSE.txt` 中。

## 公共后缀表

[Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) 的 [2026-12-23 源表快照](testdata/psl/public_suffix_list.dat) 以及由它生成的 [后缀规则](internal/domain/rules.txt) 适用 [Mozilla Public License 2.0](testdata/psl/MPL-2.0.txt)。快照已移除注释中的联系邮箱，并保留了原始许可声明和版本信息。

[生成器](testdata/psl/main.go) 忽略注释，转换域名编码，排序并去重。在源码根目录执行以下命令即可离线重建规则。

```sh
go run ./testdata/psl testdata/psl/public_suffix_list.dat internal/domain/rules.txt
```

v0.2.0 的 Linux 发行包在 `data/rules.txt` 和 `data/MPL-2.0.txt` 中附带规则及许可。同一版本的源码包 `FlyingFishCoveDNS-0.2.0-source.zip` 包含上述源表快照、生成器及规则。

## Unicode 字符数据

[域名字符属性表](internal/domain/unicode_tables.go) 由 [Unicode 17.0.0 数据](https://www.unicode.org/Public/17.0.0/) 生成，适用 [Unicode License v3](internal/domain/UNICODE-LICENSE.txt)。[生成脚本](internal/domain/gen_unicode.py) 列出了输入文件、校验值和重建步骤。v0.2.0 的 Linux 发行包在 `data/UNICODE-LICENSE.txt` 中附带许可。
