# Flying Fish Cove DNS 0.2.0 · 构建和复测

用 Go 1.27.5 编译，项目仅依赖 Go 标准库。已包含构建所需的数据表，无须下载模块、安装第三方库或运行生成脚本。源码中的 testdata 只用于校验、复测和数据生成。

## 基本测试与构建

在源码 ZIP 根目录执行，切换架构只需修改 GOARCH。交叉编译的 ELF 应放到对应平台运行。

```sh
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
go test -count=1 ./...
go vet ./...
GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o feiyu .
```

## 离线校验

在运行机的默认 GOOS 下执行 `go run ./testdata/audit ./feiyu`，可在末尾追加任意多个 Linux 二进制文件。程序会检查所有项目 Go 文件的导入、模块清单和最终 ELF 构建信息。另列 Go 标准库自身引用的内部包，便于区分。工具不会联网。

公共后缀规则可在项目根目录执行 `go run ./testdata/psl testdata/psl/public_suffix_list.dat internal/domain/rules.txt` 重建。Unicode 数据的原始文件路径、版本及 SHA-256 写在 `internal/domain/gen_unicode.py`。仅重新生成时需要预先下载纯数据文件。可将 Unicode 17.0.0 官方 NormalizationTest.txt 和 IdnaTestV2.txt 放在同一目录，指定 FEIYU_UNICODE_TESTDATA 后再执行 `go test -count=1 -v ./internal/domain`。

## Windows 可选浏览器测试

需本机的 Node、Playwright、Chrome 和用于测试的独立 Mihomo 副本。用普通用户执行，在临时目录运行，测试不切换系统代理。通过 NODE_PATH 或本机模块路径让 Node 找到 playwright。

```powershell
$env:CGO_ENABLED='0'
go build -o "$env:TEMP\feiyu-cli-test.exe" .
$env:FEIYU_TEST_CLI="$env:TEMP\feiyu-cli-test.exe"
$env:FEIYU_TEST_MIHOMO='C:\lab\mihomo-test.exe'
$env:FEIYU_TEST_CHROME='C:\Program Files\Google\Chrome\Application\chrome.exe'
go test -count=1 -v ./...
```

## 离线 Linux 虚拟机

示例使用 Linux 开发主机、Python 3、QEMU 和支持 initramfs、回环 IPv6、串口输出的 amd64 Linux 内核。运行前在源码根目录将 KERNEL 设为内核映像的路径。虚拟机不加网卡、磁盘或共享文件系统。`init.go` 和 `guest.go` 仅作为此虚拟机的 PID 1，不能在 VPS 或日常系统中启动。

```sh
set -eu
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off
mkdir -p build
go build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o build/feiyu .
go build -trimpath -ldflags='-s -w -buildid=' -o build/init.elf testdata/vm/init.go testdata/vm/guest.go
for name in main route ss lookup domain link
do
    pkg="./internal/$name"
    if [ "$name" = main ]; then pkg=.; fi
    go test -c -o "build/$name.test" -ldflags='-s -w -buildid=' "$pkg"
done
FEIYU_ELF=build/feiyu python3 testdata/vm/pack.py build/init.elf build/tests.cpio.gz build/main.test build/route.test build/ss.test build/lookup.test build/domain.test build/link.test
qemu-system-x86_64 -machine pc,accel=tcg -cpu max -smp 2 -m 1024 -nodefaults -nic none -display none -serial stdio -monitor none -no-reboot -kernel "$KERNEL" -initrd build/tests.cpio.gz -append "console=ttyS0 panic=-1 quiet random.trust_cpu=on"
```

串口输出 `FEIYU_LINUX_PASS` 表示全部通过。仅以虚拟机退出码判定可能遗漏测试失败。
