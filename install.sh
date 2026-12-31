#!/bin/bash
# Flying Fish Cove DNS · Linux v0.2.0. Requires a configured HE 6in4 tunnel.
# SPDX-License-Identifier: MIT
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

install_flyingfish() {
    local -a elevate=()
    if (( EUID != 0 )); then
        command -v sudo >/dev/null || { echo '请用 root 运行，或安装 sudo。' >&2; return 1; }
        elevate=(sudo)
    fi
    "${elevate[@]}" /bin/bash -s -- "$@" <<'ROOT_INSTALL'
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
cd /
if [[ ! -d /run/systemd/system || ! -x /usr/bin/systemctl ]] || ! command -v apt-get >/dev/null; then
    echo '需要使用 systemd 的 Debian 或 Ubuntu VPS。' >&2
    exit 1
fi
deps=()
command -v python3 >/dev/null || deps+=(python3)
command -v curl >/dev/null || deps+=(curl)
if ! command -v ip >/dev/null || ! command -v ss >/dev/null; then deps+=(iproute2); fi
command -v runuser >/dev/null || deps+=(util-linux)
command -v useradd >/dev/null || deps+=(passwd)
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || deps+=(ca-certificates)
if (( ${#deps[@]} )); then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends "${deps[@]}"
fi
umask 077
exec /usr/bin/python3 -I - "$@" <<'INSTALL_PY'
import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

VERSION = "0.2.0"
RELEASE = "https://github.com/CalCulatorT2/FlyingFishCoveDNS/releases/download/v" + VERSION
# SHA-256 of the GitHub asset and of its extracted executable, respectively.
DIGESTS = {
    "amd64": ("e4beb67ce0f2a951644e93f40493de7d6d41f85c2d7e3bc28f700d4695de42fb",
              "4239792af8750c31799eb8703fe39676b0500adae8aee46a82ec0e7f90d199b7"),
    "arm64": ("14e77712e195ff0a14cc73c97d7b1d79ea67f9b8ad0efad9f910f18d982f240b",
              "46e90cc0b7a065c038aa25fef1bfddc5df0d1c25f9c0ec2c3edbe19d567224c1"),
}
BASE = Path("/opt/flyingfishcove")
BIN = BASE / "feiyu"
CONF = BASE / "server.json"
UNIT = Path("/etc/systemd/system/flyingfishcove.service")
ACCOUNT = "ffcdns"
HE = ipaddress.ip_network("2001:470::/32")
UNIT_TEXT = """[Unit]
Description=Flying Fish Cove DNS (HE IPv6)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=exec
User=ffcdns
Group=ffcdns
ExecStartPre=/opt/flyingfishcove/feiyu check -config /opt/flyingfishcove/server.json
ExecStart=/opt/flyingfishcove/feiyu serve -config /opt/flyingfishcove/server.json
Restart=on-failure
RestartSec=12s
TimeoutStopSec=20s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
"""


class InstallError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise InstallError(message)


def run(*args, timeout=30, optional=False, data=None):
    """Keep process output private. Never echo a command line or config."""
    try:
        job = subprocess.run([str(x) for x in args], input=data, capture_output=True,
                             timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        if optional:
            return None
        raise InstallError("操作超时，请检查网络和系统服务。") from None
    if job.returncode:
        if optional:
            return None
        raise InstallError(Path(args[0]).name + " 执行失败，请检查当前步骤。")
    return job.stdout.decode("utf-8", "replace").strip()


def detect_arch(machine):
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    require(arch, "只支持 Linux AMD64 和 ARM64。")
    return arch


def inventory(links, addresses):
    tunnels = {link["ifname"] for link in links
               if "UP" in link.get("flags", []) and link["ifname"] != "sit0"
               and (link.get("linkinfo", {}).get("info_kind") == "sit"
                    or link.get("link_type") == "sit")}
    public, pairs = [], []
    for dev in addresses:
        name = dev["ifname"]
        if "UP" not in dev.get("flags", []):
            continue
        for item in dev.get("addr_info", []):
            if item.get("scope") != "global" or item.get("preferred_life_time") == 0:
                continue
            if item.get("family") not in ("inet", "inet6") or not item.get("local"):
                continue
            if any(item.get(flag) or flag in (item.get("flags") or [])
                   for flag in ("tentative", "temporary", "deprecated", "dadfailed")):
                continue
            try:
                addr = ipaddress.ip_address(item["local"])
            except ValueError:
                continue
            if addr.version == 4 and addr.is_global and not addr.is_multicast and not addr.is_reserved:
                public.append(str(addr))
            if addr.version == 6 and addr in HE and name in tunnels:
                pairs.append((name, str(addr)))
    return list(dict.fromkeys(public)), list(dict.fromkeys(pairs))


def choose_server(public, requested=None):
    require(public, "没有本机可监听的公网 IPv4。仅 IPv6 或 NAT 映射主机不能自动配置本版。")
    if requested:
        require(requested in public, "--server 必须是本机已分配的公网 IPv4。")
        return requested
    if len(public) == 1:
        return public[0]
    routes = run("ip", "-j", "-4", "route", "get", "1.1.1.1", optional=True)
    for route in json.loads(routes or "[]"):
        if route.get("prefsrc") in public:
            return route["prefsrc"]
    raise InstallError("检测到多个公网 IPv4，无法确定入口，请用 --server 选择。")


def choose_port(requested):
    ports = [requested] if requested is not None else range(8388, 8408)
    for port in ports:
        require(1024 <= port <= 65535, "端口须在 1024 到 65535 之间。")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("0.0.0.0", port))
            return port
        except OSError:
            continue
    raise InstallError("没有可用端口，请用 --port 另选空闲端口。未停止任何旧服务。")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_new(path, data, mode):
    fp = path.open("xb")
    try:
        with fp:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        path.chmod(mode)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def unpack(archive, dest, arch):
    require(digest(archive) == DIGESTS[arch][0], "安装包校验失败，拒绝安装。")
    with tarfile.open(archive, "r:gz") as pkg:
        for name in ("feiyu", "GO-LICENSE.txt", "data/MPL-2.0.txt",
                     "data/UNICODE-LICENSE.txt", "data/rules.txt"):
            member = pkg.getmember("feiyu-" + VERSION + "/" + name)
            require(member.isfile(), "发行包文件类型不正确。")
            target = dest / name
            target.parent.mkdir(exist_ok=True)
            write_new(target, pkg.extractfile(member).read(), 0o755 if name == "feiyu" else 0o644)
    require(digest(dest / "feiyu") == DIGESTS[arch][1], "程序校验失败。")


def download(arch, dest):
    url = f"{RELEASE}/FlyingFishCoveDNS-{VERSION}-linux-{arch}.tar.gz"
    archive = dest / "release.tar.gz"
    result = run("curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                 "--retry", "3", "--connect-timeout", "15", "--max-time", "180",
                 "-o", archive, url, timeout=780, optional=True)
    require(result is not None, "GitHub 发行包下载失败，请检查服务器的 HTTPS 连接。")
    unpack(archive, dest, arch)
    archive.unlink()


def verify_exit():
    def as_service(*cmd):
        return run("runuser", "-u", ACCOUNT, "--", BIN, *cmd, "-config", CONF,
                   optional=True, timeout=30) is not None
    require(as_service("check"), "专用账户无法读取配置或校验失败。")
    return any(as_service("probe", "-host", host) for host in ("www.cloudflare.com", "example.com"))


def select_tunnel(server, port, pairs, group):
    for i, (dev, addr) in enumerate(pairs, 1):
        print(f"  正以服务账户测试 HE 出口 {i}/{len(pairs)} …", flush=True)
        run(BIN, "init", "-server", server, "-port", port, "-source", addr,
            "-interface", dev, "-config", CONF)
        os.chown(CONF, 0, group)
        CONF.chmod(0o640)
        if verify_exit():
            return
        CONF.unlink()
    raise InstallError("所有 HE 地址的 DNS 或 TLS 探测均失败，检查隧道路由、出站策略与系统时间。")


def healthy(server, port):
    if run("systemctl", "is-active", UNIT.name, optional=True) != "active":
        return False
    pid = run("systemctl", "show", "-p", "MainPID", "--value", UNIT.name)
    if not pid.isdecimal() or int(pid) <= 1:
        return False
    output = run("ss", "-H", "-4", "-lntp", "sport", "=", f":{port}")
    return any(f"{server}:{port}" in line.split() and f"pid={pid}," in line
               for line in output.splitlines())


def wait_ready(server, port):
    for _ in range(25):
        if healthy(server, port):
            return
        time.sleep(0.4)
    raise InstallError("未确认服务进程监听入口端口，请检查 systemd 或端口冲突。")


# This helper runs as the SSH login user. The password only traverses a private pipe.
SAVE_YAML = r"""
import os, stat, sys
from pathlib import Path
os.umask(0o077)
data = sys.stdin.buffer.read()
home = Path.home()
for suffix in [""] + [f"-{i}" for i in range(2, 101)]:
    path = home / ("FlyingFishCoveDNS" + suffix + ".yaml")
    try:
        f = path.open("xb")
    except FileExistsError:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size != len(data) or path.read_bytes() != data):
            continue
    else:
        try:
            with f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
    print(path.name)
    break
else:
    sys.exit(1)
"""


def export_yaml(login):
    with tempfile.TemporaryDirectory(dir="/run", prefix="ffcdns-") as tmp:
        target = Path(tmp) / "client.yaml"
        run(BIN, "client", "-config", CONF, "-out", target)
        data = target.read_bytes()
        require(b"FEIYU" in data and b"password:" in data, "客户端配置生成失败。")
        cmd = ["env", "HOME=" + login.pw_dir, "/usr/bin/python3", "-I", "-c", SAVE_YAML]
        if login.pw_uid != 0:
            cmd = ["runuser", "-u", login.pw_name, "--"] + cmd
        name = run(*cmd, data=data)
        require(re.fullmatch(r"FlyingFishCoveDNS(-[0-9]+)?\.yaml", name), "无法确认 YAML 导出位置。")
        return name


def firewall(server, port, skip):
    if not skip and shutil.which("ufw"):
        status = run("ufw", "status", optional=True)
        if status and status.startswith("Status: active"):
            result = run("ufw", "allow", "in", "proto", "tcp", "to", server, "port",
                         port, optional=True)
            if result is not None:
                print(f"UFW 已处理入口 TCP {port}，未修改其他端口。")
                return
            print("UFW 未能自动放行。")
    print(f"请确认主机防火墙允许入口 TCP {port}。")


def undo_new_install(created):
    if "unit" in created:
        disabled = run("systemctl", "disable", "--now", UNIT.name, optional=True, timeout=50)
        if disabled is None:
            run("systemctl", "stop", UNIT.name, optional=True, timeout=50)
        pid = run("systemctl", "show", "-p", "MainPID", "--value", UNIT.name, optional=True)
        require(pid == "0" and disabled is not None,
                "未能确认新服务已停止并禁用，已保留文件和账户，请检查 flyingfishcove.service。")
        UNIT.unlink(missing_ok=True)
        run("systemctl", "daemon-reload", optional=True)
    if "account" in created:
        require(run("userdel", ACCOUNT, optional=True) is not None,
                "未能移除本次创建的专用账户，已保留文件，请检查服务状态。")
        if run("getent", "group", ACCOUNT, optional=True) is not None:
            run("groupdel", ACCOUNT, optional=True)
    shutil.rmtree(BASE)


def check_owned(path):
    require(not path.is_symlink() and path.stat().st_uid == 0
            and not path.stat().st_mode & 0o022, "现有安装路径权限异常，已停止。")


def existing(arch, public, pairs, opts):
    import pwd
    require(all(p.exists() for p in (BASE, CONF, BIN, UNIT)), "已有不同或不完整的安装，未覆盖。")
    for path in (BASE, BIN, CONF, UNIT):
        check_owned(path)
    require(UNIT.read_text() == UNIT_TEXT and digest(BIN) == DIGESTS[arch][1],
            "已有服务或程序版本不同，未覆盖。")
    account = pwd.getpwnam(ACCOUNT)
    require(account.pw_uid != 0 and account.pw_gid == CONF.stat().st_gid
            and account.pw_shell == "/usr/sbin/nologin", "专用账户或配置权限已变化。")
    cfg = json.loads(CONF.read_bytes())
    server, port, policy = cfg["server_ipv4"], cfg["port"], cfg["routing"]
    require(server in public and (policy["interface"], policy["source_ipv6"]) in pairs,
            "原入口或 HE 地址已变化，保留原配置，请先检查网络。")
    require((opts.server is None or opts.server == server)
            and (opts.port is None or opts.port == port),
            "已有安装的入口或端口不同，未覆盖。")
    require(verify_exit(), "原配置的 HE 探测失败，未更改原服务。")
    return server, port


def preserve_state(rollback):
    active = run("systemctl", "is-active", UNIT.name, optional=True)
    enabled = run("systemctl", "is-enabled", UNIT.name, optional=True)
    if enabled != "enabled":
        rollback.callback(run, "systemctl", "disable", UNIT.name, optional=True)
    if active != "active":
        rollback.callback(run, "systemctl", "stop", UNIT.name, optional=True)


def provision(arch, public, pairs, opts, rollback):
    import pwd
    require(run("systemctl", "cat", UNIT.name, optional=True) is None
            and run("systemctl", "is-active", UNIT.name, optional=True) is None,
            "已存在同名单元，未接管。")
    require(all(run("getent", db, ACCOUNT, optional=True) is None for db in ("passwd", "group")),
            "ffcdns 账户或组已被占用，未复用。")
    server = choose_server(public, opts.server)
    port = choose_port(opts.port)
    print(f"[2/4] 下载并验证 {arch} 发行包 …", flush=True)
    if not BASE.parent.exists():
        BASE.parent.mkdir()
        BASE.parent.chmod(0o755)
    check_owned(BASE.parent)
    with tempfile.TemporaryDirectory(dir=BASE.parent, prefix=".ffcdns-") as tmp:
        dest = Path(tmp) / "app"
        dest.mkdir()
        download(arch, dest)
        dest.chmod(0o755)
        (dest / "data").chmod(0o755)
        dest.rename(BASE)
    created = set()
    rollback.callback(undo_new_install, created)
    run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir",
        "/nonexistent", "--shell", "/usr/sbin/nologin", ACCOUNT)
    created.add("account")
    account = pwd.getpwnam(ACCOUNT)
    require(account.pw_uid != 0 and account.pw_gid != 0, "无法使用专用账户。")
    print("[3/4] 校验配置，探测 HE IPv6 出口 …", flush=True)
    select_tunnel(server, port, pairs, account.pw_gid)
    write_new(UNIT, UNIT_TEXT.encode(), 0o644)
    created.add("unit")
    run("systemctl", "daemon-reload")
    return server, port


def install(opts, login):
    arch = detect_arch(platform.machine())
    print("[1/4] 检查本机公网 IPv4 和 HE 隧道 …", flush=True)
    links = json.loads(run("ip", "-j", "-d", "link", "show"))
    addresses = json.loads(run("ip", "-j", "addr", "show"))
    public, pairs = inventory(links, addresses)
    pairs = [(dev, addr) for dev, addr in pairs
             if (not opts.interface or dev == opts.interface)
             and (not opts.source or addr == opts.source)]
    require(pairs, "未找到启用的 HE 6in4 隧道及稳定的 2001:470::/32 地址，请先配置 HE 隧道。")
    with contextlib.ExitStack() as rollback:
        if any(os.path.lexists(p) for p in (BASE, UNIT)):
            print("[2/4] 检查已有安装，保留密码和配置。")
            print("[3/4] 重新测试指定的 HE 出口 …", flush=True)
            server, port = existing(arch, public, pairs, opts)
            preserve_state(rollback)
        else:
            server, port = provision(arch, public, pairs, opts, rollback)
        print("[4/4] 启动服务，核对监听进程和开机自启 …", flush=True)
        run("systemctl", "enable", "--now", UNIT.name, timeout=60)
        wait_ready(server, port)
        require(run("systemctl", "is-enabled", UNIT.name) == "enabled", "未确认开机自启。")
        name = export_yaml(login)
        rollback.pop_all()
    print(f"服务已启动并设置开机自启，TCP 入口端口 {port}。")
    print(f"请用 SFTP 私下取回本次登录账户主目录下的 ~/{name}，导入 Clash Verge。")
    print("选择 FEIYU，使用规则模式，先关闭 TUN 再开启系统代理。请勿分享 YAML。")
    firewall(server, port, opts.no_ufw)
    print(f"若云厂商有安全组，还需允许客户端连接 TCP {port}。")


def main():
    require(sys.version_info >= (3, 8), "需要 Python 3.8 及以上。")
    import fcntl
    import pwd
    os.umask(0o077)
    os.environ["LC_ALL"] = "C"
    require(os.geteuid() == 0, "需要管理员权限。")
    cli = argparse.ArgumentParser(prog="install.sh", description="安装 Flying Fish Cove DNS v0.2.0")
    cli.add_argument("--server", type=ipaddress.IPv4Address, help="指定本机公网 IPv4")
    cli.add_argument("--port", type=int, help="指定空闲的 TCP 端口")
    cli.add_argument("--interface", help="只使用指定的 HE 隧道接口")
    cli.add_argument("--source", type=ipaddress.IPv6Address, help="指定已分配的 HE IPv6")
    cli.add_argument("--no-ufw", action="store_true", help="不修改 UFW")
    opts = cli.parse_args()
    if opts.server:
        opts.server = str(opts.server)
    if opts.source:
        opts.source = str(opts.source)
    login = pwd.getpwuid(int(os.environ.get("SUDO_UID", "0")))
    with open("/run/flyingfishcove-install.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise InstallError("另一个安装任务正在运行。") from None
        install(opts, login)


def interrupted(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        main()
    except InstallError as exc:
        sys.exit("安装未完成：" + str(exc))
    except KeyboardInterrupt:
        sys.exit("安装中断，请核对服务状态。")
    except Exception as exc:
        sys.exit("安装未完成，请检查系统依赖、磁盘、配置及权限（" + type(exc).__name__ + "）。")
INSTALL_PY
ROOT_INSTALL
}

install_flyingfish "$@"
