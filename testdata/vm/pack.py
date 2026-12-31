"""Build a gzip compressed Linux amd64 newc initramfs from static Go ELF files.

Usage: python pack.py init.elf test.cpio.gz one.test [two.test ...]
Set FEIYU_ELF to additionally package a release ELF for the offline CLI smoke test.
The caller supplies test executables. No shell, disks or network are required.
"""
import gzip
import os
from pathlib import Path
import re
import stat
import struct
import sys


def check_elf(path):
    with path.open("rb") as f:
        h = f.read(64)
        if len(h) != 64 or h[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", h, 18)[0] != 62:
            raise ValueError(f"not an amd64 ELF: {path}")
        offset = struct.unpack_from("<Q", h, 32)[0]
        size, count = struct.unpack_from("<HH", h, 54)
        for i in range(count):
            f.seek(offset + i * size)
            if struct.unpack("<I", f.read(4))[0] == 3:
                raise ValueError(f"{path} has PT_INTERP, build with CGO_ENABLED=0")


def pack(output, init, tests):
    release = Path(os.environ["FEIYU_ELF"]) if os.environ.get("FEIYU_ELF") else None
    for entry in [init] + tests + ([release] if release else []):
        if entry.resolve() == output.resolve():
            raise ValueError("an input cannot also be the output")
        check_elf(entry)

    inode = 0
    with output.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=4) as out:
        def add(name, mode, data=b"", major=0, minor=0):
            nonlocal inode
            inode += 1
            n = name.encode("ascii") + b"\0"
            fields = (inode, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0,
                      len(data), 0, 0, major, minor, len(n), 0)
            header = "070701" + "".join(f"{x:08x}" for x in fields)
            if len(header) != 110:
                raise ValueError("newc header overflow")
            out.write(header.encode("ascii") + n)
            out.write(bytes((-(110 + len(n))) % 4))
            out.write(data)
            out.write(bytes((-len(data)) % 4))

        for d in ["dev", "dev/shm", "proc", "sys", "etc", "tmp", "run", "root", "tests"]:
            add(d, stat.S_IFDIR | (0o1777 if d in ("tmp", "dev/shm") else 0o755))
        for name, maj, minor in [("console", 5, 1), ("null", 1, 3), ("zero", 1, 5),
                                 ("full", 1, 7), ("random", 1, 8), ("urandom", 1, 9),
                                 ("tty", 5, 0)]:
            add("dev/" + name, stat.S_IFCHR | (0o600 if name == "console" else 0o666),
                major=maj, minor=minor)
        for alias, target in [("fd", b"/proc/self/fd"), ("stdin", b"/proc/self/fd/0"),
                              ("stdout", b"/proc/self/fd/1"), ("stderr", b"/proc/self/fd/2")]:
            add("dev/" + alias, stat.S_IFLNK | 0o777, target)
        add("etc/hosts", stat.S_IFREG | 0o644, b"127.0.0.1 localhost feiyu-lab\n::1 localhost ip6-localhost\n")
        add("etc/resolv.conf", stat.S_IFREG | 0o644, b"nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
        add("etc/passwd", stat.S_IFREG | 0o644, b"root:x:0:0:root:/root:/nonexistent\n")
        add("etc/group", stat.S_IFREG | 0o644, b"root:x:0:\n")
        add("init", stat.S_IFREG | 0o755, init.read_bytes())
        if release:
            add("feiyu", stat.S_IFREG | 0o755, release.read_bytes())
            print("Included /feiyu for offline release smoke test")
        for i, test in enumerate(tests, 1):
            name = re.sub(r"[^A-Za-z0-9_.-]", "_", test.name)
            add(f"tests/{i:04d}-{name}", stat.S_IFREG | 0o755, test.read_bytes())
        add("TRAILER!!!", 0)
        out.write(bytes((-out.tell()) % 512))
    print(f"Packed {len(tests)} test files in {output} ({output.stat().st_size} bytes)")


if __name__ == "__main__":
    if len(sys.argv) < 3 or (len(sys.argv) == 3 and not os.environ.get("FEIYU_ELF")):
        sys.exit("Usage: python pack.py init.elf test.cpio.gz one.test [two.test ...]")
    pack(Path(sys.argv[2]), Path(sys.argv[1]), list(map(Path, sys.argv[3:])))