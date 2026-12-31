"""Offline installer tests. Run with python3 -B testdata/test_install.py."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "install.sh").read_text(encoding="utf-8")
PY = SCRIPT.split("<<'INSTALL_PY'\n", 1)[1].split("\nINSTALL_PY", 1)[0]
app = types.ModuleType("installer")
exec(compile(PY, "install.sh", "exec"), app.__dict__)


def item(addr, **kwargs):
    return dict(local=addr, family="inet6" if ":" in addr else "inet", scope="global", **kwargs)


def dev(name, *items, kind="sit", up=True):
    return dict(ifname=name, flags=["UP"] if up else [], operstate="UNKNOWN",
                linkinfo={"info_kind": kind}, addr_info=items)


HOST = dev("wan", item("10.0.0.1"), item("1.1.1.1"), item("2001:470::5"), kind="ether")
LINKS = [HOST, dev("six", item("2001:470::1")), dev("he-b", item("2001:470::2"))]


class UnitTests(unittest.TestCase):
    def test_inventory(self):
        rows = LINKS + [dev("sit0", item("2001:470::3")),
                        dev("he6", item("2001:470::4"), up=False),
                        dev("he-alt", item("2001:db8::1"), item("bad"),
                            item("2001:470::6", tentative=True),
                            item("2001:470::7", flags=["deprecated"]),
                            item("2001:470::8", temporary=True),
                            item("2001:470::9", dadfailed=True),
                            item("2001:470::a", preferred_life_time=0),
                            {"scope": "global", "family": "inet6"})]
        self.assertEqual(app.inventory(rows, rows),
                         (["1.1.1.1"], [("six", "2001:470::1"), ("he-b", "2001:470::2")]))

    def test_no_guessing(self):
        for addresses, requested in [([], None), (["1.1.1.1"], "10.0.0.1")]:
            with self.assertRaises(app.InstallError):
                app.choose_server(addresses, requested)
        with patch.object(app, "run", return_value='[{"prefsrc":"8.8.8.8"}]'):
            self.assertEqual(app.choose_server(["1.1.1.1", "8.8.8.8"]), "8.8.8.8")
        with self.assertRaises(app.InstallError):
            app.detect_arch("armv7l")

    def test_busy_port(self):
        with patch.object(app.socket, "socket") as sock:
            bind = sock.return_value.__enter__.return_value.bind
            bind.side_effect = [OSError(), None, OSError()]
            self.assertEqual(app.choose_port(None), 8389)
            with self.assertRaises(app.InstallError):
                app.choose_port(8388)

    def test_bad_digest(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            bad = folder / "test.bin"
            bad.write_bytes(b"corrupt")
            with self.assertRaises(app.InstallError):
                app.unpack(bad, folder, "amd64")
            self.assertFalse((folder / "feiyu").exists())

    def test_partial_unit_cleanup(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "new.service"
            with patch.object(Path, "chmod", side_effect=OSError("test")):
                with self.assertRaises(OSError):
                    app.write_new(path, b"example", 0o644)
                self.assertFalse(path.exists())
                path.write_bytes(b"untouched")
                with self.assertRaises(FileExistsError):
                    app.write_new(path, b"new", 0o644)
                self.assertEqual(path.read_bytes(), b"untouched")

    def test_wrong_listener(self):
        for output in ["LISTEN 0 128 1.1.1.1:8388 0.0.0.0:* users:((pid=124,fd=5))",
                       "LISTEN 0 128 1.1.1.1:8389 0.0.0.0:* users:((pid=123,fd=5))"]:
            with patch.object(app, "run", side_effect=["active", "123", output]):
                self.assertFalse(app.healthy("1.1.1.1", 8388))

    def test_private_export(self):
        # Only exercise the file-writing helper against a private temporary directory.
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
            old = Path(tmp) / "FlyingFishCoveDNS.yaml"
            old.write_bytes(b"unrelated file")
            previous = os.umask(0o077)
            try:
                fake = types.SimpleNamespace(buffer=io.BytesIO(b"example YAML"))
                with patch.object(sys, "stdin", fake), contextlib.redirect_stdout(io.StringIO()), \
                        patch.object(os, "getuid", create=True, return_value=old.stat().st_uid):
                    exec(app.SAVE_YAML, {})
                target = Path(tmp) / "FlyingFishCoveDNS-2.yaml"
                self.assertEqual(target.read_bytes(), b"example YAML")
                self.assertEqual(old.read_bytes(), b"unrelated file")
                if os.name == "posix":
                    self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            finally:
                os.umask(previous)

    def test_ufw(self):
        with patch.object(app.shutil, "which", return_value="/usr/sbin/ufw"), \
                patch.object(app, "run", side_effect=["Status: active", ""]) as runner, \
                contextlib.redirect_stdout(io.StringIO()):
            app.firewall("1.1.1.1", 8388, True)
            runner.assert_not_called()
            app.firewall("1.1.1.1", 8388, False)
            runner.assert_called_with("ufw", "allow", "in", "proto", "tcp", "to",
                                      "1.1.1.1", "port", 8388, optional=True)


class SimulatedInstall(unittest.TestCase):
    """No root, external commands, host account, systemd, socket or network access."""

    def setUp(self):
        self.events = []
        self.rows = LINKS
        self.probes = [False, False, True]
        self.opts = argparse.Namespace(port=None, server=None, interface=None, source=None, no_ufw=True)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        base = root / "app"
        user = types.SimpleNamespace(pw_uid=999, pw_gid=base.parent.stat().st_gid or 995,
                                     pw_shell="/usr/sbin/nologin")
        self.stack.enter_context(patch.dict(sys.modules, {"pwd": types.SimpleNamespace(
            getpwnam=lambda _: user)}))
        self.output = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(patch.object(app.os, "chown", create=True))
        self.stack.enter_context(patch.object(app.platform, "machine", return_value="x86_64"))
        def staged(_, dest):
            (dest / "data").mkdir()
            (dest / "feiyu").write_bytes(b"placeholder")
        self.stack.enter_context(patch.multiple(
            app, BASE=base, BIN=base / "feiyu", CONF=base / "server.json",
            UNIT=root / "demo.service", check_owned=lambda *_: None,
            download=staged, choose_port=lambda _: 8388, run=self.run_fake,
            export_yaml=lambda _: "FlyingFishCoveDNS.yaml"))
        # Make accidental execution of a live command fail loudly.
        self.stack.enter_context(patch.object(app.subprocess, "run", side_effect=AssertionError))

    def run_fake(self, *args, **kwargs):
        self.events.append(args)
        if args[0] == "ip":
            return json.dumps(self.rows)
        if args[0] == app.BIN and args[1] == "init":
            app.CONF.write_text(args[args.index("-source") + 1])
        if args[0] == "runuser":
            self.assertEqual(args[2], "ffcdns")
            if "probe" in args:
                return "verified" if self.probes.pop(0) else None
        if args[0] == "getent" or args[:2] == ("systemctl", "cat"):
            return None
        if args[:2] == ("systemctl", "is-active"):
            return "active" if app.UNIT.exists() else None
        if args[:2] == ("systemctl", "is-enabled"):
            return "enabled"
        if args[:2] == ("systemctl", "show"):
            return "0" if ("systemctl", "disable", "--now", app.UNIT.name) in self.events else "123"
        if args[0] == "ss":
            return "LISTEN 0 128 1.1.1.1:8388 0.0.0.0:* users:((pid=123,fd=5))"
        return ""

    def test_install_second_tunnel(self):
        app.install(self.opts, None)
        self.assertEqual(app.CONF.read_text(), "2001:470::2")
        self.assertIn("WantedBy=multi-user.target", app.UNIT.read_text())
        self.assertIn(("systemctl", "enable", "--now", app.UNIT.name), self.events)
        self.assertNotIn("2001:470:", self.output.getvalue())

    def test_no_tunnel_no_changes(self):
        self.rows = [HOST]
        with self.assertRaises(app.InstallError):
            app.install(self.opts, None)
        self.assertTrue(all(call[0] == "ip" for call in self.events))
        self.assertFalse(app.BASE.exists())

    def test_probes_fail(self):
        self.probes = [False] * 4
        with self.assertRaises(app.InstallError):
            app.install(self.opts, None)
        self.assertIn(("userdel", "ffcdns"), self.events)
        self.assertFalse(app.BASE.exists())
        self.assertFalse(app.UNIT.exists())

    def test_late_rollback(self):
        with patch.object(app, "export_yaml", side_effect=app.InstallError("full disk")):
            with self.assertRaises(app.InstallError):
                app.install(self.opts, None)
        self.assertIn(("systemctl", "disable", "--now", app.UNIT.name), self.events)
        self.assertFalse(app.BASE.exists())
        self.assertFalse(app.UNIT.exists())

    def test_unmanaged_install(self):
        app.BASE.mkdir()
        app.CONF.write_bytes(b"untouched")
        with self.assertRaises(app.InstallError):
            app.install(self.opts, None)
        self.assertEqual(app.CONF.read_bytes(), b"untouched")
        self.assertNotIn(("userdel", "ffcdns"), self.events)

    def test_rerun_keeps_configuration(self):
        app.install(self.opts, None)
        original = app.CONF.read_bytes()
        self.events.clear()
        with patch.object(app, "existing", return_value=("1.1.1.1", 8388)):
            app.install(self.opts, None)
        self.assertEqual(app.CONF.read_bytes(), original)
        self.assertFalse(any("init" in call or "useradd" in call for call in self.events))

    def test_restore_stopped_unit(self):
        def fake(*args, **kwargs):
            if args[1] in ("is-active", "is-enabled"):
                return None
            return self.run_fake(*args, **kwargs)
        with patch.object(app, "run", side_effect=fake):
            with contextlib.ExitStack() as stack:
                app.preserve_state(stack)
        self.assertIn(("systemctl", "stop", app.UNIT.name), self.events)
        self.assertIn(("systemctl", "disable", app.UNIT.name), self.events)


if __name__ == "__main__":
    unittest.main()
