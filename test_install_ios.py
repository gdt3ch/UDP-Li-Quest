"""Exercise installer orchestration with a temporary filesystem and simulated Linux services."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("installer", Path(__file__).with_name("install-ios.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallerTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name, path in {"CONFIG": "ios/config.json", "UNIT": "ios.service", "ACME_DIR": "le",
                           "LOCK": "lock", "ANDROID_CONFIG": "android.json"}.items():
            self.stack.enter_context(patch.object(installer, name, root / path))
        installer.ANDROID_CONFIG.write_text('{"obfs":"existing","acl":"/srv/acl"}')
        self.commands = []
        self.started = False
        self.busy_http = False
        self.stack.enter_context(patch.object(installer, "checked", self.checked))
        self.stack.enter_context(patch.object(installer, "validate_certificate"))
        self.stack.enter_context(patch.object(installer.shutil, "which", return_value="/usr/bin/tool"))
        self.stack.enter_context(patch.object(installer.subprocess, "run", self.run_command))
        self.stack.enter_context(patch.object(installer.os, "geteuid", return_value=0))
        self.stack.enter_context(patch.object(installer.sys, "platform", "linux"))

    def checked(self, *args):
        self.commands.append(args)
        if args[:2] == ("systemctl", "--version"):
            return "systemd 252"
        if args[0] == installer.BINARY:
            return "hysteria version v1.3.5"
        if args[:2] == ("systemctl", "list-unit-files"):
            return "certbot.timer enabled"
        if args[:2] == ("systemctl", "start"):
            self.started = True
        if "MainPID" in args:
            return "223"
        if args[:2] == ("ufw", "status"):
            return "Status: active"
        if args[0] == "ss":
            if ":80" in args[-1]:
                return "busy" if self.busy_http else ""
            return "users:((hysteria,pid=223,fd=4))" if self.started else ""
        return ""

    def run_command(self, args, **kwargs):
        self.commands.append(tuple(args))
        if args[0] == "certbot":
            lineage = installer.ACME_DIR / "live/vpn.example.org"
            lineage.mkdir(parents=True)
            for name in ["fullchain.pem", "privkey.pem"]:
                (lineage / name).touch()

    def install(self, *extra):
        args = ["installer", "--hostname", "vpn.example.org", "--email", "admin@example.org", *extra]
        with patch.object(installer.sys, "argv", args), contextlib.redirect_stdout(io.StringIO()):
            installer.main()

    def test_install_and_repeat(self):
        self.install("--check")
        self.assertFalse(installer.CONFIG.exists())
        self.install()
        config = installer.CONFIG.read_bytes()
        self.assertNotIn("obfs", json.loads(config))
        self.assertEqual(json.loads(config)["acl"], "/srv/acl")
        self.assertEqual(installer.CONFIG.stat().st_mode & 0o777, 0o600)
        self.install()
        self.assertEqual(installer.CONFIG.read_bytes(), config)
        self.assertEqual(sum(c[0] == "certbot" for c in self.commands), 1)
        self.assertIn(("ufw", "allow", "8443/udp"), self.commands)
        self.assertTrue((installer.ACME_DIR / "renewal-hooks/deploy/litron-hysteria-ios").is_file())

    def test_busy_http_selects_webroot_only_when_provided(self):
        self.busy_http = True
        with self.assertRaisesRegex(ValueError, "TCP 80"):
            self.install()
        self.assertFalse(installer.CONFIG.exists())
        self.install("--webroot", str(installer.ANDROID_CONFIG.parent))
        self.assertTrue(any("--webroot" in c for c in self.commands if c[0] == "certbot"))


if __name__ == "__main__":
    unittest.main()
