"""Regression coverage for adopting, restoring and managing legacy/iPhone listeners."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


def module(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


install = module("install-combined")
menu = module("manage-listeners")


class CombinedTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for key, name in {"CONFIG": "ios/config.json", "UNIT": "ios.service", "ANDROID_CONFIG": "legacy/config.json",
                          "LOCK": "ios.lock", "MENU": "bin/litron-menu", "NFT_FILE": "litron/udp-port-range.nft",
                          "ACME_DIR": "le", "UDPGW_BINARY": "bin/badvpn-udpgw"}.items():
            self.stack.enter_context(patch.object(install, key, self.root / name))
        self.source = self.root / "backup.json"
        self.source.write_text(json.dumps({"listen": ":36712", "cert": "chain", "key": "key", "auth":
                                          {"mode": "passwords", "config": ["test-only"]}}))
        self.chain = self.root / "chain"
        self.key = self.root / "key"
        self.chain.touch()
        self.key.touch()
        self.calls = []
        self.stack.enter_context(patch.object(install.sys, "platform", "linux"))
        self.stack.enter_context(patch.object(install.os, "geteuid", return_value=0))
        self.stack.enter_context(patch.object(install, "ensure_binary"))
        self.stack.enter_context(patch.object(install, "validate_certificate"))
        self.stack.enter_context(patch.object(install, "open_firewall"))
        self.stack.enter_context(patch.object(install, "checked", self.checked))
        self.stack.enter_context(patch.object(install.shutil, "which", lambda name: f"/usr/sbin/{name}"))
        self.ss_output = "pid=317,fd=4"
        self.stack.enter_context(patch.object(install, "build_udpgw", lambda: install.UDPGW_BINARY.touch()))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def checked(self, *args):
        self.calls.append(args)
        if "LoadState" in args:
            return "loaded" if (self.root / install.LEGACY).is_file() else "not-found"
        if "--version" in args:
            return "systemd 252"
        if "WorkingDirectory" in args:
            return str(self.root.resolve())
        if "MainPID" in args:
            return "317"
        if args[0] == "ss" and (("ss", "-H", "-lunp") == args[:3]):
            return self.ss_output
        if args[:3] in (("ss", "-H", "-ltn"), ("ss", "-H", "-ltnp")):
            return 'LISTEN 0 4096 127.0.0.1:7300 0.0.0.0:* users:(("badvpn-udpgw",pid=9,fd=3))'
        return ""

    def run_install(self, *args):
        argv = ["install-combined.py", "--hostname", "vpn.example.org", "--fullchain", str(self.chain),
                "--key", str(self.key), *args]
        with patch.object(install.sys, "argv", argv):
            install.main(combined=True)

    def test_restore_adopt_and_repeat(self):
        self.run_install("--check", "--legacy-config", str(self.source))
        self.assertFalse(install.MENU.exists())
        self.run_install("--legacy-config", str(self.source))
        files = (install.ANDROID_CONFIG, self.root / install.LEGACY, install.CONFIG, install.UNIT)
        contents = [p.read_bytes() for p in files]
        self.assertTrue(os.access(install.MENU, os.X_OK))
        self.assertTrue(Path(json.loads(contents[0])["key"]).samefile(self.key))
        self.run_install()
        self.assertEqual([p.read_bytes() for p in files], contents)
        self.assertNotIn(("systemctl", "restart", install.LEGACY), self.calls)

    def test_bad_backup_does_not_create_legacy_unit(self):
        self.key.unlink()
        with self.assertRaisesRegex(ValueError, "Legacy key file is missing"):
            self.run_install("--legacy-config", str(self.source))
        self.assertFalse((self.root / install.LEGACY).exists())

    def test_password_update_preserves_other_service_and_rolls_back(self):
        original = self.source.read_bytes()
        updated = json.loads(original)
        updated["auth"]["config"].append("replacement")
        with patch.object(menu, "output", return_value="active"), patch.object(menu.subprocess, "run") as restart:
            with patch.object(menu, "socket_ready", side_effect=ValueError("bind failed")):
                with self.assertRaisesRegex(ValueError, "bind failed"):
                    menu.mutate_passwords(install.LEGACY, self.source, original, updated)
            self.assertEqual(self.source.read_bytes(), original)
            self.assertEqual(restart.call_count, 2)
            self.assertTrue(all(c.args[0][-1] == install.LEGACY for c in restart.call_args_list))
        with patch.object(menu, "output", return_value="inactive"), patch.object(menu.subprocess, "run") as restart:
            menu.mutate_passwords(install.LEGACY, self.source, original, updated)
            restart.assert_not_called()
            self.assertEqual(json.loads(self.source.read_text()), updated)

    def test_install_enables_autorestart_and_watchdog(self):
        self.run_install("--legacy-config", str(self.source))
        for unit in (install.LEGACY, install.UNIT.name):
            dropin = self.root / f"{unit}.d" / "10-litron-autorestart.conf"
            self.assertIn("Restart=always", dropin.read_text())
            self.assertIn("StartLimitIntervalSec=0", dropin.read_text())
        self.assertIn(f"ExecStart={install.MENU} watchdog",
                      (self.root / f"{install.WATCHDOG}.service").read_text())
        self.assertIn(("systemctl", "enable", "--now", f"{install.WATCHDOG}.timer"), self.calls)
        reloads = self.calls.count(("systemctl", "daemon-reload"))
        self.run_install()
        self.assertEqual(self.calls.count(("systemctl", "daemon-reload")), reloads)

    def watchdog_run(self, active, enabled="enabled", held=False, bound=True):
        hold = self.root / "hold"
        if held:
            hold.mkdir(exist_ok=True)
            (hold / "ios.stopped").touch()
        config = self.root / "ios.json"
        config.write_text('{"listen": ":8443"}')
        def output(*args):
            if "LoadState" in args:
                return f"LoadState=loaded\nActiveState={active}\nUnitFileState={enabled}"
            return ""
        services = {"ios": ("litron-hysteria-ios.service", config)}
        ready = None if bound else ValueError("unbound")
        with patch.object(menu, "SERVICES", services), patch.object(menu, "HOLD_DIR", hold), \
                patch.object(menu, "output", output), patch.object(menu, "socket_ready", side_effect=ready), \
                patch.object(menu, "open", lambda *a: io.StringIO(), create=True), \
                patch.object(menu.fcntl, "flock"), patch.object(menu.subprocess, "run") as run:
            menu.watchdog()
        return [c.args[0] for c in run.call_args_list]

    def test_watchdog_restarts_down_or_unbound_listener(self):
        restart = [["systemctl", "restart", "litron-hysteria-ios.service"]]
        self.assertEqual(self.watchdog_run("inactive"), restart)
        self.assertEqual(self.watchdog_run("failed"), restart)
        self.assertEqual(self.watchdog_run("active", bound=False), restart)
        self.assertEqual(self.watchdog_run("active"), [])
        self.assertEqual(self.watchdog_run("activating"), [])
        self.assertEqual(self.watchdog_run("inactive", enabled="disabled"), [])
        self.assertEqual(self.watchdog_run("inactive", held=True), [])

    def test_menu_stop_holds_and_start_releases(self):
        hold = self.root / "hold"
        config = self.root / "ios.json"
        config.write_text('{"listen": ":8443"}')
        services = {"ios": ("litron-hysteria-ios.service", config)}
        with patch.object(menu, "SERVICES", services), patch.object(menu, "HOLD_DIR", hold), \
                patch.object(menu, "output", return_value="active"), patch.object(menu, "socket_ready"), \
                patch.object(menu.subprocess, "run"):
            menu.manage("ios", "stop")
            self.assertTrue((hold / "ios.stopped").exists())
            menu.manage("ios", "start")
            self.assertFalse((hold / "ios.stopped").exists())

    def test_dashboard_and_status_render_without_colour(self):
        config = self.root / "ios.json"
        config.write_text('{"listen": ":8443"}')
        def output(*args):
            if args[0] == "systemctl" and args[1] == "show":
                return ("LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMainPID=7\n"
                        "ActiveEnterTimestampMonotonic=0\nNRestarts=2\nMemoryCurrent=1048576\nRestart=always")
            if args[:2] == ("hostname", "-I"):
                return "203.0.113.5 2001:db8::1"
            return "vps"
        services = {"legacy": ("hysteria-server.service", config), "ios": ("litron-hysteria-ios.service", config)}
        buffer = io.StringIO()
        menu.set_color(False)
        with patch.object(menu, "SERVICES", services), patch.object(menu, "output", output), \
                patch.object(menu, "certificate_summary", return_value="vpn.example.org · valid until Feb 25 2027"), \
                contextlib.redirect_stdout(buffer):
            menu.dashboard()
            menu.manage("ios", "status")
        text = buffer.getvalue()
        self.assertNotIn("\033[", text)
        for expected in ("L I T R O N", "203.0.113.5", "Android", "iPhone", "● running", "UDP 8443",
                         "Auto-restart", "always", "1.0 MiB", "valid until"):
            self.assertIn(expected, text)
        self.assertEqual(menu.human_duration(90061), "1d 1h")
        self.assertEqual(menu.visible_len("\033[1mab\033[0m"), 2)

    def test_logs_are_formatted_and_secrets_never_shown(self):
        entry = lambda message: {"MESSAGE": message, "__REALTIME_TIMESTAMP": "1795794569000000"}
        secret = "hunter2-secret"
        self.assertIsNone(menu.format_log(entry(f"2026Z\033[36m [INFO] [config:{{Auth:{secret}}}] Server configuration loaded"), [secret]))
        connected = menu.format_log(entry("2026-11-27T17:16:51Z\033[36m [INFO] [src:203.0.113.9:27606] \033[0mClient connected"), [])
        self.assertIn("Client connected", connected)
        self.assertIn("src=203.0.113.9:27606", connected)
        self.assertIn("INFO", connected)
        as_bytes = list(f"x [WARN] leaked {secret}".encode())
        self.assertNotIn(secret, menu.format_log(entry(as_bytes), [secret]))
        self.assertIn("SYS", menu.format_log(entry("Started litron-hysteria-ios.service"), []))

    def test_logging_dropin_raises_level_and_filters_config_dump(self):
        unit = self.root / "ios.service"
        unit.write_text("[Service]\nExecStart=/usr/local/bin/hysteria --log-level warn -c %d/config.json server\n")
        dropin = install.logging_dropin("ios.service")
        self.assertIn("ExecStart=\nExecStart=/bin/bash -c", dropin)
        self.assertIn("/usr/local/bin/hysteria --log-level info -c %d/config.json server", dropin)
        self.assertIn('-v -e "Server configuration loaded"', dropin)
        self.assertIn('exec "$$0" "$$@" > >(', dropin)
        unit.write_text("[Service]\nExecStart=/usr/bin/other-daemon\n")
        self.assertIsNone(install.logging_dropin("ios.service"))

    def test_port_range_redirects_to_legacy_and_can_be_turned_off(self):
        self.run_install("--legacy-config", str(self.source))
        rules = install.NFT_FILE.read_text()
        self.assertIn('udp dport 10000-65000 redirect to :36712 comment "android"', rules)
        self.assertNotIn(":8443", rules, "by default both apps share the legacy listener's range")
        self.run_install("--port-range", "10000-50000", "--ios-port-range", "50001-65000")
        rules = install.NFT_FILE.read_text()
        self.assertIn('udp dport 10000-50000 redirect to :36712 comment "android"', rules)
        self.assertIn('udp dport 50001-65000 redirect to :8443 comment "iphone"', rules)
        self.assertIn('iifname != "lo"', rules)
        self.assertIn("delete table inet litron_udp", rules, "reloading must replace, not duplicate, the rules")
        unit = (self.root / install.PORT_RANGE_UNIT).read_text()
        self.assertIn(f"ExecStart=/usr/sbin/nft -f {install.NFT_FILE}", unit)
        self.assertIn(("systemctl", "enable", install.PORT_RANGE_UNIT), self.calls)
        self.run_install("--port-range", "off", "--ios-port-range", "50001-65000")
        self.assertNotIn(":36712", install.NFT_FILE.read_text())
        self.assertIn(":8443", install.NFT_FILE.read_text())
        with patch.object(install.subprocess, "run"):
            self.run_install("--port-range", "off", "--ios-port-range", "off")
        self.assertFalse(install.NFT_FILE.exists())
        self.assertFalse((self.root / install.PORT_RANGE_UNIT).exists())

    def test_port_range_validation(self):
        self.assertEqual(install.parse_port_range("20000-50000"), (20000, 50000))
        self.assertIsNone(install.parse_port_range("off"))
        for bad in ("50000-20000", "80-90000", "abc"):
            with self.assertRaises(ValueError):
                install.parse_port_range(bad)
        self.ss_output = ('UNCONN 0 0 *:36712 *:* users:(("hysteria",pid=1,fd=3))\n'
                          'UNCONN 0 0 *:51820 *:* users:(("wireguard",pid=2,fd=3))')
        with self.assertRaisesRegex(ValueError, "51820"):
            install.configure_port_range("10000-65000", 36712, 8443, check=True)
        with self.assertRaisesRegex(ValueError, "iPhone port"):
            install.configure_port_range("1024-9000", 36712, 8443, check=True)
        self.ss_output = ""
        with self.assertRaisesRegex(ValueError, "must not overlap"):
            install.configure_port_range("10000-50000", 36712, 8443, True, "45000-60000")
        with self.assertRaisesRegex(ValueError, "Android port"):
            install.configure_port_range("off", 36712, 8443, True, "30000-40000")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            install.configure_port_range("30000-40000", 36712, 8443, True, "off")
        self.assertIn("hops across UDP 20000-50000", out.getvalue())

    def test_obfs_applies_to_legacy_only_and_rolls_back(self):
        self.run_install("--legacy-config", str(self.source))
        self.run_install("--obfs", "secret-obfs")
        self.assertEqual(json.loads(install.ANDROID_CONFIG.read_text())["obfs"], "secret-obfs")
        self.assertNotIn("obfs", json.loads(install.CONFIG.read_text()))
        self.run_install("--obfs", "none")
        self.assertNotIn("obfs", json.loads(install.ANDROID_CONFIG.read_text()))
        with self.assertRaisesRegex(ValueError, "--obfs value"):
            install.apply_legacy_obfs("bad value!", check=False)
        before = install.ANDROID_CONFIG.read_bytes()
        with patch.object(install, "wait_for_socket", side_effect=ValueError("bind failed")), \
                patch.object(install.subprocess, "run"):
            with self.assertRaisesRegex(ValueError, "bind failed"):
                install.apply_legacy_obfs("another", check=False)
        self.assertEqual(install.ANDROID_CONFIG.read_bytes(), before)

    def test_uninstall_removes_litron_parts_and_keeps_legacy_by_default(self):
        self.run_install("--legacy-config", str(self.source))
        with patch.object(install.subprocess, "run") as run:
            with patch.object(install.sys, "argv", ["install-combined.py", "--uninstall", "--yes"]):
                install.main(combined=True)
        for path in (install.UNIT, install.CONFIG, install.MENU, install.NFT_FILE,
                     self.root / install.PORT_RANGE_UNIT, self.root / f"{install.WATCHDOG}.timer",
                     self.root / f"{install.LEGACY}.d" / "20-litron-logging.conf"):
            self.assertFalse(path.exists(), path)
        self.assertTrue((self.root / install.LEGACY).exists())
        self.assertTrue(install.ANDROID_CONFIG.exists())
        disabled = [c.args[0][-1] for c in run.call_args_list if c.args[0][:3] == ["systemctl", "disable", "--now"]]
        self.assertNotIn(install.LEGACY, disabled)
        with patch.object(install.subprocess, "run"):
            with patch.object(install.sys, "argv", ["install-combined.py", "--uninstall", "--remove-legacy", "--yes"]):
                install.main(combined=True)
        self.assertFalse((self.root / install.LEGACY).exists())
        self.assertTrue(install.ANDROID_CONFIG.exists(), "the legacy configuration is kept")

    def test_ios_listener_off_shares_the_legacy_listener_and_is_remembered(self):
        self.run_install("--legacy-config", str(self.source))
        self.assertTrue(install.UNIT.exists())
        with patch.object(install.subprocess, "run"):
            with patch.object(install.sys, "argv", ["install-combined.py", "--ios-listener", "off"]):
                install.main(combined=True)  # no hostname needed for the shared listener
        self.assertFalse(install.UNIT.exists())
        self.assertFalse(install.CONFIG.parent.exists())
        self.assertTrue(install.ios_listener_marker().exists())
        self.assertIn("udp dport 10000-65000 redirect to :36712", install.NFT_FILE.read_text())
        self.assertNotIn(":8443", install.NFT_FILE.read_text())
        self.assertTrue((self.root / f"{install.LEGACY}.d" / "10-litron-autorestart.conf").exists())
        # A plain rerun keeps it removed.
        self.run_install()
        self.assertFalse(install.UNIT.exists())
        with self.assertRaisesRegex(ValueError, "--ios-listener on"):
            self.run_install("--ios-port-range", "50001-65000")
        # Turning it back on restores the separate listener.
        self.run_install("--ios-listener", "on")
        self.assertTrue(install.UNIT.exists())
        self.assertFalse(install.ios_listener_marker().exists())

    def test_menu_shows_one_shared_listener_when_iphone_listener_is_absent(self):
        def output(*args):
            if args[:2] == ("systemctl", "show") and "LoadState" in args:
                loaded = "loaded" if args[2] == "hysteria-server.service" else "not-found"
                return f"LoadState={loaded}\nActiveState=active\nActiveEnterTimestampMonotonic=0"
            return ""
        with patch.object(menu, "output", output):
            self.assertEqual(menu.active_listeners(), ["legacy"])
            self.assertEqual(menu.display_name("legacy"), "Shared")

    def test_udp_gateway_runs_on_localhost_and_can_be_turned_off(self):
        self.run_install("--legacy-config", str(self.source))
        unit = (self.root / install.UDPGW_UNIT).read_text()
        self.assertIn("--listen-addr 127.0.0.1:7300", unit)
        self.assertIn("DynamicUser=yes", unit)
        self.assertIn("Restart=always", unit)
        self.assertTrue(install.UDPGW_BINARY.exists())
        self.assertIn(("systemctl", "enable", install.UDPGW_UNIT), self.calls)
        with patch.object(install.subprocess, "run"):
            self.run_install("--udpgw", "off")
        self.assertFalse((self.root / install.UDPGW_UNIT).exists())

    def test_udp_gateway_refuses_a_port_owned_by_something_else(self):
        original = self.checked
        def busy(*args):
            if args[:3] == ("ss", "-H", "-ltnp"):
                return 'LISTEN 0 128 127.0.0.1:7300 0.0.0.0:* users:(("other",pid=5,fd=3))'
            return original(*args)
        with patch.object(install, "checked", busy):
            with self.assertRaisesRegex(ValueError, "already in use"):
                install.configure_udpgw("on", check=True)


if __name__ == "__main__":
    unittest.main()
