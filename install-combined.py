#!/usr/bin/env python3
"""Install a second Hysteria v1 listener alongside an existing UDP Li-Quest service."""
import argparse
import contextlib
import hashlib
import platform
import tempfile
import urllib.request
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

BINARY = Path("/usr/local/bin/hysteria")
CONFIG = Path("/etc/litron-hysteria-ios/config.json")
UNIT = Path("/etc/systemd/system/litron-hysteria-ios.service")
ANDROID_CONFIG = Path("/etc/hysteria/config.json")
ACME_DIR = Path("/etc/letsencrypt")
LOCK = Path("/run/lock/litron-hysteria-ios.lock")
# Android "UDP Custom" clients may dial any port in a range; nftables sends it to the legacy listener.
PORT_RANGE_UNIT = "litron-udp-port-range.service"
NFT_TABLE = "litron_udp"
NFT_FILE = Path("/etc/litron/udp-port-range.nft")
DEFAULT_PORT_RANGE = "10000-65000"
# badvpn-udpgw: the Android app (and SSH clients) carry UDP to 127.0.0.1:7300 through the
# tunnel; the server-side gateway sends it on as real UDP. Pinned to the final upstream release.
UDPGW_BINARY = Path("/usr/local/bin/badvpn-udpgw")
UDPGW_UNIT = "litron-udpgw.service"
UDPGW_LISTEN = "127.0.0.1:7300"
UDPGW_COMMIT = "752c6b492bc6866e8af8313a6e348d5e0370fe1f"  # badvpn 1.999.130
UDPGW_SHA256 = "c57d3ca83400dafffe95cd12ebe2238ea3950a4d24e2cf905179db6746548ac1"
# Off by default: iPhone builds 7+ send obfs and share the legacy listener and its range.
DEFAULT_IOS_PORT_RANGE = "off"
# The Android app always hops across this range (UDPTunnel.java).
ANDROID_HOP_RANGE = (20000, 50000)


def _style(code):
    human = sys.stdout.isatty() or os.environ.get("SSH_CONNECTION") or os.environ.get("FORCE_COLOR")
    return code if human and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb" else ""


BOLD, DIM, GREEN, CYAN, MAGENTA, RESET = (_style(c) for c in
    ("\033[1m", "\033[2m", "\033[92m", "\033[96m", "\033[95m", "\033[0m"))


def print_banner(subtitle):
    # Same look as litron-menu: gradient wordmark in a 60-column box.
    width = 60
    shades = [_style("\033[1;38;5;%dm" % n) for n in (201, 165, 129, 99, 69, 45)]
    mark = " ".join(shade + ch + RESET for shade, ch in zip(shades, "LITRON"))
    lines = [f"{mark}   {DIM}│{RESET}  {BOLD}{subtitle}{RESET}",
             f"{DIM}Hysteria v1 listeners  ·  Android + iPhone{RESET}"]
    print(f"{CYAN}╭{'─' * (width - 2)}╮{RESET}")
    for line in lines:
        bare = re.sub(r"\033\[[0-9;]*m", "", line)
        print(f"{CYAN}│{RESET} {line}{' ' * (width - 4 - len(bare))} {CYAN}│{RESET}")
    print(f"{CYAN}╰{'─' * (width - 2)}╯{RESET}")


def done(message):
    print(f"{GREEN}✔{RESET} {message}")


def checked(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()


def validate_certificate(host, chain, key):
    # verify reads the leaf first and uses the rest of the PEM bundle as intermediates.
    names = checked("openssl", "x509", "-in", chain, "-noout", "-ext", "subjectAltName")
    if "DNS:" not in names:
        raise ValueError("The leaf certificate must contain a DNS Subject Alternative Name.")
    checked("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", host,
            "-untrusted", chain, chain)
    cert_public_key = checked("openssl", "x509", "-in", chain, "-pubkey", "-noout")
    key_public_key = checked("openssl", "pkey", "-in", key, "-passin", "pass:", "-pubout")
    if cert_public_key != key_public_key:
        raise ValueError("The private key does not match the certificate.")


def make_config(original, port, password):
    # Retain the operator's ACL, resolver, outbound proxy and binding settings.
    config = dict(original)
    for field in ("acme", "obfs", "alpn", "prometheus_listen"):
        config.pop(field, None)
    config.update(listen=f":{port}", protocol="udp", disable_udp=False,
                  cert="fullchain.pem", key="privkey.pem",
                  auth={"mode": "passwords", "config": [password]})
    return config


def service_text(chain, key, original_dir):
    # Credential files are copied by systemd at start, including renewed certificates.
    return f"""[Unit]
Description=Litron iPhone Hysteria v1 listener
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
WorkingDirectory={original_dir}
LoadCredential=config.json:{CONFIG}
LoadCredential=fullchain.pem:{chain}
LoadCredential=privkey.pem:{key}
ExecStart={BINARY} --log-level warn -c %d/config.json server
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"""


def open_firewall(port, protocol):
    rule = f"{port}/{protocol}"
    if shutil.which("ufw") and "Status: active" in checked("ufw", "status"):
        checked("ufw", "allow", rule)
        print(f"UFW allows {rule}.")
    elif shutil.which("firewall-cmd") and subprocess.run(
        ["firewall-cmd", "--state"], capture_output=True
    ).returncode == 0:
        # Follow the interface that actually carries the default IPv4 route.
        route = checked("ip", "-4", "route", "get", "1.1.1.1").split()
        interface = route[route.index("dev") + 1]
        zone = subprocess.run(["firewall-cmd", "--get-zone-of-interface", interface],
                              text=True, capture_output=True)
        name = zone.stdout.strip()
        if zone.returncode or name in ("", "no zone"):
            name = checked("firewall-cmd", "--get-default-zone")
        for permanent in ([], ["--permanent"]):
            checked("firewall-cmd", "--zone", name, *permanent, "--add-port", rule)
        print(f"firewalld zone {name} allows {rule}.")
    else:
        print(f"No active UFW or firewalld detected. Check any custom rules for {rule}.")


def configure_acme(args, lineage):
    if not shutil.which("certbot"):
        if not shutil.which("apt-get"):
            raise ValueError("Install Certbot or provide --fullchain and --key.")
        subprocess.run(["apt-get", "update"], check=True)
        subprocess.run(["apt-get", "install", "-y", "certbot"], check=True)
    if not (lineage / "fullchain.pem").exists():
        if args.webroot:
            if not args.webroot.is_dir():
                raise ValueError("--webroot must name the existing site's HTTP document root.")
            challenge = ["--webroot", "-w", str(args.webroot)]
        else:
            if checked("ss", "-H", "-ltn", "sport = :80"):
                raise ValueError("TCP 80 is occupied. Use --webroot PATH for an HTTP site or supply an existing certificate.")
            challenge = ["--standalone"]
        email = args.email
        if not email and sys.stdin.isatty():
            email = input("Email for Let's Encrypt registration: ").strip()
        if not email or "@" not in email:
            raise ValueError("Provide --email for Let's Encrypt registration.")
        open_firewall(80, "tcp")
        subprocess.run(["certbot", "certonly", *challenge, "--non-interactive", "--agree-tos",
                        "--email", email, "--cert-name", args.hostname, "-d", args.hostname], check=True)
    # Debian's packaged timer or the equivalent snap timer runs certbot renew.
    timers = checked("systemctl", "list-unit-files", "--type=timer", "--no-legend")
    for timer in ("certbot.timer", "snap.certbot.renew.timer"):
        if any(line.split()[0] == timer for line in timers.splitlines() if line.split()):
            checked("systemctl", "enable", "--now", timer)
            break
    else:
        raise ValueError("No supported Certbot renewal timer found. Install the Certbot systemd timer and rerun.")
    hook = ACME_DIR / "renewal-hooks/deploy/litron-hysteria-ios"
    hook.parent.mkdir(parents=True, exist_ok=True)
    content = ("#!/bin/sh\n" + f'[ "$RENEWED_LINEAGE" = "{lineage}" ] || exit 0\n'
               + f"systemctl try-restart {UNIT.name}\n")
    if hook.exists() and hook.read_text() != content:
        raise ValueError(f"An existing renewal hook differs: {hook}")
    if not hook.exists():
        with hook.open("x") as stream:
            stream.write(content)
    hook.chmod(0o755)
    if getattr(args, "legacy_config", None) or checked("systemctl", "show", LEGACY, "-p", "LoadState", "--value") == "loaded":
        legacy_hook = ACME_DIR / "renewal-hooks/deploy/litron-hysteria-legacy"
        legacy_content = ("#!/bin/sh\n" + f'[ "$RENEWED_LINEAGE" = "{lineage}" ] || exit 0\n'
                          + f"systemctl try-restart {LEGACY}\n")
        if legacy_hook.exists() and legacy_hook.read_text() != legacy_content:
            raise ValueError(f"An existing renewal hook differs: {legacy_hook}")
        if not legacy_hook.exists():
            with legacy_hook.open("x") as stream:
                stream.write(legacy_content)
        legacy_hook.chmod(0o755)


def owns_socket(port, unit=None):
    pid = checked("systemctl", "show", unit or UNIT.name, "-p", "MainPID", "--value")
    return pid.isdigit() and pid != "0" and f"pid={pid}," in checked("ss", "-H", "-lunp", f"sport = :{port}")


def wait_for_socket(port, unit=None):
    for _ in range(30):
        if owns_socket(port, unit):
            return
        time.sleep(0.25)
    raise ValueError(f"The service did not bind UDP {port}. Check journalctl -u {unit or UNIT.name}")


LEGACY = "hysteria-server.service"
MENU = Path("/usr/local/sbin/litron-menu")
DIGEST = {
    "amd64": "41dc8bc3fff6fc1f031666eb294f10b481b80b66229d7c6aca88398d0fba839d",
    "arm64": "702cd2f3f7bb1d00d463ece4547b6a80de85aa4f6fa8fd1dc7ebd87eb0e2c7b9",
}


def ensure_binary(check):
    if BINARY.exists():
        if not re.search(r"\bv?1\.\d+\.\d+", checked(BINARY, "--version")):
            raise ValueError("Existing Hysteria executable is not v1.")
        return
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not arch:
        raise ValueError("Install a Hysteria v1 binary for this architecture first.")
    if check:
        print(f"Would install pinned Hysteria v1.3.5 for {arch}.")
        return
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/apernet/hysteria/releases/download/v1.3.5/hysteria-linux-{arch}"
    with tempfile.NamedTemporaryFile(dir=BINARY.parent) as tmp:
        digest = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=60) as response:
            for chunk in iter(lambda: response.read(1024*1024), b""):
                tmp.write(chunk)
                digest.update(chunk)
        if digest.hexdigest() != DIGEST[arch]:
            raise ValueError("Downloaded Hysteria binary failed its pinned checksum.")
        tmp.flush()
        os.fchmod(tmp.fileno(), 0o755)
        os.link(tmp.name, BINARY)


def prepare_legacy(args):
    unit_path = UNIT.parent / LEGACY
    try:
        state = checked("systemctl", "show", LEGACY, "-p", "LoadState", "--value")
    except subprocess.CalledProcessError as error:
        if error.output.strip() != "not-found":
            raise
        state = "not-found"
    if state == "loaded":
        if args.legacy_config:
            raise ValueError("Legacy service already installed. Omit --legacy-config to adopt it.")
        original = json.loads(ANDROID_CONFIG.read_text())
        if int(original["listen"].rsplit(":", 1)[1]) == args.port:
            raise ValueError("The iPhone port conflicts with the legacy listener.")
        working_dir = checked("systemctl", "show", LEGACY, "-p", "WorkingDirectory", "--value") or "/"
        ensure_binary(args.check)
        if not args.check:
            checked("systemctl", "enable", "--now", LEGACY)
            wait_for_socket(int(original["listen"].rsplit(":", 1)[1]), LEGACY)
        print("Adopting the existing legacy service.")
        return original, working_dir
    if state != "not-found" or unit_path.exists() or unit_path.is_symlink():
        raise ValueError(f"Inspect {LEGACY} before continuing (LoadState={state}).")
    source = args.legacy_config or ANDROID_CONFIG
    if not source.is_file():
        raise ValueError("Fresh host: supply --legacy-config /path/to/saved/config.json and its certificate/key files.")
    if ANDROID_CONFIG.exists() and source.resolve() != ANDROID_CONFIG.resolve():
        raise ValueError("An existing legacy configuration already occupies the install path.")
    original = json.loads(source.read_text())
    # When moving a JSON file preserve relative resource references.
    for key in ("cert", "key", "acl", "mmdb"):
        if key in ("cert", "key") and not original.get(key):
            raise ValueError("Legacy restore requires its original TLS certificate and private key.")
        if original.get(key):
            resource = (source.parent.resolve() / original[key])
            if not resource.is_file():
                raise ValueError(f"Legacy {key} file is missing: {resource}")
            original[key] = str(resource)
    listen = original.get("listen", "")
    try:
        port = int(listen.rsplit(":", 1)[1])
    except (AttributeError, IndexError, ValueError):
        raise ValueError("Legacy config requires a listen address and UDP port.") from None
    if not 1 <= port <= 65535 or port == args.port:
        raise ValueError("Legacy and iPhone listeners require different valid UDP ports.")
    if checked("ss", "-H", "-lun", f"sport = :{port}"):
        raise ValueError(f"Legacy port {port} is already occupied.")
    wd = source.parent.resolve()
    if not re.fullmatch(r"/[A-Za-z0-9_./-]*", str(wd)):
        raise ValueError("Use a legacy configuration directory without whitespace or systemd specifiers.")
    ensure_binary(args.check)
    if args.check:
        print(f"Would restore {LEGACY} on UDP {port}.")
        return original, str(wd)
    ANDROID_CONFIG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    created_config = False
    created_unit = False
    try:
        if not ANDROID_CONFIG.exists():
            with ANDROID_CONFIG.open("x") as out:
                created_config = True
                os.fchmod(out.fileno(), 0o600)
                json.dump(original, out, indent=2)
        with unit_path.open("x") as out:
            created_unit = True
            out.write(f"""[Unit]
Description=Litron legacy Hysteria v1
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory={wd}
ExecStart={BINARY} --log-level warn -c {ANDROID_CONFIG} server
NoNewPrivileges=yes
ProtectSystem=strict
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
""")
        checked("systemctl", "daemon-reload")
        checked("systemctl", "start", LEGACY)
        wait_for_socket(port, LEGACY)
        checked("systemctl", "enable", LEGACY)
        open_firewall(port, "udp")
    except BaseException:
        if created_unit:
            subprocess.run(["systemctl", "disable", "--now", LEGACY], capture_output=True)
            unit_path.unlink(missing_ok=True)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
        if created_config:
            ANDROID_CONFIG.unlink(missing_ok=True)
        raise
    print(f"Restored {LEGACY} on UDP {port}.")
    return original, str(wd)


def install_menu(check):
    source = Path(__file__).resolve().with_name("manage-listeners.py")
    contents = source.read_bytes()
    if MENU.is_symlink() or (MENU.exists() and not MENU.read_bytes().startswith(MENU_MARKER)):
        raise ValueError(f"An unrelated file already occupies {MENU}.")
    if not contents.startswith(MENU_MARKER):
        raise ValueError("Missing or invalid companion management script.")
    if not check:
        MENU.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=MENU.parent, delete=False) as tmp:
            try:
                tmp.write(contents)
                tmp.flush()
                os.fchmod(tmp.fileno(), 0o755)
                os.replace(tmp.name, MENU)
            finally:
                Path(tmp.name).unlink(missing_ok=True)


AUTORESTART = """# Managed by the Litron listener installer.
[Unit]
# Never stop retrying after repeated crashes.
StartLimitIntervalSec=0

[Service]
Restart=always
RestartSec=3
"""
WATCHDOG = "litron-listeners-watchdog"


def write_managed(path, content):
    # Rewrite only files owned by this installer, and report whether anything changed.
    if path.is_symlink():
        raise ValueError(f"Refusing to replace symbolic link {path}.")
    if path.exists():
        if path.read_text() == content:
            return False
        if not path.read_text().startswith("# Managed by the Litron listener installer."):
            raise ValueError(f"An unrelated file already occupies {path}.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(content)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    return True


# Hysteria v1 logs its whole configuration, passwords included, in this startup line.
SECRET_LOG_LINE = "Server configuration loaded"
# v1 announces v2 releases at every start; it is noise for these listeners.
NOISY_LOG_LINE = "New version available"


def logging_dropin(unit):
    """Run the listener at info level so connections are logged, without its config dump.

    bash execs Hysteria in place, so systemd's MainPID stays the Hysteria process.
    Hysteria logs to stdout; both stdout and stderr pass through the filter.
    """
    fragment = UNIT.parent / unit
    try:
        fragment = Path(checked("systemctl", "show", unit, "-p", "FragmentPath", "--value") or fragment)
    except subprocess.CalledProcessError:
        pass
    try:
        lines = [l for l in fragment.read_text().splitlines() if l.startswith("ExecStart=")]
    except OSError:
        return None
    command = lines[-1][len("ExecStart="):].strip() if lines else ""
    if not command or "hysteria" not in command.split()[0] or "'" in command:
        return None  # an unfamiliar unit; leave its logging alone
    if re.search(r"--log-level[= ]\S+", command):
        command = re.sub(r"--log-level[= ]\S+", "--log-level info", command)
    else:
        first, _, rest = command.partition(" ")
        command = f"{first} --log-level info {rest}".strip()
    filters = " ".join(f'-e "{line}"' for line in (SECRET_LOG_LINE, NOISY_LOG_LINE))
    script = f'exec "$$0" "$$@" > >(exec grep --line-buffered -v {filters}) 2>&1'
    return ("# Managed by the Litron listener installer.\n"
            "# Log connections (info level) but drop the startup line that contains passwords.\n"
            "[Service]\nExecStart=\n"
            f"ExecStart=/bin/bash -c '{script}' {command}\n")


def install_autorestart(units, watchdog, ports=None):
    """Make systemd restart each listener whenever it exits, and optionally run a health watchdog."""
    changed = False
    relog = []
    for unit in units:
        changed |= write_managed(UNIT.parent / f"{unit}.d" / "10-litron-autorestart.conf", AUTORESTART)
        dropin = logging_dropin(unit)
        if dropin and write_managed(UNIT.parent / f"{unit}.d" / "20-litron-logging.conf", dropin):
            changed = True
            relog.append(unit)
    if watchdog:
        changed |= write_managed(UNIT.parent / f"{WATCHDOG}.service", f"""# Managed by the Litron listener installer.
[Unit]
Description=Restart stopped or unbound Litron listeners

[Service]
Type=oneshot
ExecStart={MENU} watchdog
""")
        changed |= write_managed(UNIT.parent / f"{WATCHDOG}.timer", f"""# Managed by the Litron listener installer.
[Unit]
Description=Check Litron listeners every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
""")
    if changed:
        checked("systemctl", "daemon-reload")
    for unit in relog:
        # The new log level takes effect on restart; this briefly drops that listener's sessions.
        checked("systemctl", "try-restart", unit)
        if ports and ports.get(unit):
            wait_for_socket(ports[unit], unit)
    if watchdog:
        checked("systemctl", "enable", "--now", f"{WATCHDOG}.timer")


def ios_listener_marker():
    # Records "--ios-listener off" so later reruns keep the separate iPhone listener removed.
    return NFT_FILE.parent / "ios-listener-disabled"


def remove_ios_listener():
    """Remove the separate iPhone listener; the shared legacy listener serves iPhone builds 7+."""
    subprocess.run(["systemctl", "disable", "--now", UNIT.name], capture_output=True)
    UNIT.unlink(missing_ok=True)
    directory = UNIT.parent / f"{UNIT.name}.d"
    for name in ("10-litron-autorestart.conf", "20-litron-logging.conf"):
        (directory / name).unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        directory.rmdir()
    shutil.rmtree(CONFIG.parent, ignore_errors=True)
    (ACME_DIR / "renewal-hooks/deploy/litron-hysteria-ios").unlink(missing_ok=True)
    checked("systemctl", "daemon-reload")
    marker = ios_listener_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("# Managed by the Litron listener installer. Rerun with --ios-listener on to restore.\n")
    done(f"Removed the separate iPhone listener ({UNIT.name}); iPhone builds 7+ use the shared listener.")


def build_udpgw():
    """Build only udpgw from the pinned, checksum-verified badvpn release."""
    if not shutil.which("apt-get"):
        raise ValueError("Install badvpn-udpgw manually at /usr/local/bin/badvpn-udpgw (no apt-get found).")
    missing = [pkg for pkg, tool in (("cmake", "cmake"), ("build-essential", "gcc")) if not shutil.which(tool)]
    if missing:
        subprocess.run(["apt-get", "install", "-y", *missing], check=True)
    url = f"https://github.com/ambrop72/badvpn/archive/{UDPGW_COMMIT}.tar.gz"
    with tempfile.TemporaryDirectory() as work:
        archive = Path(work) / "badvpn.tar.gz"
        digest = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as out:
            for chunk in iter(lambda: response.read(1024 * 1024), b""):
                out.write(chunk)
                digest.update(chunk)
        if digest.hexdigest() != UDPGW_SHA256:
            raise ValueError("Downloaded badvpn source failed its pinned checksum.")
        subprocess.run(["tar", "-xzf", str(archive), "-C", work], check=True)
        source = Path(work) / f"badvpn-{UDPGW_COMMIT}"
        build = Path(work) / "build"
        build.mkdir()
        subprocess.run(["cmake", str(source), "-DBUILD_NOTHING_BY_DEFAULT=1", "-DBUILD_UDPGW=1",
                        "-DCMAKE_BUILD_TYPE=Release"], cwd=build, check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["make", f"-j{os.cpu_count() or 1}"], cwd=build, check=True, stdout=subprocess.DEVNULL)
        shutil.copy2(build / "udpgw" / "badvpn-udpgw", UDPGW_BINARY)
        UDPGW_BINARY.chmod(0o755)


def configure_udpgw(mode, check):
    """Run (or remove) the UDP gateway that clients reach at 127.0.0.1:7300 through the tunnel."""
    unit_path = UNIT.parent / UDPGW_UNIT
    if mode == "off":
        if unit_path.exists() and not check:
            subprocess.run(["systemctl", "disable", "--now", UDPGW_UNIT], capture_output=True)
            unit_path.unlink(missing_ok=True)
            checked("systemctl", "daemon-reload")
            done("Removed the UDP gateway.")
        return
    host, port = UDPGW_LISTEN.rsplit(":", 1)
    busy = checked("ss", "-H", "-ltnp", f"sport = :{port}")
    if busy and "badvpn-udpgw" not in busy:
        raise ValueError(f"TCP {UDPGW_LISTEN} is already in use by another program; pass --udpgw off.")
    if check:
        print(("Would build badvpn-udpgw and run" if not UDPGW_BINARY.exists() else "Would run")
              + f" the UDP gateway on {UDPGW_LISTEN}.")
        return
    if not UDPGW_BINARY.exists():
        build_udpgw()
    changed = write_managed(unit_path, f"""# Managed by the Litron listener installer.
[Unit]
Description=Litron UDP gateway (badvpn-udpgw) for UDP carried through the tunnel
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
ExecStart={UDPGW_BINARY} --listen-addr {UDPGW_LISTEN} --max-clients 1000 --max-connections-for-client 64 --loglevel warning
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
""")
    if changed:
        checked("systemctl", "daemon-reload")
        checked("systemctl", "enable", UDPGW_UNIT)
        checked("systemctl", "restart", UDPGW_UNIT)
    else:
        checked("systemctl", "enable", "--now", UDPGW_UNIT)
    for _ in range(20):
        if f":{port}" in checked("ss", "-H", "-ltn", f"sport = :{port}"):
            break
        time.sleep(0.25)
    else:
        raise ValueError(f"The UDP gateway did not start on {UDPGW_LISTEN}. Check journalctl -u {UDPGW_UNIT}")
    done(f"UDP gateway running on {UDPGW_LISTEN} (UDP from Android and SSH clients).")


def shared_only(args, original):
    """--ios-listener off: one legacy listener and one port range serve both apps."""
    legacy_port = listener_port_of(original)
    if args.check:
        if UNIT.exists():
            print(f"Would remove the separate iPhone listener ({UNIT.name}).")
        apply_legacy_obfs(args.obfs, True)
        if legacy_port:
            configure_port_range(args.port_range, legacy_port, 0, True, "off", shared=True)
        configure_udpgw(args.udpgw, True)
        return
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if UNIT.exists() or CONFIG.parent.exists() or not ios_listener_marker().exists():
            remove_ios_listener()
        install_autorestart([LEGACY], watchdog=True, ports={LEGACY: legacy_port} if legacy_port else None)
        apply_legacy_obfs(args.obfs, False)
        if legacy_port:
            configure_port_range(args.port_range, legacy_port, 0, False, "off", shared=True)
        configure_udpgw(args.udpgw, False)
    print()
    done(f"One listener ({LEGACY}, UDP {legacy_port}) serves Android and iPhone.")
    done(f"Manage it: {BOLD}sudo {MENU}{RESET}")


def listener_port_of(config):
    try:
        return int(config["listen"].rsplit(":", 1)[1])
    except (KeyError, IndexError, ValueError, AttributeError):
        return None


def parse_port_range(text):
    """Return (first, last), or None for "off"."""
    if text.strip().lower() in ("off", "none", "no"):
        return None
    match = re.fullmatch(r"(\d{4,5})[-:](\d{4,5})", text.strip())
    if not match:
        raise ValueError("Use --port-range FIRST-LAST (e.g. 10000-65000) or --port-range off.")
    first, last = int(match[1]), int(match[2])
    if not 1024 <= first < last <= 65535:
        raise ValueError("The port range must be within 1024-65535 and FIRST must be below LAST.")
    return first, last


def port_range_rules(ranges):
    """ranges: [(label, first, last, target)] -> nftables file content."""
    lines = "\n".join(f"\t\tiifname != \"lo\" udp dport {first}-{last} redirect to :{target} comment \"{label}\""
                      for label, first, last, target in ranges)
    summary = "\n".join(f"#   {label}: UDP {first}-{last} -> {target}" for label, first, last, target in ranges)
    return f"""# Managed by the Litron listener installer.
# Clients may connect to any port in a listener's range; it is redirected to that listener.
{summary}
# Only new flows are redirected, so replies to the server's own outbound UDP are unaffected.
table inet {NFT_TABLE}
delete table inet {NFT_TABLE}
table inet {NFT_TABLE} {{
	chain prerouting {{
		type nat hook prerouting priority dstnat; policy accept;
{lines}
	}}
}}
"""


def other_udp_listeners(first, last, allowed):
    """Ports in the range held by something other than Hysteria (which would become unreachable)."""
    busy = set()
    for line in checked("ss", "-H", "-lunp").splitlines():
        fields = line.split()
        if len(fields) < 4 or '"hysteria"' in line:
            continue
        try:
            port = int(fields[3].rsplit(":", 1)[1])
        except (IndexError, ValueError):
            continue
        if first <= port <= last and port not in allowed:
            busy.add(port)
    return sorted(busy)


def configure_port_range(spec, legacy_port, ios_port, check, ios_spec="off", shared=False):
    """Install, update or remove the per-listener UDP port-range redirects."""
    unit_path = UNIT.parent / PORT_RANGE_UNIT
    ranges = []
    android = parse_port_range(spec)
    iphone = parse_port_range(ios_spec)
    if android:
        if android[0] <= ios_port <= android[1]:
            raise ValueError(f"The iPhone port {ios_port} must stay outside the Android range {android[0]}-{android[1]}.")
        if not (android[0] <= ANDROID_HOP_RANGE[0] and ANDROID_HOP_RANGE[1] <= android[1]):
            print(f"Note: the Android app hops across UDP {ANDROID_HOP_RANGE[0]}-{ANDROID_HOP_RANGE[1]}; "
                  "ports outside --port-range will not reach the Android listener.")
        ranges.append(("android", android[0], android[1], legacy_port))
    if iphone:
        if android and not (iphone[1] < android[0] or android[1] < iphone[0]):
            raise ValueError("The Android and iPhone port ranges must not overlap.")
        if iphone[0] <= legacy_port <= iphone[1]:
            raise ValueError(f"The Android port {legacy_port} must stay outside the iPhone range.")
        ranges.append(("iphone", iphone[0], iphone[1], ios_port))
    if not ranges:
        if unit_path.exists() and not check:
            subprocess.run(["systemctl", "disable", "--now", PORT_RANGE_UNIT], capture_output=True)
            unit_path.unlink(missing_ok=True)
            NFT_FILE.unlink(missing_ok=True)
            checked("systemctl", "daemon-reload")
            done("Removed the UDP port-range redirects.")
        return None
    for _, first, last, _ in ranges:
        busy = other_udp_listeners(first, last, {legacy_port, ios_port})
        if busy:
            raise ValueError(f"UDP ports {', '.join(map(str, busy))} are in use inside {first}-{last}; "
                             "choose other ranges or turn the range off.")
    nft = shutil.which("nft")
    if not nft:
        if check:
            print("Would install nftables for the port-range redirects.")
            return ranges
        if not shutil.which("apt-get"):
            raise ValueError("Install nftables (the nft command) for the port-range redirect.")
        subprocess.run(["apt-get", "install", "-y", "nftables"], check=True)
        nft = shutil.which("nft") or "/usr/sbin/nft"
    names = {"android": "shared (Android + iPhone)" if shared else "Android", "iphone": "iPhone"}
    if check:
        for label, first, last, target in ranges:
            print(f"Would redirect UDP {first}-{last} to the {names[label]} listener on {target}.")
        return ranges
    changed = write_managed(NFT_FILE, port_range_rules(ranges))
    changed |= write_managed(unit_path, f"""# Managed by the Litron listener installer.
[Unit]
Description=Redirect UDP port ranges to the Litron Hysteria listeners
After=network-pre.target nftables.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft} -f {NFT_FILE}
ExecStop=-{nft} delete table inet {NFT_TABLE}

[Install]
WantedBy=multi-user.target
""")
    if changed:
        checked("systemctl", "daemon-reload")
        checked("systemctl", "enable", PORT_RANGE_UNIT)
        checked("systemctl", "restart", PORT_RANGE_UNIT)
    else:
        checked("systemctl", "enable", "--now", PORT_RANGE_UNIT)
    checked(nft, "list", "table", "inet", NFT_TABLE)
    for label, first, last, target in ranges:
        done(f"{names[label][0].upper() + names[label][1:]} clients may use any UDP port {first}-{last} "
             f"(redirected to {target}).")
    return ranges


def apply_legacy_obfs(value, check):
    """Set (or clear with "none") the obfuscation password on the legacy listener only."""
    if value is None:
        return
    clear = value.lower() == "none"
    if not clear and not re.fullmatch(r"[A-Za-z0-9._~@+-]{1,64}", value):
        raise ValueError("Use an --obfs value of 1-64 letters, digits or ._~@+- (or none to remove it).")
    config = json.loads(ANDROID_CONFIG.read_text())
    if config.get("obfs") == (None if clear else value):
        return
    if check:
        print("Would " + ("remove" if clear else "set") + " the Android listener's obfs password.")
        return
    original = ANDROID_CONFIG.read_bytes()
    if clear:
        config.pop("obfs", None)
    else:
        config["obfs"] = value
    stat = ANDROID_CONFIG.stat()
    with tempfile.NamedTemporaryFile(dir=ANDROID_CONFIG.parent, delete=False) as tmp:
        try:
            tmp.write((json.dumps(config, indent=2) + "\n").encode())
            tmp.flush()
            os.fchmod(tmp.fileno(), stat.st_mode & 0o777)
            os.replace(tmp.name, ANDROID_CONFIG)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    port = int(config["listen"].rsplit(":", 1)[1])
    try:
        checked("systemctl", "try-restart", LEGACY)
        wait_for_socket(port, LEGACY)
    except BaseException:
        ANDROID_CONFIG.write_bytes(original)
        subprocess.run(["systemctl", "try-restart", LEGACY], capture_output=True)
        raise
    done("Android obfs " + ("removed." if clear else "set. Put the same value in the server's Username field in Litron Admin."))


def uninstall(args):
    """Remove everything this installer added. The legacy service stays unless --remove-legacy."""
    if os.geteuid() != 0 or sys.platform != "linux":
        raise ValueError("Run this on the Linux server as root.")
    legacy_unit = UNIT.parent / LEGACY
    ours = legacy_unit.is_file() and "Description=Litron legacy Hysteria v1" in legacy_unit.read_text()
    if args.remove_legacy and not ours:
        raise ValueError(f"{LEGACY} was not created by this installer; remove it with its own uninstaller.")
    plan = [f"iPhone listener ({UNIT.name}) and {CONFIG.parent}",
            f"watchdog ({WATCHDOG}.timer), port-range redirect ({PORT_RANGE_UNIT}), UDP gateway ({UDPGW_UNIT})",
            f"listener drop-ins, renewal hooks and {MENU}"]
    if args.remove_legacy:
        plan.append(f"Android listener ({LEGACY}); {ANDROID_CONFIG} is kept")
    print("This will remove:")
    for item in plan:
        print(f"  • {item}")
    if not args.yes:
        if not sys.stdin.isatty():
            raise ValueError("Add --yes to uninstall without a prompt.")
        if input("Type uninstall to continue: ").strip() != "uninstall":
            print("Cancelled.")
            return
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        units = [UNIT.name, f"{WATCHDOG}.timer", f"{WATCHDOG}.service", PORT_RANGE_UNIT, UDPGW_UNIT]
        if args.remove_legacy:
            units.append(LEGACY)
        for unit in units:
            subprocess.run(["systemctl", "disable", "--now", unit], capture_output=True)
        UDPGW_BINARY.unlink(missing_ok=True)
        for name in (UNIT.name, f"{WATCHDOG}.timer", f"{WATCHDOG}.service", PORT_RANGE_UNIT, UDPGW_UNIT):
            (UNIT.parent / name).unlink(missing_ok=True)
        if args.remove_legacy:
            legacy_unit.unlink(missing_ok=True)
        for unit in (UNIT.name, LEGACY):
            directory = UNIT.parent / f"{unit}.d"
            for name in ("10-litron-autorestart.conf", "20-litron-logging.conf"):
                (directory / name).unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                directory.rmdir()
        shutil.rmtree(CONFIG.parent, ignore_errors=True)
        NFT_FILE.unlink(missing_ok=True)
        ios_listener_marker().unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            NFT_FILE.parent.rmdir()
        for hook in ("litron-hysteria-ios", "litron-hysteria-legacy"):
            (ACME_DIR / "renewal-hooks/deploy" / hook).unlink(missing_ok=True)
        if MENU.is_file() and MENU.read_bytes().startswith(MENU_MARKER):
            MENU.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        if not args.remove_legacy:
            # Without the drop-ins it returns to its own unit's settings.
            subprocess.run(["systemctl", "try-restart", LEGACY], capture_output=True)
    done("Litron listener components removed.")
    print(f"{DIM}Kept: TLS certificates in {ACME_DIR}, {BINARY}, firewall rules"
          + ("" if args.remove_legacy else f" and the Android listener ({LEGACY})")
          + (f", {ANDROID_CONFIG}" if args.remove_legacy else "") + f".{RESET}")


MENU_MARKER = b"#!/usr/bin/env python3\n# Litron dual-listener manager\n"


def main(combined=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", help="DNS name on the public certificate")
    parser.add_argument("--fullchain", type=Path, help="PEM leaf and intermediates")
    parser.add_argument("--key", type=Path, help="PEM private key")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--check", action="store_true", help="run preflight without installing")
    parser.add_argument("--email", help="Let's Encrypt registration email for automatic issuance")
    parser.add_argument("--webroot", type=Path, help="HTTP document root if a web server already owns TCP 80")
    if combined:
        parser.description = "Install or adopt the legacy service, add iPhone support and install the listener manager."
        parser.add_argument("--legacy-config", type=Path, help="restore legacy service from this existing JSON on a fresh host")
        parser.add_argument("--port-range", default=DEFAULT_PORT_RANGE,
                            help=f"UDP ports redirected to the Android listener (default {DEFAULT_PORT_RANGE}; 'off' disables)")
        parser.add_argument("--ios-port-range", default=DEFAULT_IOS_PORT_RANGE,
                            help=f"UDP ports redirected to the iPhone listener (default {DEFAULT_IOS_PORT_RANGE}; 'off' disables)")
        parser.add_argument("--ios-listener", choices=("on", "off"),
                            help="'off' removes the separate iPhone listener so both apps share the legacy one "
                                 "(remembered for later runs; 'on' restores it)")
        parser.add_argument("--udpgw", choices=("on", "off"), default="on",
                            help=f"run badvpn-udpgw on {UDPGW_LISTEN} for UDP carried through the tunnel (default on)")
        parser.add_argument("--obfs", help="set the Android listener's obfs password ('none' removes it)")
        parser.add_argument("--uninstall", action="store_true", help="remove the iPhone listener and everything this installer added")
        parser.add_argument("--remove-legacy", action="store_true", help="with --uninstall, also remove an Android service this installer created")
        parser.add_argument("--yes", action="store_true", help="with --uninstall, skip the confirmation prompt")
    args = parser.parse_args()
    print_banner("Combined Installer" if combined else "iPhone Listener Installer")
    if getattr(args, "uninstall", False):
        uninstall(args)
        return
    if getattr(args, "remove_legacy", False):
        raise ValueError("--remove-legacy only applies with --uninstall.")
    port_range = parse_port_range(args.port_range) if combined else None
    ios_off = False
    if combined:
        parse_port_range(args.ios_port_range)
        ios_off = args.ios_listener == "off" or (args.ios_listener is None and ios_listener_marker().exists())
        if ios_off and parse_port_range(args.ios_port_range):
            raise ValueError("--ios-port-range needs the separate iPhone listener (--ios-listener on).")
    os.environ["LC_ALL"] = "C"
    if os.geteuid() != 0 or sys.platform != "linux":
        raise ValueError("Run this on the Linux server as root.")
    if ios_off:
        install_menu(args.check)
        original, _ = prepare_legacy(args)
        shared_only(args, original)
        return
    if combined and args.ios_listener == "on" and not args.check:
        ios_listener_marker().unlink(missing_ok=True)
    android_range = port_range or ((10000, 65000) if not combined else None)
    if not (1024 <= args.port <= 65535) or android_range and android_range[0] <= args.port <= android_range[1]:
        raise ValueError("Choose an unprivileged iPhone port outside the Android redirection range (e.g. 8443).")
    if not args.hostname and sys.stdin.isatty():
        args.hostname = input("iPhone VPN DNS hostname: ").strip()
    if args.hostname:
        args.hostname = args.hostname.lower()
    if not args.hostname or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", args.hostname):
        raise ValueError("Supply the DNS hostname without a port or URL.")
    if bool(args.fullchain) != bool(args.key):
        raise ValueError("Provide both certificate paths or omit both for automatic setup.")
    auto = args.fullchain is None
    lineage = ACME_DIR / "live" / args.hostname
    if auto:
        args.fullchain, args.key = lineage / "fullchain.pem", lineage / "privkey.pem"
    for path in (args.fullchain, args.key):
        if not path.is_absolute() or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)):
            raise ValueError("Supply absolute certificate paths without whitespace or systemd specifiers.")
    version = checked("systemctl", "--version").splitlines()[0].split()[1]
    if int(version) < 247:
        raise ValueError("This service uses systemd credentials and requires systemd 247 or later.")
    if combined:
        install_menu(args.check)
        original, original_dir = prepare_legacy(args)
        # DynamicUser cannot traverse /root, even when the legacy root service can.
        # A fresh configuration with no relative resources can run from /.
        if original_dir == "/root" or original_dir.startswith("/root/"):
            relative_resources = [name for name in ("acl", "mmdb")
                                  if original.get(name) and not Path(original[name]).is_absolute()]
            if relative_resources:
                raise ValueError("Move relative legacy resources outside /root before installing the iPhone service.")
            original_dir = "/"
    else:
        if not re.search(r"\bv?1\.\d+\.\d+", checked(BINARY, "--version")):
            raise ValueError("Expected the installed Hysteria v1 executable.")
        original = json.loads(ANDROID_CONFIG.read_text())
        original_dir = checked("systemctl", "show", "hysteria-server.service", "-p", "WorkingDirectory", "--value") or "/"
    if not re.fullmatch(r"/[A-Za-z0-9_./-]*", original_dir):
        raise ValueError("Unsupported Android WorkingDirectory; inspect the service before installing.")
    config = make_config(original, args.port, secrets.token_urlsafe(32))
    # Hysteria resolves relative paths from its working directory. Preserve that
    # directory for Android ACLs and use systemd's absolute credential paths for TLS.
    credential_dir = "/run/credentials/" + UNIT.name
    config.update(cert=f"{credential_dir}/fullchain.pem", key=f"{credential_dir}/privkey.pem")
    def install_locked():
        existing = CONFIG.is_file() and UNIT.is_file()
        if existing:
            if UNIT.read_text() != service_text(args.fullchain, args.key, original_dir) or json.loads(CONFIG.read_text()).get("listen") != config["listen"]:
                raise ValueError("Installed configuration differs; refusing to overwrite it.")
        elif CONFIG.parent.exists() or UNIT.exists() or UNIT.is_symlink():
            raise ValueError("Partial or unrelated configuration exists. Inspect it before installing.")
        if checked("ss", "-H", "-lun", f"sport = :{args.port}") and not (existing and owns_socket(args.port)):
            raise ValueError(f"UDP {args.port} already has another listener.")
        if args.check:
            if auto and not args.fullchain.exists():
                print(f"Automatic setup will request a certificate for {args.hostname} via HTTP-01.")
            else:
                validate_certificate(args.hostname, args.fullchain, args.key)
            print(f"Preflight passed for {args.hostname} on UDP {args.port}.")
            return
        if auto:
            configure_acme(args, lineage)
        validate_certificate(args.hostname, args.fullchain, args.key)
        open_firewall(args.port, "udp")
        if existing:
            checked("systemctl", "enable", "--now", UNIT.name)
            wait_for_socket(args.port)
            return
        CONFIG.parent.mkdir(mode=0o700)
        unit_created = False
        try:
            with CONFIG.open("x") as output:
                os.fchmod(output.fileno(), 0o600)
                json.dump(config, output, indent=2)
            with UNIT.open("x") as output:
                unit_created = True
                output.write(service_text(args.fullchain, args.key, original_dir))
            UNIT.chmod(0o644)
            checked("systemctl", "daemon-reload")
            checked("systemctl", "start", UNIT.name)
            # A Type=simple service can start successfully and then fail to bind.
            wait_for_socket(args.port)
            checked("systemctl", "enable", UNIT.name)
        except BaseException:
            if unit_created:
                subprocess.run(["systemctl", "disable", "--now", UNIT.name], capture_output=True)
                UNIT.unlink(missing_ok=True)
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            CONFIG.unlink(missing_ok=True)
            CONFIG.parent.rmdir()
            raise
    if args.check:
        install_locked()
        if combined:
            apply_legacy_obfs(args.obfs, True)
            legacy_port = listener_port_of(original)
            if legacy_port:
                configure_port_range(args.port_range, legacy_port, args.port, True, args.ios_port_range)
            configure_udpgw(args.udpgw, True)
        return
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        install_locked()
        ports = {UNIT.name: args.port}
        if combined:
            try:
                ports[LEGACY] = int(json.loads(ANDROID_CONFIG.read_text())["listen"].rsplit(":", 1)[1])
            except (OSError, ValueError, KeyError, IndexError):
                pass
        install_autorestart([LEGACY, UNIT.name] if combined else [UNIT.name], watchdog=combined, ports=ports)
        if combined:
            apply_legacy_obfs(args.obfs, False)
            if LEGACY in ports:
                configure_port_range(args.port_range, ports[LEGACY], args.port, False, args.ios_port_range)
            configure_udpgw(args.udpgw, False)
    print()
    done(f"Ready: {UNIT.name}. The hosting provider must allow inbound UDP {args.port}.")
    done("Auto-restart: systemd restarts a listener whenever it exits."
         + (f" {WATCHDOG}.timer also restarts stopped or unbound listeners every minute." if combined else ""))
    if combined:
        done(f"Manage either listener: {BOLD}sudo {MENU}{RESET}")
    done(f"Litron Admin: UDP host {BOLD}{args.hostname}{RESET}, UDP port {BOLD}{args.port}{RESET}.")
    print(f"\n{DIM}Read the generated UDP password privately on the server:{RESET}")
    print(f"""sudo python3 -c 'import json; print(json.load(open("{CONFIG}"))["auth"]["config"][0])'""")


if __name__ == "__main__":
    os.umask(0o022)
    try:
        if Path(sys.argv[0]).name == "install-ios.py" or os.geteuid() or sys.platform != "linux" or any(x in sys.argv for x in ("-h", "--help", "--check")):
            main(Path(sys.argv[0]).name != "install-ios.py")
        else:
            with open("/run/lock/litron-listeners.lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                main(combined=True)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(error.output.strip() if isinstance(error, subprocess.CalledProcessError) and error.output else str(error))
