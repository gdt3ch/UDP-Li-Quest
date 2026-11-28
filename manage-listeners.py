#!/usr/bin/env python3
# Litron dual-listener manager
"""Manage the legacy and iPhone Hysteria services on this VPS."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

SERVICES = {
    "legacy": ("hysteria-server.service", Path("/etc/hysteria/config.json")),
    "ios": ("litron-hysteria-ios.service", Path("/etc/litron-hysteria-ios/config.json")),
}
# An operator stop from this menu holds the listener down until start/restart or reboot.
HOLD_DIR = Path("/run/litron-listeners")
WATCHDOG = "litron-listeners-watchdog"
PORT_RANGE_UNIT = "litron-udp-port-range.service"
NFT_TABLE = "litron_udp"
NFT_FILE = Path("/etc/litron/udp-port-range.nft")
ACTIONS = {"1": "status", "2": "start", "3": "stop", "4": "restart", "5": "logs", "9": "follow logs",
           "6": "list passwords", "7": "add password", "8": "revoke password"}
ACTION_TITLES = {"logs": "Recent logs", "follow logs": "Live logs"}

LABELS = {"legacy": "Android", "ios": "iPhone"}
# Hysteria v1 prints its whole config, passwords included, in this startup line.
SECRET_LOG_LINE = "Server configuration loaded"
ANSI = re.compile(r"\033\[[0-9;]*[A-Za-z]")
WIDTH = 60


# --- Presentation -----------------------------------------------------------

class C:
    """ANSI styles. `set_color` fills them in; they stay empty for plain output."""
    on = False
    reset = bold = dim = red = green = yellow = blue = magenta = cyan = white = ""
    gradient = ("",) * 6


def set_color(on):
    on = bool(on) and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    codes = dict(reset="0", bold="1", dim="2", red="91", green="92", yellow="93", blue="94",
                 magenta="95", cyan="96", white="97")
    C.on = on
    for name, code in codes.items():
        setattr(C, name, f"\033[{code}m" if on else "")
    # Magenta-to-cyan sweep for the wordmark (256-colour palette).
    C.gradient = tuple(f"\033[1;38;5;{n}m" if on else "" for n in (201, 165, 129, 99, 69, 45))


# `ssh host litron-menu status` has no TTY but is still read by a person in a terminal.
set_color(sys.stdout.isatty() or os.environ.get("FORCE_COLOR") or os.environ.get("SSH_CONNECTION"))


def visible_len(text):
    return len(ANSI.sub("", text))


def pad(text, width):
    return text + " " * max(0, width - visible_len(text))


def box(lines, width=WIDTH, color=None):
    color = color or C.cyan
    inner = width - 4
    out = [f"{color}╭{'─' * (width - 2)}╮{C.reset}"]
    out += [f"{color}│{C.reset} {pad(line, inner)} {color}│{C.reset}" for line in lines]
    out.append(f"{color}╰{'─' * (width - 2)}╯{C.reset}")
    return "\n".join(out)


def wordmark():
    letters = "LITRON"
    return " ".join(f"{C.gradient[i]}{ch}{C.reset}" for i, ch in enumerate(letters))


def banner(subtitle):
    title = f"{wordmark()}   {C.dim}│{C.reset}  {C.bold}{C.white}{subtitle}{C.reset}"
    return box([title, f"{C.dim}Hysteria v1 listeners  ·  Android + iPhone{C.reset}"])


def rule(title):
    return f"  {C.cyan}━━{C.reset} {C.bold}{title}{C.reset} {C.cyan}{'━' * max(2, WIDTH - 7 - len(title))}{C.reset}"


def key(k):
    return f"{C.cyan}[{C.reset}{C.bold}{C.white}{k}{C.reset}{C.cyan}]{C.reset}"


def clear_screen():
    if sys.stdout.isatty():
        print("\033[2J\033[H", end="")
    else:
        print("\n")


def human_duration(seconds):
    seconds = int(max(0, seconds))
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes = seconds // 60
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def unit_properties(unit, *names):
    try:
        text = output("systemctl", "show", unit, *[arg for name in names for arg in ("-p", name)])
    except (OSError, subprocess.CalledProcessError):
        return {}
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def listener_port(path):
    try:
        return int(json.loads(path.read_text())["listen"].rsplit(":", 1)[1])
    except (OSError, ValueError, KeyError, IndexError):
        return None


def age_seconds(monotonic_usec):
    try:
        with open("/proc/uptime") as stream:
            return float(stream.read().split()[0]) - int(monotonic_usec) / 1_000_000
    except (OSError, ValueError):
        return None


def since(monotonic_usec):
    age = age_seconds(monotonic_usec)
    return "—" if age is None else human_duration(age)


def state_badge(name, props):
    active = props.get("ActiveState", "unknown")
    if props.get("LoadState") != "loaded":
        return f"{C.dim}○ not installed{C.reset}"
    if (HOLD_DIR / f"{name}.stopped").exists() and active != "active":
        return f"{C.yellow}◼ held{C.reset}"
    return {"active": f"{C.green}● running{C.reset}", "failed": f"{C.red}✖ failed{C.reset}",
            "activating": f"{C.yellow}◌ starting{C.reset}"}.get(active, f"{C.red}○ {active}{C.reset}")


def online_clients(unit, props):
    """Connected minus disconnected clients since the listener last started."""
    age = age_seconds(props.get("ActiveEnterTimestampMonotonic", "0"))
    if props.get("ActiveState") != "active" or age is None:
        return None
    try:
        text = output("journalctl", "-u", unit, "--since", f"-{int(age) + 2}s", "-o", "cat", "--no-pager", "-q")
    except (OSError, subprocess.CalledProcessError):
        return None
    return max(0, text.count("Client connected") - text.count("Client disconnected"))


def certificate_summary(unit):
    # The iPhone unit loads its certificate as a systemd credential.
    try:
        text = output("systemctl", "cat", unit)
    except (OSError, subprocess.CalledProcessError):
        return None
    for line in text.splitlines():
        if line.startswith("LoadCredential=fullchain.pem:"):
            chain = line.split(":", 1)[1]
            try:
                end = output("openssl", "x509", "-in", chain, "-noout", "-enddate").split("=", 1)[1]
                subject = output("openssl", "x509", "-in", chain, "-noout", "-subject").rsplit("=", 1)[-1].strip()
                parts = end.split()
                return f"{subject}  {C.dim}·{C.reset}  until {' '.join(parts[0:2] + parts[3:4])}"
            except (OSError, subprocess.CalledProcessError, IndexError):
                return None
    return None


def installed(name):
    return unit_properties(SERVICES[name][0], "LoadState").get("LoadState") == "loaded"


def active_listeners():
    """Installed listeners, in menu order. Falls back to all when systemd cannot be queried."""
    names = [name for name in SERVICES if installed(name)]
    return names or list(SERVICES)


def display_name(name):
    # With the separate iPhone listener removed, the legacy listener serves both apps.
    if name == "legacy" and not installed("ios"):
        return "Shared"
    return LABELS[name]


def port_range_summary(name):
    label = {"legacy": "android", "ios": "iphone"}[name]
    try:
        text = NFT_FILE.read_text()
    except OSError:
        text = ""
    match = re.search(r'udp dport (\d+)-(\d+) redirect to :(\d+) comment "' + label + '"', text)
    if not match and label == "android":  # files written before ranges were labelled
        match = re.search(r"udp dport (\d+)-(\d+) redirect to :(\d+)$", text, re.M)
    if not match:
        return f"{C.dim}off (only the listen port){C.reset}"
    state = unit_properties(PORT_RANGE_UNIT, "ActiveState").get("ActiveState")
    badge = f"{C.green}●{C.reset}" if state == "active" else f"{C.red}○ {state}{C.reset}"
    return f"{badge} UDP {match[1]}–{match[2]} → {match[3]}"


def host_summary():
    rows = []
    try:
        hostname = output("hostname")
        addresses = output("hostname", "-I").split()
        address = next((a for a in addresses if ":" not in a), addresses[0] if addresses else "")
        rows.append(("Host", f"{C.bold}{hostname}{C.reset}  {C.dim}·{C.reset}  {address}"))
    except (OSError, subprocess.CalledProcessError):
        pass
    try:
        with open("/proc/uptime") as stream:
            rows.append(("Uptime", f"{human_duration(float(stream.read().split()[0]))}"
                                   f"   {C.dim}·{C.reset}   {time.strftime('%Y-%m-%d %H:%M %Z')}"))
    except OSError:
        pass
    gateway = unit_properties("litron-udpgw.service", "LoadState", "ActiveState")
    if gateway.get("LoadState") == "loaded":
        rows.append(("UDP gw", f"{C.green}● on{C.reset}  {C.dim}·  127.0.0.1:7300{C.reset}" if gateway.get("ActiveState") == "active"
                     else f"{C.red}○ {gateway.get('ActiveState', 'off')}{C.reset}"))
    timer = unit_properties(f"{WATCHDOG}.timer", "ActiveState").get("ActiveState")
    rows.append(("Watchdog", f"{C.green}● on{C.reset}  {C.dim}·  checks every minute{C.reset}" if timer == "active"
                 else f"{C.yellow}○ off{C.reset}"))
    return rows


def dashboard():
    print(banner("Listener Manager"))
    for label, value in host_summary():
        print(f"  {C.dim}{pad(label, 10)}{C.reset}{value}")
    print()
    print(rule("Listeners"))
    print(f"  {C.dim}{pad('', 4)}{pad('NAME', 10)}{pad('STATE', 13)}{pad('PORT', 12)}{pad('ONLINE', 9)}UPTIME{C.reset}")
    for index, name in enumerate(active_listeners(), 1):
        unit, path = SERVICES[name]
        props = unit_properties(unit, "LoadState", "ActiveState", "ActiveEnterTimestampMonotonic")
        port = listener_port(path)
        clients = online_clients(unit, props)
        up = since(props.get("ActiveEnterTimestampMonotonic", "0")) if props.get("ActiveState") == "active" else "—"
        online = "—" if clients is None else (f"{C.green}{clients}{C.reset}" if clients else f"{C.dim}0{C.reset}")
        print(f"  {pad(key(index), 4)}{C.bold}{pad(display_name(name), 10)}{C.reset}{pad(state_badge(name, props), 13)}"
              f"{pad(f'UDP {port}' if port else '—', 12)}{pad(online, 9)}{up}")
    print()


def pause():
    if sys.stdin.isatty():
        input(f"\n  {C.dim}Press Enter to continue…{C.reset}")
    else:
        print()


# --- Logs -------------------------------------------------------------------

LEVEL_STYLE = {"INFO": "cyan", "WARN": "yellow", "WARNING": "yellow", "ERROR": "red", "ERRO": "red",
               "FATAL": "red", "FATA": "red", "DEBUG": "dim", "DEBU": "dim"}
HYSTERIA_LINE = re.compile(r"^\S+\s+\[(?P<level>[A-Z]+)\]\s*(?P<fields>(?:\[[^\]]*\]\s*)*)(?P<msg>.*)$")


def secret_values(path):
    try:
        passwords = json.loads(path.read_text()).get("auth", {}).get("config", [])
    except (OSError, ValueError, AttributeError):
        return []
    return [p for p in passwords if isinstance(p, str) and len(p) >= 4] if isinstance(passwords, list) else []


def format_log(entry, secrets_):
    """Render one `journalctl -o json` entry, or None to hide it."""
    message = entry.get("MESSAGE", "")
    if isinstance(message, list):  # journald stores lines with control characters as bytes
        message = bytes(message).decode("utf-8", "replace")
    message = ANSI.sub("", str(message)).strip()
    if not message or SECRET_LOG_LINE in message:
        return None
    for secret in secrets_:
        message = message.replace(secret, "••••••")
    try:
        stamp = time.strftime("%m-%d %H:%M:%S", time.localtime(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000))
    except (KeyError, ValueError):
        stamp = "--:--:--"
    match = HYSTERIA_LINE.match(message)
    if not match:
        return f"  {C.dim}{stamp}  {pad('SYS', 5)} {message}{C.reset}"
    level = match["level"]
    text = match["msg"].strip()
    fields = "  ".join(f.strip("[] ").replace(":", "=", 1) for f in re.findall(r"\[[^\]]*\]", match["fields"]))
    color = getattr(C, LEVEL_STYLE.get(level, "white"))
    if text == "Client connected":
        text = f"{C.green}▲ {text}{C.reset}"
    elif text == "Client disconnected":
        text = f"{C.yellow}▼ {text}{C.reset}"
    elif "failed" in text.lower() or level in ("ERROR", "ERRO", "FATAL", "FATA"):
        text = f"{C.red}✖ {text}{C.reset}"
    elif text == "Server up and running":
        text = f"{C.green}● {text}{C.reset}"
    return f"  {C.dim}{stamp}{C.reset}  {color}{pad(level[:4], 5)}{C.reset} {text}  {C.dim}{fields}{C.reset}".rstrip()


def journal_units(names):
    return [arg for name in names for arg in ("-u", SERVICES[name][0])]


def show_logs(names, follow=False, lines=60):
    secrets_ = [s for name in names for s in secret_values(SERVICES[name][1])]
    title = " + ".join(display_name(n) for n in names)
    print(rule(f"{title} · {'live (Ctrl+C to return)' if follow else f'last {lines} lines'}"))
    command = ["journalctl", *journal_units(names), "-n", str(lines), "-o", "json", "--no-pager", "-q"]
    if follow:
        command.append("-f")
    shown = 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        try:
            for raw in process.stdout:
                try:
                    line = format_log(json.loads(raw), secrets_)
                except ValueError:
                    continue
                if line:
                    print(line, flush=True)
                    shown += 1
        except KeyboardInterrupt:
            pass
        finally:
            process.terminate()
    if not shown:
        print(f"  {C.dim}No log entries yet. Connections appear here once clients connect.{C.reset}")


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def socket_ready(unit, port):
    for _ in range(30):
        pid = output("systemctl", "show", unit, "-p", "MainPID", "--value")
        if pid.isdigit() and pid != "0" and f"pid={pid}," in output("ss", "-H", "-lunp", f"sport = :{port}"):
            return
        time.sleep(0.25)
    raise ValueError(f"{unit} did not bind UDP {port}. Check the service journal.")


def replace_config(path, data):
    # Keep the existing owner, group and mode, including on rollback.
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular configuration file at {path}.")
    stat = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fchown(tmp.fileno(), stat.st_uid, stat.st_gid)
            os.fchmod(tmp.fileno(), stat.st_mode & 0o777)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def mutate_passwords(unit, path, original, config):
    was_running = output("systemctl", "show", unit, "-p", "ActiveState", "--value")
    if was_running not in ("active", "inactive", "failed"):
        raise ValueError(f"Service state is {was_running}; retry after the transition.")
    if path.read_bytes() != original:
        raise ValueError("The configuration changed during this operation; try again.")
    replace_config(path, (json.dumps(config, indent=2) + "\n").encode())
    if was_running == "active":
        try:
            subprocess.run(["systemctl", "restart", unit], check=True)
            socket_ready(unit, int(config["listen"].rsplit(":", 1)[1]))
        except BaseException:
            replace_config(path, original)
            subprocess.run(["systemctl", "restart", unit], check=True)
            raise


def manage(name, action):
    unit, path = SERVICES[name]
    if action == "status":
        props = unit_properties(unit, "LoadState", "ActiveState", "UnitFileState", "MainPID",
                                "ActiveEnterTimestampMonotonic", "NRestarts", "MemoryCurrent", "Restart")
        port = listener_port(path)
        rows = [("Service", f"{C.bold}{unit}{C.reset}"), ("State", state_badge(name, props)),
                ("Boot", "enabled" if props.get("UnitFileState") == "enabled" else props.get("UnitFileState", "—")),
                ("Listen", f"UDP {port}" if port else "(missing config)")]
        if props.get("ActiveState") == "active":
            rows.append(("Uptime", since(props.get("ActiveEnterTimestampMonotonic", "0"))))
            rows.append(("PID", props.get("MainPID", "—")))
            memory = props.get("MemoryCurrent", "")
            if memory.isdigit():
                rows.append(("Memory", f"{int(memory) / 1048576:.1f} MiB"))
        rows.append(("Restarts", props.get("NRestarts", "—")))
        rows.append(("Auto-restart", props.get("Restart", "—")))
        rows.append(("Port range", port_range_summary(name)))
        if name == "legacy":
            try:
                obfs = "set" if json.loads(path.read_text()).get("obfs") else "none"
            except (OSError, ValueError):
                obfs = "—"
            rows.append(("Obfs", obfs))
        if name == "ios":
            certificate = certificate_summary(unit)
            if certificate:
                rows.append(("TLS", certificate))
        clients = online_clients(unit, props)
        if clients is not None:
            rows.insert(4, ("Online", f"{clients} client{'s' if clients != 1 else ''}"))
        print(rule(f"{display_name(name)} listener"))
        for label, value in rows:
            print(f"  {C.dim}{pad(label, 14)}{C.reset}{value}")
        return
    if action in ("logs", "follow logs"):
        # Logs are filtered and passwords redacted, so they are safe to show anywhere.
        show_logs([name], follow=action == "follow logs")
        return
    if action in ("start", "stop", "restart"):
        hold = HOLD_DIR / f"{name}.stopped"
        if action == "stop":
            HOLD_DIR.mkdir(mode=0o700, exist_ok=True)
            hold.touch()
        else:
            hold.unlink(missing_ok=True)
        subprocess.run(["systemctl", action, unit], check=True)
        if action != "stop":
            socket_ready(unit, int(json.loads(path.read_text())["listen"].rsplit(":", 1)[1]))
        state = output('systemctl', 'show', unit, '-p', 'ActiveState', '--value')
        mark = f"{C.green}✔{C.reset}" if (state == "active") != (action == "stop") else f"{C.red}✖{C.reset}"
        note = " (held until start, restart or reboot)" if action == "stop" else ""
        print(f"{mark} {display_name(name)} listener {action}: {state}{note}")
        return
    if not INTERACTIVE and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError("Passwords are managed from the interactive menu: sudo litron-menu")
    original = path.read_bytes()
    config = json.loads(original)
    auth = config.get("auth", {})
    passwords = auth.get("config")
    if auth.get("mode") not in ("password", "passwords") or not isinstance(passwords, list) or not all(isinstance(p, str) for p in passwords):
        raise ValueError("This listener does not use a local password list.")
    if action == "list passwords":
        print(rule(f"{display_name(name)} passwords"))
        for index, password in enumerate(passwords, 1):
            print(f"  {key(index)} {C.bold}{password}{C.reset}")
        return
    if action == "add password":
        new_password = secrets.token_urlsafe(32)
        passwords.append(new_password)
        mutate_passwords(unit, path, original, config)
        print(f"{C.green}✔{C.reset} New {display_name(name)} password: {C.bold}{new_password}{C.reset}")
    elif action == "revoke password":
        if len(passwords) < 2:
            raise ValueError("Add a replacement before revoking the last password.")
        for index, password in enumerate(passwords, 1):
            print(f"  {key(index)} …{password[-4:] if len(password) > 4 else '****'}")
        selection = input("Password number to revoke (Enter cancels): ").strip()
        if not selection:
            return
        if not selection.isdigit() or not 1 <= int(selection) <= len(passwords):
            raise ValueError("Invalid password number.")
        if input(f"Revoke password {selection} for {name}? [y/N] ").strip().lower() != "y":
            return
        passwords.pop(int(selection) - 1)
        mutate_passwords(unit, path, original, config)
        print(f"{C.green}✔{C.reset} Password revoked.")


def watchdog():
    """Restart enabled listeners that are down or no longer own their UDP socket."""
    with contextlib.ExitStack() as stack:
        for file in ("litron-listeners.lock", "litron-hysteria-ios.lock"):
            lock = stack.enter_context(open("/run/lock/" + file, "a"))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("Installer or menu busy; skipping this check.")
                return
        for name, (unit, path) in SERVICES.items():
            state = dict(line.split("=", 1) for line in output(
                "systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState").splitlines())
            if state.get("LoadState") != "loaded" or state.get("UnitFileState") != "enabled":
                continue
            if (HOLD_DIR / f"{name}.stopped").exists() or not path.is_file():
                continue
            port = int(json.loads(path.read_text())["listen"].rsplit(":", 1)[1])
            active = state.get("ActiveState")
            if active in ("activating", "deactivating", "reloading"):
                continue  # systemd is already handling it
            if active == "active":
                try:
                    socket_ready(unit, port)  # allow a just-started process time to bind
                    continue
                except ValueError:
                    reason = f"not bound to UDP {port}"
            else:
                reason = f"{active}"
            print(f"{unit} is {reason}; restarting.")
            subprocess.run(["systemctl", "restart", unit], check=False)
        # Something like `systemctl restart nftables` flushes every table; put the redirect back.
        if NFT_FILE.is_file() and subprocess.run(
                ["systemctl", "is-enabled", "--quiet", PORT_RANGE_UNIT]).returncode == 0:
            if subprocess.run(["nft", "list", "table", "inet", NFT_TABLE], capture_output=True).returncode:
                print(f"{NFT_TABLE} nftables table missing; reapplying.")
                subprocess.run(["systemctl", "restart", PORT_RANGE_UNIT], check=False)


def dispatch(name, action):
    if action in ("status", "logs", "follow logs", "list passwords"):
        manage(name, action)
        return
    with contextlib.ExitStack() as stack:
        # Use the same lock order as the combined and iPhone-only installers.
        for file in ("litron-listeners.lock", "litron-hysteria-ios.lock"):
            lock = stack.enter_context(open("/run/lock/" + file, "a"))
            fcntl.flock(lock, fcntl.LOCK_EX)
        manage(name, action)


INTERACTIVE = False


def main():
    global INTERACTIVE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=("status", "start", "stop", "restart", "logs", "follow", "watchdog"))
    parser.add_argument("listener", nargs="?", choices=SERVICES)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        raise ValueError("Run this on the VPS with sudo.")
    if args.action == "watchdog":
        set_color(False)
        watchdog()
        return
    if args.action:
        if args.action in ("logs", "follow"):
            show_logs([args.listener] if args.listener else active_listeners(), follow=args.action == "follow")
        elif args.listener:
            dispatch(args.listener, args.action)
        elif args.action == "status":
            dashboard()
        else:
            parser.error("Choose legacy or ios for this action.")
        return
    # The menu is for people, so keep colours even over `ssh host litron-menu` (no TTY).
    INTERACTIVE = True
    set_color(True)
    hint = not sys.stdout.isatty()
    while True:
        clear_screen()
        dashboard()
        names = active_listeners()
        extras = [f"{key('l')} Live logs" + (" (all)" if len(names) > 1 else ""), f"{key('r')} Refresh", f"{key(0)} Exit"]
        left = [f"{key(i)} {display_name(n)} listener" + (" (Android + iPhone)" if display_name(n) == "Shared" else "")
                for i, n in enumerate(names, 1)]
        width = max(26, max(visible_len(x) for x in left) + 3)
        for row in range(max(len(left), len(extras))):
            cell = left[row] if row < len(left) else ""
            print(f"  {pad(cell, width)}{extras[row] if row < len(extras) else ''}")
        if hint:
            print(f"\n  {C.dim}Tip: connect with  ssh -t root@<server> litron-menu  for a full-screen menu.{C.reset}")
            hint = False
        choice = input(f"\n  {C.magenta}❯{C.reset} ").strip().lower()
        if choice in ("0", "q", "exit"):
            return
        if choice == "l":
            print()
            show_logs(active_listeners(), follow=True)
            pause()
            continue
        name = dict(zip("123", names)).get(choice)
        if name:
            listener_menu(name)


def listener_menu(name):
    left = ("1", "2", "3", "4", "5", "9")
    right = ("6", "7", "8")
    while True:
        clear_screen()
        print(banner(f"{display_name(name)} listener"))
        print()
        manage(name, "status")
        print()
        print(f"  {C.dim}{pad('SERVICE', 26)}PASSWORDS{C.reset}")
        for row in range(len(left)):
            a = left[row]
            cell = f"{key(a)} {ACTION_TITLES.get(ACTIONS[a], ACTIONS[a].capitalize())}"
            b = right[row] if row < len(right) else None
            other = f"{key(b)} {ACTIONS[b].capitalize()}" if b else (f"{key(0)} Back" if row == len(left) - 1 else "")
            print(f"  {pad(cell, 26)}{other}")
        choice = input(f"\n  {C.magenta}❯{C.reset} ").strip().lower()
        if choice in ("0", "b", ""):
            return
        action = ACTIONS.get(choice)
        if not action:
            continue
        print()
        try:
            dispatch(name, action)
        except (ValueError, OSError, subprocess.CalledProcessError) as error:
            print(f"  {C.red}✖ {error}{C.reset}")
        pause()


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit(130)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
