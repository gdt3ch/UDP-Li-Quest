#!/usr/bin/env python3
# Litron dual-listener manager
"""Manage the legacy and iPhone Hysteria services on this VPS."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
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
ACTIONS = {"1": "status", "2": "start", "3": "stop", "4": "restart", "5": "logs",
           "6": "list passwords", "7": "add password", "8": "revoke password"}

LABELS = {"legacy": "Android", "ios": "iPhone"}


# --- Presentation -----------------------------------------------------------

def _color_enabled():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


class C:
    """ANSI styles; empty strings when output is not a colour terminal."""
    on = _color_enabled()
    reset = "\033[0m" if on else ""
    bold = "\033[1m" if on else ""
    dim = "\033[2m" if on else ""
    red = "\033[31m" if on else ""
    green = "\033[32m" if on else ""
    yellow = "\033[33m" if on else ""
    blue = "\033[34m" if on else ""
    magenta = "\033[35m" if on else ""
    cyan = "\033[36m" if on else ""


def visible_len(text):
    import re
    return len(re.sub(r"\033\[[0-9;]*m", "", text))


def pad(text, width):
    return text + " " * max(0, width - visible_len(text))


def box(lines, width=58, color=None):
    color = color or C.cyan
    top = f"{color}╭{'─' * (width - 2)}╮{C.reset}"
    bottom = f"{color}╰{'─' * (width - 2)}╯{C.reset}"
    body = [f"{color}│{C.reset} {pad(line, width - 4)} {color}│{C.reset}" for line in lines]
    return "\n".join([top, *body, bottom])


def banner(subtitle):
    title = f"{C.bold}{C.magenta}L I T R O N{C.reset}  {C.dim}·{C.reset}  {C.bold}{subtitle}{C.reset}"
    return box([title, f"{C.dim}Hysteria v1 listeners · Android + iPhone{C.reset}"])


def rule(title):
    return f"{C.cyan}──{C.reset} {C.bold}{title}{C.reset} {C.cyan}{'─' * max(2, 52 - len(title))}{C.reset}"


def clear_screen():
    if C.on:
        print("\033[2J\033[H", end="")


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


def since(monotonic_usec):
    try:
        with open("/proc/uptime") as stream:
            uptime = float(stream.read().split()[0])
        return human_duration(uptime - int(monotonic_usec) / 1_000_000)
    except (OSError, ValueError):
        return "—"


def state_badge(name, props):
    active = props.get("ActiveState", "unknown")
    if props.get("LoadState") != "loaded":
        return f"{C.dim}○ not installed{C.reset}"
    if (HOLD_DIR / f"{name}.stopped").exists() and active != "active":
        return f"{C.yellow}◼ held stopped{C.reset}"
    return {"active": f"{C.green}● running{C.reset}", "failed": f"{C.red}✖ failed{C.reset}",
            "activating": f"{C.yellow}◌ starting{C.reset}"}.get(active, f"{C.red}○ {active}{C.reset}")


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
                return f"{subject} · valid until {' '.join(end.split()[0:2] + end.split()[3:4])}"
            except (OSError, subprocess.CalledProcessError, IndexError):
                return None
    return None


def host_summary():
    lines = []
    try:
        hostname = output("hostname")
        addresses = output("hostname", "-I").split()
        address = next((a for a in addresses if ":" not in a), addresses[0] if addresses else "")
        lines.append(f"{C.dim}Host{C.reset}      {hostname}  {C.dim}·{C.reset}  {address}")
    except (OSError, subprocess.CalledProcessError):
        pass
    try:
        with open("/proc/uptime") as stream:
            lines.append(f"{C.dim}Uptime{C.reset}    {human_duration(float(stream.read().split()[0]))}"
                         f"     {C.dim}Time{C.reset}  {time.strftime('%Y-%m-%d %H:%M %Z')}")
    except OSError:
        pass
    timer = unit_properties(f"{WATCHDOG}.timer", "ActiveState").get("ActiveState")
    watch = f"{C.green}● on{C.reset} (every minute)" if timer == "active" else f"{C.yellow}○ off{C.reset}"
    lines.append(f"{C.dim}Watchdog{C.reset}  {watch}")
    return lines


def dashboard():
    print(banner("Listener Manager"))
    for line in host_summary():
        print(f"  {line}")
    print()
    print(f"  {C.dim}{pad('#', 3)}{pad('LISTENER', 10)}{pad('STATE', 17)}{pad('PORT', 12)}{pad('UP', 9)}RESTARTS{C.reset}")
    for index, (name, (unit, path)) in enumerate(SERVICES.items(), 1):
        props = unit_properties(unit, "LoadState", "ActiveState", "ActiveEnterTimestampMonotonic", "NRestarts")
        port = listener_port(path)
        up = since(props.get("ActiveEnterTimestampMonotonic", "0")) if props.get("ActiveState") == "active" else "—"
        print(f"  {C.bold}{pad(str(index), 3)}{C.reset}{pad(LABELS[name], 10)}{pad(state_badge(name, props), 17)}"
              f"{pad(f'UDP {port}' if port else '—', 12)}{pad(up, 9)}{props.get('NRestarts', '—')}")
    print()


def pause():
    if sys.stdin.isatty():
        input(f"\n  {C.dim}Press Enter to continue…{C.reset}")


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
        rows = [("Service", unit), ("State", state_badge(name, props)),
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
        if name == "ios":
            certificate = certificate_summary(unit)
            if certificate:
                rows.append(("TLS", certificate))
        print(rule(f"{LABELS[name]} listener"))
        for label, value in rows:
            print(f"  {C.dim}{pad(label, 13)}{C.reset}{value}")
        return
    if action == "logs":
        # Legacy processes can log credentials at startup. Keep the journal local and interactive.
        if not sys.stdout.isatty():
            raise ValueError("Open an interactive terminal to view the service journal.")
        subprocess.run(["journalctl", "-u", unit, "-n", "40", "-p", "warning", "--no-pager"], check=True)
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
        print(f"{mark} {LABELS[name]} listener {action}: {state}{note}")
        return
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Passwords are managed in an interactive terminal.")
    original = path.read_bytes()
    config = json.loads(original)
    auth = config.get("auth", {})
    passwords = auth.get("config")
    if auth.get("mode") not in ("password", "passwords") or not isinstance(passwords, list) or not all(isinstance(p, str) for p in passwords):
        raise ValueError("This listener does not use a local password list.")
    if action == "list passwords":
        for index, password in enumerate(passwords, 1):
            print(f"{index}. {password}")
        return
    if action == "add password":
        new_password = secrets.token_urlsafe(32)
        passwords.append(new_password)
        mutate_passwords(unit, path, original, config)
        print(f"New {name} password: {new_password}")
    elif action == "revoke password":
        if len(passwords) < 2:
            raise ValueError("Add a replacement before revoking the last password.")
        for index, password in enumerate(passwords, 1):
            print(f"{index}. …{password[-4:] if len(password) > 4 else '****'}")
        selection = input("Password number to revoke (Enter cancels): ").strip()
        if not selection:
            return
        if not selection.isdigit() or not 1 <= int(selection) <= len(passwords):
            raise ValueError("Invalid password number.")
        if input(f"Revoke password {selection} for {name}? [y/N] ").strip().lower() != "y":
            return
        passwords.pop(int(selection) - 1)
        mutate_passwords(unit, path, original, config)
        print("Password revoked.")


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


def dispatch(name, action):
    if action in ("status", "logs", "list passwords"):
        manage(name, action)
        return
    with contextlib.ExitStack() as stack:
        # Use the same lock order as the combined and iPhone-only installers.
        for file in ("litron-listeners.lock", "litron-hysteria-ios.lock"):
            lock = stack.enter_context(open("/run/lock/" + file, "a"))
            fcntl.flock(lock, fcntl.LOCK_EX)
        manage(name, action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=("status", "start", "stop", "restart", "logs", "watchdog"))
    parser.add_argument("listener", nargs="?", choices=SERVICES)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        raise ValueError("Run this on the VPS with sudo.")
    if args.action == "watchdog":
        watchdog()
        return
    if args.action:
        if args.listener:
            dispatch(args.listener, args.action)
        elif args.action == "status":
            dashboard()
        else:
            parser.error("Choose legacy or ios for this action.")
        return
    while True:
        clear_screen()
        dashboard()
        print(f"  {C.bold}1{C.reset} Android   {C.bold}2{C.reset} iPhone   {C.bold}r{C.reset} Refresh   {C.bold}0{C.reset} Exit")
        choice = input(f"\n  {C.cyan}›{C.reset} ").strip().lower()
        if choice in ("0", "q", "exit"):
            return
        name = {"1": "legacy", "2": "ios"}.get(choice)
        if name:
            listener_menu(name)


def listener_menu(name):
    groups = (("Service", ("1", "2", "3", "4", "5")), ("Passwords", ("6", "7", "8")))
    while True:
        clear_screen()
        print(banner(f"{LABELS[name]} listener"))
        manage(name, "status")
        print()
        for title, keys in groups:
            items = "   ".join(f"{C.bold}{key}{C.reset} {ACTIONS[key].capitalize()}" for key in keys)
            print(f"  {C.dim}{pad(title, 10)}{C.reset}{items}")
        print(f"  {C.dim}{pad('', 10)}{C.reset}{C.bold}0{C.reset} Back")
        choice = input(f"\n  {C.cyan}›{C.reset} ").strip().lower()
        if choice in ("0", "b", ""):
            return
        action = ACTIONS.get(choice)
        if not action:
            continue
        print()
        try:
            dispatch(name, action)
        except (ValueError, OSError, subprocess.CalledProcessError) as error:
            print(f"{C.red}✖ {error}{C.reset}", file=sys.stderr)
        pause()

if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit(130)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
