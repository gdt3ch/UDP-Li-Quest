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
ACTIONS = {"1": "status", "2": "start", "3": "stop", "4": "restart", "5": "logs",
           "6": "list passwords", "7": "add password", "8": "revoke password"}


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
        state = output("systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState")
        print(f"{name}: {unit}\n{state}")
        if path.is_file():
            listen = json.loads(path.read_text()).get("listen", "(missing)")
            print(f"Configured listener: {listen}")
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
        print(f"{unit}: {output('systemctl', 'show', unit, '-p', 'ActiveState', '--value')}")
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
            for name in SERVICES:
                dispatch(name, "status")
        else:
            parser.error("Choose legacy or ios for this action.")
        return
    while True:
        print("\nLitron listeners\n1. Legacy Android\n2. iPhone\n0. Exit")
        choice = input("> ").strip()
        if choice == "0":
            return
        name = {"1": "legacy", "2": "ios"}.get(choice)
        if not name:
            continue
        print(f"\n{name} service")
        for key, action in ACTIONS.items():
            print(f"{key}. {action.capitalize()}")
        print("0. Back")
        action = ACTIONS.get(input("> ").strip())
        if action:
            try:
                dispatch(name, action)
            except (ValueError, OSError, subprocess.CalledProcessError) as error:
                print(error, file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit(130)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
