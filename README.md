
![UDP Li-Quest Banner](https://raw.githubusercontent.com/gdt3ch/udp-li-quest/main/banner.png)

# UDP Li-Quest <sup>`v1.0`</sup>

**UDP Li-Quest** is a powerful and easy-to-use installer and manager for the Hysteria-based UDP server. This project is designed to simplify the setup and administration of a secure and high-performance UDP tunnel, ideal for gaming, streaming, and other latency-sensitive applications.

## Install and manage both listeners

Copy `install-combined.py` and `manage-listeners.py` together to the VPS. On your existing UDP Li-Quest server, run:

```bash
sudo python3 install-combined.py
sudo litron-menu
```

The installer detects the legacy systemd unit, verifies its UDP socket and enables it at boot. It installs the independent iPhone listener and copies the management menu to `/usr/local/sbin/litron-menu`. The hostname, public certificate, firewall and unattended options are described below. If iPhone setup fails, the working legacy service stays available and the combined installer can be rerun.

On a replacement VPS, restore the legacy certificate, key and any ACL or other referenced files to permanent locations. Pass `--legacy-config /path/to/saved/config.json`. This installs a legacy unit from the saved settings and, when needed, downloads the checksum-pinned Hysteria v1.3.5 executable for Linux amd64 or arm64. Restore any custom provider firewall or port-forwarding rules used by existing Android clients separately. Run `--check` for a read-only preflight.

The menu provides per-service status, start, stop, restart, warning logs and password management. Adding or revoking a password restarts the selected listener if active, briefly interrupting its sessions. A failed restart restores the previous configuration. To see both statuses directly, run `sudo litron-menu status`. To restart only the iPhone listener, run `sudo litron-menu restart ios`.

**Port range.** Clients may connect to any UDP port from 10000 to 65000; the combined installer redirects that range to the legacy listener, which both apps share (the Android app hops across 20000-50000; iPhone builds 7 and later send the same obfs and can use any port in the range). The redirect is a dedicated nftables table (`inet litron_udp`) loaded by `litron-udp-port-range.service`. Only new flows are redirected, so the server's own outbound UDP is unaffected, and the watchdog reapplies the table if a firewall reload removes it. Change it with `--port-range FIRST-LAST` or `off`. To give the iPhone listener (8443) its own range instead, pass for example `--port-range 10000-50000 --ios-port-range 50001-65000`; the ranges must not overlap. The installer refuses a range that would hide another UDP service. Your provider firewall must allow UDP 10000-65000 (and 8443 if iPhone builds older than 7 connect directly).

**One shared listener.** iPhone builds 7 and later send the same obfs as Android, so the legacy listener can serve both apps. `sudo python3 install-combined.py --ios-listener off` removes the separate iPhone listener (8443) with its config, drop-ins and renewal hook, keeps one port range for the shared listener, and remembers the choice so later reruns need no hostname and leave it removed. Add the iPhone profile's password to the legacy listener's passwords (or share one) and point the iPhone profile at the legacy port. `--ios-listener on` restores the separate listener.

**UDP gateway.** The Android app (in Hysteria mode) and SSH clients carry UDP through the tunnel to `127.0.0.1:7300`. The installer builds `badvpn-udpgw` from the final upstream release (1.999.130, pinned and checksum-verified) and runs it as `litron-udpgw.service`, listening only on localhost as an unprivileged dynamic user. Without it, UDP from those clients (DNS, calls, games, QUIC) fails with "connection refused" in the listener log. Pass `--udpgw off` to skip it.

**Obfs.** `--obfs VALUE` sets an obfuscation password on the legacy listener (`--obfs none` removes it). Both the Android app and iPhone builds 7+ send the server's Username field from Litron Admin as their obfs, so both must match. The separate iPhone listener on 8443 does not use obfs.

**Uninstall.** `sudo python3 install-combined.py --uninstall` removes the iPhone listener, the watchdog, the port-range redirect, the drop-ins, renewal hooks and `litron-menu`, after you confirm. The Android listener keeps running unless you add `--remove-legacy`, which only removes a service this installer created and keeps `/etc/hysteria/config.json`. Certificates, the Hysteria binary and firewall rules are kept.

**Auto-restart.** Both listeners get a systemd drop-in (`Restart=always`, no start-rate limit), so a crash or any exit restarts them after 3 seconds. In combined mode, `litron-listeners-watchdog.timer` also checks every minute. It restarts an enabled listener that is stopped, failed or no longer bound to its UDP port, including after a manual `systemctl stop`. To keep a listener down on purpose, use `sudo litron-menu stop <legacy|ios>`. That hold lasts until `start`, `restart` or a reboot. `systemctl disable` also exempts a listener from the watchdog.

## Add Litron iPhone support to an existing server

On the Linux VPS running the Android service, point a DNS hostname you control at the server. Allow inbound TCP 80 for certificate issuance and renewals and UDP 8443 for the iPhone listener in the provider firewall. Any published AAAA record must also reach the server.

From the modified checkout run:

```bash
sudo bash installer.sh --ios
```

Enter the hostname and contact email when prompted. The automatic issuance flow registers with Let's Encrypt, accepts its subscriber agreement and uses Certbot HTTP-01. The standalone Python installer also works directly (`sudo python3 install-ios.py`).

For an unattended install, provide the two inputs up front:

```bash
sudo bash installer.sh --ios --hostname vpn.example.org --email admin@example.org
```

If an existing HTTP website listens on port 80, add `--webroot /path/to/its/document-root`; that website must serve the ACME challenge for your hostname. Alternatively, supply `--fullchain /absolute/path/to/fullchain.pem --key /absolute/path/to/privkey.pem` to use certificates managed elsewhere. Restart the iPhone service after renewing externally managed certificates.

The installer installs Certbot with apt when needed, requests or reuses the named certificate, enables the Certbot renewal timer, and installs a renewal hook to restart the iPhone service. It opens the required ports in active UFW or firewalld, creates a separate random password and enables the systemd service at boot. Repeating the same command reuses an existing matching installation and password. A successful run verifies local UDP socket ownership. Use `--check` for a read-only preflight. The installer requires Linux with Python 3.8+, systemd 247+, OpenSSL, ss, and the existing Hysteria v1 binary.

The default is **8443/UDP**. The upstream Android installer redirects **10000–65000/UDP**, including 18443. For hosting-provider firewalls or custom nftables rules, allow the required ports through your existing management system.

In Litron Admin, open the iPhone Hysteria v1 profile and set its UDP host and port to the values printed at completion. The installer prints a command to retrieve the generated password privately. Publish the profile and connect from the iPhone. For service logs use `sudo journalctl -u litron-hysteria-ios`.

## ✨ Features

-   **🚀 Automated Installer:** A single command to set up the entire server environment.
-   **📊 User Management:** An interactive menu-driven manager for adding, editing, and removing users.
-   **⚙️ Dynamic Configuration:** Real-time updates to the server configuration without manual file editing.
-   **🔒 Secure:** Generates self-signed SSL certificates for encrypted communication.
-   **⚡ High Performance:** Built on Hysteria, a feature-rich proxy and relay tool optimized for lossy and unstable networks.
-   **🎨 Modern Interface:** A visually appealing and user-friendly command-line interface with loaders and progress indicators.

## 📦 Installation

To install UDP Li-Quest on your Debian-based server (e.g., Ubuntu), simply run the following command:

```bash
bash <(curl -s -H "Cache-Control: no-cache" https://raw.githubusercontent.com/gdt3ch/udp-li-quest/main/installer.sh)
```

The installer will automatically handle the following:
1.  **Dependency Checks:** Ensures all required packages (`curl`, `sqlite3`, `jq`, `figlet`, `lolcat`) are installed.
2.  **Hysteria Binary:** Downloads and installs the latest Hysteria binary.
3.  **Configuration:** Creates the necessary configuration files.
4.  **User Database:** Sets up a SQLite database for user management.
5.  **SSL Certificates:** Generates self-signed certificates for secure connections.
6.  **Systemd Service:** Configures and enables the `tcp-server` service.
7.  **Firewall Rules:** Sets up `iptables` rules for traffic forwarding.
8.  **Manager Script:** Installs the `udpli` command for easy server management.

## 🛠️ Usage

Once the installation is complete, you can manage your server using the `udpli` command:

```bash
udpli
```

This will open the UDP Li-Quest Manager, an interactive menu where you can perform the following actions:

-   **Add, Edit, or Delete Users:** Easily manage user credentials.
-   **View Users:** List all current users.
-   **Modify Server Settings:** Change the domain, obfuscation string, and speed limits.
-   **Restart Server:** Apply changes by restarting the Hysteria service.
-   **Uninstall Server:** Completely remove the UDP Li-Quest server and all its components.

> Thank you
