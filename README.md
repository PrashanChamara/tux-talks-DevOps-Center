<div align="center">

# Tux Talks

### The Agentless, High-Performance DevOps Dashboard for Modern Server Management.

Manage every Linux server in your fleet from a single, beautiful interface —
no agents, no bloat, just SSH.

---

![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-black?logo=flask)
![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM-green)

</div>

---

## Screenshots

<table>
  <tr>
    <td><img src="screenshots/dashboard.png" alt="Dashboard" /></td>
    <td><img src="screenshots/docker.png" alt="Docker Manager" /></td>
  </tr>
  <tr>
    <td align="center"><em>Dashboard — Live Server Overview</em></td>
    <td align="center"><em>Docker Container Management</em></td>
  </tr>
  <tr>
    <td><img src="screenshots/firewall.png" alt="Firewall Manager" /></td>
    <td><img src="screenshots/maintenance.png" alt="Maintenance Suite" /></td>
  </tr>
  <tr>
    <td align="center"><em>UFW Firewall Manager</em></td>
    <td align="center"><em>Maintenance & Security Suite</em></td>
  </tr>
</table>

---

## Why Tux Talks?

Most server dashboards require installing agents, daemons, or heavyweight infrastructure on every machine you want to manage. **Tux Talks does not.**

It connects to your servers over plain SSH — the same protocol you already use every day. If a server accepts an SSH connection, Tux Talks can manage it. Nothing to install. Nothing to maintain. No attack surface added.

| Feature | Tux Talks | Typical Dashboard |
|---|---|---|
| Requires agent on server | **No** | Yes |
| Encrypted credential storage | **AES-256-GCM** | Varies |
| Self-hostable | **Yes** | Sometimes |
| Dependency | **SSH only** | Agent + port + daemon |
| UI approach | **Glassmorphism, dark** | Varies |

---

## Features — All 14 Pillars

### Core Management
| Pillar | Description |
|--------|-------------|
| **SSH Manager** | Add servers with password or PEM key auth. Credentials encrypted before storage. Connection is tested live on add. |
| **Docker Management** | List, start, stop, restart, and remove containers. Two-stage confirmation for destructive removes. Pull new images. View live container logs. |
| **Service Health** | Monitor systemd services with iOS-style toggles. Restart individual services. Scan all open listening ports with process labels. |
| **System Logs** | Stream syslog, auth.log, and kern.log with color-coded severity. Auto-refresh mode. Automatic journalctl fallback for Fedora/RHEL/CentOS. |
| **Backup Engine** | Create tar.gz folder backups or mysqldump database backups directly on the server. Restore or delete backups from the UI. |
| **Cronjob Creator** | Schedule cron jobs with human-friendly dropdowns (Daily, Weekly, etc.). Live cron expression preview. Automatic crontab backup before every change. |
| **One-Click Deploy** | Trigger `git pull` or `git clone` on the server and run a post-deploy command — all with live terminal output in the browser. |

### Security
| Pillar | Description |
|--------|-------------|
| **UFW Firewall** | View, add, and delete UFW rules. Enable/disable the firewall with a confirmation gate. Triple-gate warning before blocking Port 22. |
| **SSH Key Warden** | Read `~/.ssh/authorized_keys` and list all authorized public keys with their comment/label. Revoke individual keys with a single click. |
| **Master Password Auth** | Single-tenant session-based login. Password hashed with werkzeug PBKDF2. All API routes protected. Automatic redirect to `/login` when unauthenticated. |

### Monitoring & Maintenance
| Pillar | Description |
|--------|-------------|
| **Resource Monitoring** | Live CPU, RAM, and disk sparklines polled every 60 seconds per server. Visual progress bars with color-coded thresholds. |
| **System Updates** | Check pending APT/DNF package updates. Run security upgrades directly. Reboot-required badge detection. |
| **SSL Certificate Manager** | Parse `certbot certificates` output to list domains and days remaining. Red highlight for certificates expiring in < 10 days. One-click renewal. |
| **Smart Disk Cleanup** | Three targeted cleanup actions: Docker junk (`docker system prune`), system package cache (`apt autoremove && apt clean`), and old journal logs (`journalctl --vacuum-time=7d`). |

---

## Security Architecture

Credentials stored in `data/servers.json` are **never stored in plaintext**.

```
User Password ──► AES-256-GCM encrypt ──► random 96-bit nonce (per call) ──► base64url ──► servers.json
                  (key from .env)
```

- **Algorithm**: AES-256-GCM (authenticated encryption — protects against both decryption and tampering)
- **Nonce**: 96-bit random nonce generated fresh for every encryption call
- **Key storage**: 32-byte key lives only in `.env` (never in the repository)
- **Master password**: Hashed with werkzeug's PBKDF2-SHA256 — the plaintext never touches disk

---

## Quick Start

### Prerequisites

- Python 3.10+
- A Linux/macOS machine to run the dashboard on
- One or more remote Linux servers with SSH access

### 1. Clone & Install

```bash
git clone https://github.com/your-username/tux-talks.git
cd tux-talks
pip install -r requirements.txt
```

### 2. Generate Keys & Set Master Password

Run this **once** before first launch. It writes your encryption keys and master login password to `.env`.

```bash
python generate_key.py
```

You will be prompted to choose a master password for the web login. It must be at least 8 characters.

### 3. Start the Server

```bash
python app.py
```

Open **http://localhost:5000** in your browser. Log in with the password you just set.

### 4. Add Your First Server

Click **Add Server**, enter the IP address, SSH username, and either a password or PEM private key. Tux Talks will verify the connection live before saving.

---

## Project Structure

```
tux-talks/
├── app.py                 # Flask application — all API routes
├── config.py              # Environment config & key validation
├── crypto.py              # AES-256-GCM encrypt/decrypt helpers
├── generate_key.py        # One-time key & password setup script
├── requirements.txt       # Python dependencies
├── .env                   # ← NOT in git — generated by generate_key.py
├── data/
│   └── servers.json       # ← NOT in git — encrypted server list
├── static/
│   ├── css/custom.css     # Glassmorphism theme & component styles
│   └── js/main.js         # All frontend logic (no framework, pure JS)
└── templates/
    ├── index.html          # Main dashboard
    └── login.html          # Login page
```

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Flask 3, Flask-SocketIO, Eventlet |
| SSH | Paramiko (agentless, no client tools required) |
| Encryption | Python `cryptography` library — AES-256-GCM |
| Frontend | Tailwind CSS (CDN), Lucide Icons, Vanilla JS |
| UI Style | Glassmorphism dark theme — `backdrop-filter: blur()` surfaces |

---

## Design Philosophy

Tux Talks is built around three **Gold Rules** that govern every feature:

1. **No Naked Errors** — Every failure shows a friendly, actionable message. Python tracebacks never reach the browser.
2. **Visual Feedback** — Every async operation shows a spinner. Buttons are disabled during requests. Users always know something is happening.
3. **Single Pane Rule** — Every tool opens in a modal overlay. No new tabs, no page navigations, no context loss.

---

## Supported Linux Distributions

Tux Talks is tested on and handles distribution differences for:

- **Ubuntu / Debian** (APT, syslog, UFW)
- **Fedora / RHEL / CentOS** (DNF, journalctl fallback, firewalld note)
- Any distribution with **systemd** and **SSH**

---

## Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you would like to change.

This project follows the [Contributor Covenant](https://www.contributor-covenant.org/) code of conduct.

---

## License

Copyright (c) 2026 Prashan Chamara

This project is licensed under the **GNU General Public License v3.0**.
See the [LICENSE](LICENSE) file for details.

> You are free to use, study, share, and improve this software — provided that derivative works remain open-source under the same license.

---

## Contact & Contribution

I built Tux-Talks to bridge the gap between complex terminal commands and beautiful, accessible design. If you find this tool helpful or want to collaborate, feel free to reach out!

**Author:** Prashan Chamara
**Website:** [tux-talks.space](https://tux-talks.space)

**Ways to contribute:**
- **Report a bug** — open a [GitHub Issue](../../issues) with steps to reproduce
- **Suggest a feature** — ideas for new pillars or UX improvements are always welcome
- **Submit a pull request** — please open an issue first for any significant change

---

<div align="center">
  <sub>Built with care for Linux administrators who deserve better tools.</sub>
  <br/>
  <sub><a href="https://tux-talks.space">tux-talks.space</a> · Copyright (c) 2026 Prashan Chamara · GPLv3</sub>
</div>
