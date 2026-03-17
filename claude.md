# Project: Tux-Talks - DevOps Control Center

## 1. Project Goal
Build a beautiful, professional web-based "single-pane-of-glass" Linux desktop/web app for managing multiple VPS, Docker, and system services without manual SSH terminal work.

## 2. Core Technical Targets (The 9 Pillars)
1. **Multi-server SSH Manager:** Encrypted storage of credentials with ability to group servers (e.g., "Production", "Testing").
2. **Docker Management:** Full UI for pulling images, running containers, viewing logs, and executing commands (`exec`).
3. **Service Health Monitoring:** Manage systemd services, active processes, and open ports.
4. **Log Aggregator:** Real-time `tail -f` streaming from multiple servers into one dashboard view.
5. **Backup Engine:** Visual scheduler for automated backups with versioning and one-click restore.
6. **Firewall Manager:** User-friendly UI for UFW/iptables rule management.
7. **Resource Monitoring:** Graphical charts for CPU, RAM, Disk, and Network usage.
8. **One-Click Deploy:** Automated Git pull followed by systemctl restart scripts for CI/CD.
9. **Visual Cronjob Creator:** GUI for scheduling and managing crontab tasks.

## 3. Technology Stack
- **Backend:** Python (Flask) utilizing `paramiko` (SSH), `docker-py`, and `cryptography`.
- **Frontend:** HTML5, Tailwind CSS, and JavaScript (using Socket.io for real-time logs).
- **Architecture:** Agentless (The app logs into remote servers via SSH keys).

## 4. Security Philosophy
- All sensitive keys must be AES-256 encrypted at rest.
- Minimal footprint on target servers (no agents required).
