# Copyright (c) 2026 Prashan Chamara - Tux-Talks
"""
Tux Talks — DevOps Control Center
Main Flask application — SSH Manager + Docker + Service Health + Firewall +
Monitoring + Logs + Backup + Deploy + Cron + Maintenance + Auth
Hardened: try/finally SSH cleanup, tightened input validation, configurable timeouts.
"""
import hmac
import json
import logging
import os
import re
import secrets
import shlex
import time
import uuid
from collections import defaultdict
from datetime import timedelta
from functools import wraps

import paramiko
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_socketio import SocketIO
from werkzeug.security import check_password_hash

from config import (
    SECRET_KEY, SERVERS_FILE, SSH_CONNECT_TIMEOUT, SSH_BANNER_TIMEOUT,
    MASTER_PASSWORD_HASH,
)
from crypto import encrypt, decrypt

# ---------------------------------------------------------------------------
# App bootstrap
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    # Set SESSION_COOKIE_SECURE=true in .env when serving over HTTPS
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
)

# Restrict SocketIO to same-origin only (no cross-origin WebSocket)
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins=[])

os.makedirs(os.path.dirname(SERVERS_FILE), exist_ok=True)

# ---------------------------------------------------------------------------
# Audit logging  (logs/audit.log — all state-changing operations)
# ---------------------------------------------------------------------------
os.makedirs("logs", exist_ok=True)
_audit_logger = logging.getLogger("tux_audit")
_audit_handler = logging.FileHandler(os.path.join(os.path.dirname(__file__), "logs", "audit.log"))
_audit_handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
_audit_logger.addHandler(_audit_handler)
_audit_logger.setLevel(logging.INFO)


def _audit(action: str, server_name: str = "", detail: str = "") -> None:
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "unknown").split(",")[0].strip()
    _audit_logger.info(f'ip={ip!r} action={action!r} server={server_name!r} detail={detail!r}')


# ---------------------------------------------------------------------------
# Login rate limiting  (in-memory; resets on restart — acceptable for single-host)
# ---------------------------------------------------------------------------
_login_attempts: dict[str, list[float]] = defaultdict(list)
_RATE_LIMIT_MAX    = 10   # max failed attempts
_RATE_LIMIT_WINDOW = 300  # 5-minute rolling window


def _check_rate_limit(ip: str) -> tuple[bool, int]:
    """Return (allowed, retry_after_seconds). Records a new attempt on each call."""
    now = time.time()
    _login_attempts[ip] = [t for t in _login_attempts[ip] if now - t < _RATE_LIMIT_WINDOW]
    if len(_login_attempts[ip]) >= _RATE_LIMIT_MAX:
        retry = int(_RATE_LIMIT_WINDOW - (now - _login_attempts[ip][0]))
        return False, retry
    _login_attempts[ip].append(now)
    return True, 0


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "message": "Authentication required."}), 401
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# CSRF protection  (stateless double-submit via session token + request header)
# ---------------------------------------------------------------------------
def _get_csrf_token() -> str:
    """Return (and lazily create) the per-session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.before_request
def _enforce_csrf():
    """Validate CSRF token on all state-changing API calls for authenticated sessions."""
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    if not request.path.startswith("/api/"):
        return
    if not session.get("authenticated"):
        return  # unauthenticated requests are blocked by login_required anyway
    token    = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    if not token or not expected or not hmac.compare_digest(token, expected):
        _audit("CSRF_REJECTED", detail=request.path)
        return jsonify({"success": False, "message": "Request validation failed."}), 403


# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------
def _load_servers() -> list[dict]:
    if not os.path.exists(SERVERS_FILE):
        return []
    with open(SERVERS_FILE) as f:
        return json.load(f)


def _save_servers(servers: list[dict]) -> None:
    with open(SERVERS_FILE, "w") as f:
        json.dump(servers, f, indent=2)


def _safe_server(s: dict) -> dict:
    """Strip sensitive fields before sending to the client."""
    return {k: v for k, v in s.items() if k not in ("password", "ssh_key")}


# ---------------------------------------------------------------------------
# SSH helper
# ---------------------------------------------------------------------------
def _ssh_connect(server: dict) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    password = decrypt(server["password"]) if server.get("password") else None

    client.connect(
        hostname=server["host"],
        port=int(server.get("port", 22)),
        username=server["username"],
        password=password,
        timeout=SSH_CONNECT_TIMEOUT,
        banner_timeout=SSH_BANNER_TIMEOUT,
        allow_agent=False,
        look_for_keys=False,
    )
    return client


def _sudo_prefix(pw: str) -> str:
    """Return a shell snippet that authenticates sudo via stdin (-Sv), or ''.

    Using '&&' means: if the password is wrong the main command is skipped
    and the caller's 'sudo:' + 'password' detection still fires.
    """
    if not pw:
        return ""
    return f"echo {shlex.quote(pw)} | sudo -Sv 2>&1 && "


def _run_command(server: dict, cmd: str, timeout: int = 15) -> tuple[str, str]:
    """Run a single command; return (stdout, stderr).

    The SSH connection is always explicitly closed, even when an exception is
    raised mid-read — preventing silent socket leaks on slow or dropped servers.
    Use a longer `timeout` for commands that may run for many seconds (backup,
    git clone, docker pull).
    """
    client = _ssh_connect(server)
    try:
        _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode(errors="replace").strip()
        err = stderr.read().decode(errors="replace").strip()
        return out, err
    finally:
        client.close()


# ---------------------------------------------------------------------------
# Routes — Auth
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET"])
def login_page():
    if session.get("authenticated"):
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/login", methods=["POST"])
def login_submit():
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()
    allowed, retry_after = _check_rate_limit(ip)
    if not allowed:
        _audit("LOGIN_RATE_LIMITED", detail=f"retry_after={retry_after}s")
        return jsonify({
            "success": False,
            "message": f"Too many login attempts. Please wait {retry_after} seconds.",
        }), 429

    data     = request.get_json(force=True) or {}
    password = data.get("password", "")

    if not MASTER_PASSWORD_HASH:
        # No password set — allow access but warn
        session["authenticated"] = True
        session.permanent = True
        csrf = _get_csrf_token()
        _audit("LOGIN_SUCCESS", detail="no_password_configured")
        return jsonify({"success": True, "csrf_token": csrf})

    if check_password_hash(MASTER_PASSWORD_HASH, password):
        session["authenticated"] = True
        session.permanent = True
        csrf = _get_csrf_token()
        # Clear failed-attempt counter on success
        _login_attempts.pop(ip, None)
        _audit("LOGIN_SUCCESS")
        return jsonify({"success": True, "csrf_token": csrf})

    _audit("LOGIN_FAILED")
    return jsonify({"success": False, "message": "Incorrect password."}), 401


@app.route("/logout", methods=["POST"])
def logout():
    _audit("LOGOUT")
    session.clear()
    return jsonify({"success": True})


@app.route("/api/csrf-token", methods=["GET"])
@login_required
def csrf_token_endpoint():
    """Return the CSRF token for this session (used by the SPA on page load)."""
    return jsonify({"token": _get_csrf_token()})


@app.route("/health", methods=["GET"])
def health():
    """Health-check endpoint for load balancers and uptime monitors."""
    return jsonify({"status": "ok", "timestamp": time.time()})


# ---------------------------------------------------------------------------
# Routes — pages
# ---------------------------------------------------------------------------
@app.route("/")
@login_required
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# API — server CRUD
# ---------------------------------------------------------------------------
@app.route("/api/servers", methods=["GET"])
@login_required
def list_servers():
    servers = _load_servers()
    return jsonify([_safe_server(s) for s in servers])


@app.route("/api/servers", methods=["POST"])
@login_required
def add_server():
    data = request.get_json(force=True)

    required = ("name", "host", "username")
    missing = [f for f in required if not data.get(f, "").strip()]
    if missing:
        return jsonify({"success": False, "message": f"Missing fields: {', '.join(missing)}"}), 400

    if not data.get("password") and not data.get("ssh_key"):
        return jsonify({"success": False, "message": "Provide either a password or an SSH private key."}), 400

    # Build a temporary server dict to test the connection before saving
    test_server = {
        "host":     data["host"].strip(),
        "port":     int(data.get("port") or 22),
        "username": data["username"].strip(),
        "password": encrypt(data["password"]) if data.get("password") else "",
        "ssh_key":  encrypt(data["ssh_key"])  if data.get("ssh_key")  else "",
    }
    try:
        client = _ssh_connect(test_server)
        client.close()
    except paramiko.AuthenticationException:
        return jsonify({
            "success": False,
            "message": "Connection Failed: Authentication error. Check your username and password.",
        }), 400
    except Exception:
        return jsonify({
            "success": False,
            "message": "Connection Failed: Could not reach the server. Check the IP address and port.",
        }), 400

    server = {
        "id":         str(uuid.uuid4()),
        "name":       data["name"].strip(),
        "host":       test_server["host"],
        "port":       test_server["port"],
        "username":   test_server["username"],
        "password":   test_server["password"],
        "ssh_key":    test_server["ssh_key"],
        "group":      data.get("group", "Default").strip() or "Default",
        "notes":      data.get("notes", "").strip()[:500],
        "status":     "online",
        "tags":       data.get("tags", []),
        "added_at":   time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    servers = _load_servers()
    servers.append(server)
    _save_servers(servers)

    _audit("SERVER_ADDED", server["name"], f"host={server['host']}")
    return jsonify({"success": True, "server": _safe_server(server)}), 201


@app.route("/api/servers/<server_id>", methods=["DELETE"])
@login_required
def delete_server(server_id):
    servers = _load_servers()
    target  = next((s for s in servers if s["id"] == server_id), None)
    updated = [s for s in servers if s["id"] != server_id]
    if len(updated) == len(servers):
        return jsonify({"success": False, "message": "Server not found."}), 404
    _save_servers(updated)
    _audit("SERVER_DELETED", target.get("name", server_id) if target else server_id)
    return jsonify({"success": True})


@app.route("/api/servers/<server_id>", methods=["PATCH"])
@login_required
def update_server(server_id):
    data = request.get_json(force=True)
    servers = _load_servers()
    for s in servers:
        if s["id"] == server_id:
            for field in ("name", "host", "port", "username", "group", "notes"):
                if field in data:
                    val = data[field]
                    s[field] = val.strip()[:500] if field == "notes" else val
            if data.get("password"):
                s["password"] = encrypt(data["password"])
            if data.get("ssh_key"):
                s["ssh_key"] = encrypt(data["ssh_key"])
            _save_servers(servers)
            _audit("SERVER_UPDATED", s.get("name", server_id))
            return jsonify({"success": True, "server": _safe_server(s)})
    return jsonify({"success": False, "message": "Server not found."}), 404


# ---------------------------------------------------------------------------
# API — server actions
# ---------------------------------------------------------------------------
@app.route("/api/servers/<server_id>/test", methods=["POST"])
@login_required
def test_connection(server_id):
    servers = _load_servers()
    server = next((s for s in servers if s["id"] == server_id), None)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    try:
        client = _ssh_connect(server)
        client.close()
        server["status"] = "online"
        _save_servers(servers)
        return jsonify({"success": True, "status": "online"})
    except paramiko.AuthenticationException:
        server["status"] = "offline"
        _save_servers(servers)
        return jsonify({
            "success": False,
            "status": "offline",
            "message": "Authentication failed. Please double-check your username and password.",
        })
    except Exception:
        server["status"] = "offline"
        _save_servers(servers)
        return jsonify({
            "success": False,
            "status": "offline",
            "message": "We couldn't reach your server. Please check the IP address and port.",
        })


@app.route("/api/servers/<server_id>/stats", methods=["GET"])
@login_required
def server_stats(server_id):
    servers = _load_servers()
    server = next((s for s in servers if s["id"] == server_id), None)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    try:
        cpu_cmd  = "top -bn1 | grep 'Cpu(s)' | awk '{print $2}'"
        ram_cmd  = "awk '/MemTotal/{t=$2}/MemAvailable/{a=$2}END{printf \"%.1f %.1f\",t/1024/1024,(t-a)/1024/1024}' /proc/meminfo"
        disk_cmd = "df -h / | awk 'NR==2{print $2, $3, $5}'"
        up_cmd   = "uptime -p"
        os_cmd   = "cat /etc/os-release | grep PRETTY_NAME | cut -d= -f2 | tr -d '\"'"

        results = {}
        for name, cmd in [("cpu", cpu_cmd), ("ram", ram_cmd),
                          ("disk", disk_cmd), ("uptime", up_cmd), ("os", os_cmd)]:
            out, _ = _run_command(server, cmd)
            results[name] = out

        cpu_pct = float(results["cpu"].replace(",", ".")) if results["cpu"] else 0.0
        ram_parts  = results["ram"].split()
        disk_parts = results["disk"].split()

        return jsonify({
            "success": True,
            "cpu":    {"percent": round(cpu_pct, 1)},
            "ram":    {
                "total_gb": float(ram_parts[0]) if len(ram_parts) > 1 else 0,
                "used_gb":  float(ram_parts[1]) if len(ram_parts) > 1 else 0,
            },
            "disk":   {
                "total":    disk_parts[0] if len(disk_parts) > 2 else "N/A",
                "used":     disk_parts[1] if len(disk_parts) > 2 else "N/A",
                "percent":  disk_parts[2].replace("%", "") if len(disk_parts) > 2 else "0",
            },
            "uptime": results["uptime"],
            "os":     results["os"],
        })
    except Exception:
        return jsonify({
            "success": False,
            "message": "We couldn't retrieve stats. The server may be unreachable.",
        })


# ---------------------------------------------------------------------------
# API — Docker Management (Pillar 2)
# ---------------------------------------------------------------------------

_CONTAINER_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.\-]*$')
_IMAGE_RE     = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.\-/:@]*$')


def _get_server_or_404(server_id):
    servers = _load_servers()
    server  = next((s for s in servers if s["id"] == server_id), None)
    return server, servers


@app.route("/api/servers/<server_id>/docker/containers", methods=["GET"])
@login_required
def docker_list_containers(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    try:
        probe, probe_err = _run_command(server, "docker info 2>&1 | head -2")
        if "command not found" in probe_err or "not found" in probe.lower():
            return jsonify({
                "success": False, "docker_missing": True,
                "message": "Docker is not installed on this server.",
            })
        if "permission denied" in probe.lower() or "Cannot connect" in probe:
            return jsonify({
                "success": False, "docker_missing": True,
                "message": (
                    "Docker is installed but this user can't access it. "
                    "Add the user to the 'docker' group: sudo usermod -aG docker $USER"
                ),
            })

        out, _ = _run_command(
            server,
            "docker ps -a --format "
            "'{\"id\":\"{{.ID}}\",\"name\":\"{{.Names}}\","
            "\"image\":\"{{.Image}}\",\"state\":\"{{.State}}\","
            "\"status\":\"{{.Status}}\",\"ports\":\"{{.Ports}}\"}'"
        )
        containers = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                c = json.loads(line)
                containers.append({
                    "id":     c.get("id", "")[:12],
                    "name":   c.get("name", "").lstrip("/"),
                    "image":  c.get("image", ""),
                    "state":  c.get("state", "").lower(),
                    "status": c.get("status", ""),
                    "ports":  c.get("ports", ""),
                })
            except json.JSONDecodeError:
                continue
        return jsonify({"success": True, "containers": containers})
    except Exception:
        return jsonify({
            "success": False,
            "message": "Couldn't connect to Docker. Please verify your server is reachable.",
        })


@app.route("/api/servers/<server_id>/docker/containers/<container_name>/action",
           methods=["POST"])
@login_required
def docker_container_action(server_id, container_name):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    if not _CONTAINER_RE.match(container_name):
        return jsonify({"success": False, "message": "Invalid container name."}), 400

    data   = request.get_json(force=True)
    action = data.get("action", "").lower()
    if action not in {"start", "stop", "restart", "remove"}:
        return jsonify({"success": False, "message": f"Unknown action '{action}'."}), 400

    try:
        cmd = (f"docker rm -f {container_name}" if action == "remove"
               else f"docker {action} {container_name}")
        out, err = _run_command(server, f"{cmd} 2>&1")
        combined = (out + err).lower()
        if "error" in combined or "no such container" in combined:
            return jsonify({
                "success": False,
                "message": (
                    f"Couldn't {action} '{container_name}'. "
                    "The container may not exist or Docker reported an error."
                ),
            })
        return jsonify({"success": True,
                        "message": f"'{container_name}' {action}ed successfully."})
    except Exception:
        return jsonify({
            "success": False,
            "message": f"Couldn't {action} the container. Please check your connection.",
        })


@app.route("/api/servers/<server_id>/docker/containers/<container_name>/logs",
           methods=["GET"])
@login_required
def docker_container_logs(server_id, container_name):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    if not _CONTAINER_RE.match(container_name):
        return jsonify({"success": False, "message": "Invalid container name."}), 400

    try:
        out, err = _run_command(
            server, f"docker logs --tail 50 --timestamps {container_name} 2>&1"
        )
        logs = out or err or "(no log output)"
        return jsonify({"success": True, "logs": logs})
    except Exception:
        return jsonify({
            "success": False,
            "message": "Couldn't fetch logs. The container may have stopped.",
        })


@app.route("/api/servers/<server_id>/docker/pull", methods=["POST"])
@login_required
def docker_pull_image(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    data  = request.get_json(force=True)
    image = data.get("image", "").strip()
    if not image:
        return jsonify({"success": False, "message": "Please enter an image name."}), 400
    if not _IMAGE_RE.match(image):
        return jsonify({"success": False,
                        "message": "Invalid image name. Use format: name:tag"}), 400

    try:
        out, err = _run_command(server, f"docker pull {image} 2>&1 | tail -6", timeout=120)
        combined = (out + err).lower()
        if "not found" in combined or "unable to find" in combined or "error" in combined:
            return jsonify({
                "success": False,
                "message": (
                    f"Couldn't find '{image}'. "
                    "Check the image name/tag and make sure the server has internet access."
                ),
            })
        return jsonify({"success": True, "output": out or "Image pulled successfully."})
    except Exception:
        return jsonify({
            "success": False,
            "message": "Image pull failed. Please check the server's internet connection.",
        })


# ---------------------------------------------------------------------------
# API — Service Health & Port Monitor (Pillar 3)
# ---------------------------------------------------------------------------

WATCHED_SERVICES = [
    "nginx", "apache2", "httpd",
    "mysql", "mariadb", "postgresql",
    "docker", "redis-server", "redis",
    "mongod", "mongodb",
    "php8.1-fpm", "php8.2-fpm", "php8.3-fpm", "php-fpm",
    "ssh", "sshd",
    "fail2ban", "ufw",
    "cron", "crond",
    "certbot.timer",
]

_SERVICE_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.\-@]*$')


@app.route("/api/servers/<server_id>/services", methods=["GET"])
@login_required
def list_services(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    try:
        names_str = " ".join(WATCHED_SERVICES)
        out, _    = _run_command(server, f"systemctl is-active {names_str} 2>/dev/null")
        lines     = out.splitlines()

        services = []
        for i, name in enumerate(WATCHED_SERVICES):
            raw = lines[i].strip() if i < len(lines) else "not-found"
            if raw == "not-found":
                continue
            services.append({
                "name":   name,
                "state":  raw,
                "active": raw == "active",
            })
        return jsonify({"success": True, "services": services})
    except Exception:
        return jsonify({
            "success": False,
            "message": "Couldn't retrieve service status. Please check your connection.",
        })


@app.route("/api/servers/<server_id>/services/<service_name>/action", methods=["POST"])
@login_required
def service_action(server_id, service_name):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    if not _SERVICE_RE.match(service_name):
        return jsonify({"success": False, "message": "Invalid service name."}), 400

    data   = request.get_json(force=True)
    action = data.get("action", "").lower()
    if action not in {"start", "stop", "restart", "reload"}:
        return jsonify({"success": False,
                        "message": f"Unknown action '{action}'."}), 400

    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        out, err = _run_command(
            server, f"{prefix}sudo systemctl {action} {service_name} 2>&1"
        )
        combined = (out + err).lower()
        if "password" in combined and "sudo" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        if "failed" in combined or "error" in combined:
            return jsonify({
                "success": False,
                "message": f"systemctl reported an error while trying to {action} {service_name}.",
            })
        return jsonify({"success": True,
                        "message": f"'{service_name}' {action}ed successfully."})
    except Exception:
        return jsonify({
            "success": False,
            "message": f"Couldn't {action} '{service_name}'. Please check your connection.",
        })


@app.route("/api/servers/<server_id>/ports", methods=["GET"])
@login_required
def list_open_ports(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    try:
        out, err = _run_command(
            server,
            "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null"
        )
        ports = []
        seen  = set()
        for line in out.splitlines():
            parts = line.split()
            if not parts or parts[0] in ("State", "Proto", "Netid"):
                continue
            local = parts[3] if len(parts) > 3 else ""
            if ":" not in local:
                continue
            port_str = local.rsplit(":", 1)[-1]
            try:
                port = int(port_str)
            except ValueError:
                continue
            if port in seen:
                continue
            seen.add(port)
            process = ""
            for p in parts[5:]:
                if '"' in p:
                    process = p.split('"')[1]
                    break
            ports.append({"port": port, "process": process, "address": local})

        ports.sort(key=lambda x: x["port"])
        return jsonify({"success": True, "ports": ports})
    except Exception:
        return jsonify({
            "success": False,
            "message": "Couldn't scan open ports. Please check your connection.",
        })


# ---------------------------------------------------------------------------
# API — Firewall Manager (Pillar 6)
# ---------------------------------------------------------------------------

_PORT_RE = re.compile(r'^\d{1,5}(:\d{1,5})?$')


def _parse_ufw_status(output: str) -> dict:
    """Parse `sudo ufw status numbered` into structured data."""
    lines  = output.strip().splitlines()
    active = any("Status: active" in l for l in lines)
    rules  = []
    rule_re = re.compile(
        r'\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT)\s*(IN|OUT|FWD)?\s+(.+)',
        re.IGNORECASE,
    )
    for line in lines:
        m = rule_re.match(line.strip())
        if not m:
            continue
        to_field   = m.group(2).strip()
        from_field = m.group(5).strip()
        if "(v6)" in to_field or "(v6)" in from_field:
            continue
        rules.append({
            "num":       int(m.group(1)),
            "to":        to_field,
            "action":    m.group(3).upper(),
            "direction": (m.group(4) or "IN").upper(),
            "from":      from_field,
        })
    return {"active": active, "rules": rules}


@app.route("/api/servers/<server_id>/firewall", methods=["GET"])
@login_required
def firewall_status(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        out, err = _run_command(server, f"{prefix}sudo ufw status numbered 2>&1")
        combined = (out + err).lower()
        if "command not found" in combined or "not found" in combined:
            return jsonify({
                "success": False, "ufw_missing": True,
                "message": "UFW is not installed on this server. Install it with: sudo apt install ufw",
            })
        if "sudo:" in combined and "password" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        parsed = _parse_ufw_status(out)
        return jsonify({"success": True, **parsed})
    except Exception:
        return jsonify({"success": False,
                        "message": "Couldn't check firewall status. Please verify your connection."})


@app.route("/api/servers/<server_id>/firewall/toggle", methods=["POST"])
@login_required
def firewall_toggle(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    data   = request.get_json(force=True)
    enable = bool(data.get("enable", True))
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        if enable:
            out, err = _run_command(server, f"{prefix}echo 'y' | sudo ufw enable 2>&1")
        else:
            out, err = _run_command(server, f"{prefix}sudo ufw disable 2>&1")
        combined = (out + err).lower()
        if "sudo:" in combined and "password" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        action = "enabled" if enable else "disabled"
        return jsonify({"success": True, "message": f"Firewall {action} successfully."})
    except Exception:
        return jsonify({"success": False,
                        "message": "Couldn't toggle the firewall. Please check your connection."})


@app.route("/api/servers/<server_id>/firewall/rules", methods=["POST"])
@login_required
def firewall_add_rule(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    data     = request.get_json(force=True)
    port     = str(data.get("port", "")).strip()
    protocol = data.get("protocol", "tcp").lower()
    action   = data.get("action", "allow").lower()

    if not _PORT_RE.match(port):
        return jsonify({"success": False,
                        "message": "Port must be a number between 1 and 65535."}), 400
    parts = port.split(":")
    if any(not (1 <= int(p) <= 65535) for p in parts):
        return jsonify({"success": False,
                        "message": "Port must be between 1 and 65535."}), 400
    if protocol not in ("tcp", "udp", "any"):
        return jsonify({"success": False, "message": "Protocol must be TCP, UDP, or Any."}), 400
    if action not in ("allow", "deny"):
        return jsonify({"success": False, "message": "Action must be Allow or Deny."}), 400

    rule = f"{port}/{protocol}" if protocol != "any" else port
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        out, err = _run_command(server, f"{prefix}sudo ufw {action} {rule} 2>&1")
        combined = (out + err).lower()
        if "password" in combined and "sudo" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        if "error" in combined:
            return jsonify({"success": False,
                            "message": f"UFW reported an error adding the rule: {out or err}"})
        _audit("FIREWALL_RULE_ADDED", server.get("name", server_id), f"{action.upper()} {rule}")
        return jsonify({"success": True,
                        "message": f"Rule added: {action.upper()} {rule}"})
    except Exception:
        return jsonify({"success": False,
                        "message": "Couldn't add the rule. Please check your connection."})


@app.route("/api/servers/<server_id>/firewall/rules/<int:rule_num>", methods=["DELETE"])
@login_required
def firewall_delete_rule(server_id, rule_num):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    if not (1 <= rule_num <= 9999):
        return jsonify({"success": False, "message": "Invalid rule number."}), 400
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        out, err = _run_command(server, f"{prefix}echo 'y' | sudo ufw delete {rule_num} 2>&1")
        combined = (out + err).lower()
        if "password" in combined and "sudo" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        if "could not delete" in combined or "invalid rule" in combined:
            return jsonify({"success": False,
                            "message": f"Rule #{rule_num} not found. It may have already been deleted."})
        _audit("FIREWALL_RULE_DELETED", server.get("name", server_id), f"rule_num={rule_num}")
        return jsonify({"success": True, "message": f"Rule #{rule_num} deleted."})
    except Exception:
        return jsonify({"success": False,
                        "message": "Couldn't delete the rule. Please check your connection."})


# ---------------------------------------------------------------------------
# API — Lightweight Metrics (for sparkline polling)
# ---------------------------------------------------------------------------

@app.route("/api/servers/<server_id>/metrics", methods=["GET"])
@login_required
def server_metrics(server_id):
    """Fast CPU + RAM snapshot for sparkline polling (single SSH call)."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    try:
        cmd = (
            "printf 'CPU:%s\\n' \"$(top -bn1 | grep 'Cpu(s)' | awk '{print $2}')\";"
            "awk '/MemTotal/{t=$2}/MemAvailable/{a=$2}"
            "END{printf \"RAM:%.1f:%.1f\",t/1024/1024,(t-a)/1024/1024}' /proc/meminfo"
        )
        out, _ = _run_command(server, cmd)
        cpu_pct, ram_used, ram_total = 0.0, 0.0, 1.0
        for line in out.splitlines():
            if line.startswith("CPU:"):
                try:
                    cpu_pct = float(line[4:].strip().replace(",", "."))
                except ValueError:
                    pass
            elif line.startswith("RAM:"):
                parts = line[4:].split(":")
                if len(parts) == 2:
                    try:
                        ram_total = float(parts[0])
                        ram_used  = float(parts[1])
                    except ValueError:
                        pass
        ram_pct = round((ram_used / max(ram_total, 0.1)) * 100, 1)
        return jsonify({
            "success": True,
            "cpu_pct": round(cpu_pct, 1),
            "ram_pct": ram_pct,
            "ram_used_gb":  round(ram_used, 1),
            "ram_total_gb": round(ram_total, 1),
        })
    except Exception:
        return jsonify({"success": False,
                        "message": "Couldn't fetch metrics."})


# ---------------------------------------------------------------------------
# API — System Log Aggregator (Pillar 4)
# ---------------------------------------------------------------------------

def _classify_log_line(line: str) -> str:
    lower = line.lower()
    if any(k in lower for k in [
        "failed password", "failed publickey", "authentication failure",
        "invalid user", "too many authentication", "connection refused",
        "no supported authentication", "error:", "critical", "emerg",
        "segfault", "oom", "killed process",
    ]):
        return "error"
    if any(k in lower for k in [
        "accepted password", "accepted publickey", "session opened",
        "new session", "logged in", "successful su", "pam_unix.*session",
    ]):
        return "success"
    if any(k in lower for k in [
        "sudo", "warning", "warn", "disconnected", "timeout",
        "connection closed", "refused connect",
    ]):
        return "warning"
    return "default"


_LOG_SOURCES = {
    "syslog":   "/var/log/syslog",
    "auth":     "/var/log/auth.log",
    "kern":     "/var/log/kern.log",
    "messages": "/var/log/messages",
    "secure":   "/var/log/secure",
}


@app.route("/api/servers/<server_id>/logs/system", methods=["GET"])
@login_required
def system_logs(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    source = request.args.get("source", "syslog")
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        lines = min(int(request.args.get("lines", 100)), 300)
    except (ValueError, TypeError):
        lines = 100

    if source not in _LOG_SOURCES:
        return jsonify({"success": False, "message": "Unknown log source."}), 400

    log_file = _LOG_SOURCES[source]
    prefix = _sudo_prefix(sudo_pw)

    # Build a fallback chain:
    # 1. Try the standard log file
    # 2. Fall back to RHEL/CentOS equivalents
    # 3. Fall back to journalctl (systemd-only systems like Fedora)
    if source == "syslog":
        cmd = (
            f"{prefix}sudo tail -n {lines} {log_file} 2>/dev/null"
            f" || sudo tail -n {lines} /var/log/messages 2>/dev/null"
            f" || sudo journalctl -n {lines} --no-pager 2>/dev/null"
        )
    elif source == "auth":
        cmd = (
            f"{prefix}sudo tail -n {lines} {log_file} 2>/dev/null"
            f" || sudo tail -n {lines} /var/log/secure 2>/dev/null"
            f" || sudo journalctl -n {lines} --no-pager -u sshd 2>/dev/null"
        )
    elif source == "kern":
        cmd = (
            f"{prefix}sudo tail -n {lines} {log_file} 2>/dev/null"
            f" || sudo journalctl -n {lines} --no-pager -k 2>/dev/null"
        )
    else:
        cmd = f"{prefix}sudo tail -n {lines} {log_file} 2>/dev/null"

    try:
        out, err = _run_command(server, cmd)
        combined = (out + err).lower()
        if "sudo:" in combined and "password" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        if not out:
            return jsonify({
                "success": False,
                "message": (
                    f"No log output found for '{source}'. "
                    "The log file may not exist and journalctl returned nothing."
                ),
            })
        parsed = [
            {"text": line, "severity": _classify_log_line(line)}
            for line in out.splitlines()
        ]
        return jsonify({"success": True, "lines": parsed, "source": log_file})
    except Exception:
        return jsonify({"success": False,
                        "message": "Couldn't read logs. Please check your connection."})


# ---------------------------------------------------------------------------
# Input validators & constants — Automation Pillars (5, 8, 9)
# ---------------------------------------------------------------------------
_BACKUP_PATH_RE = re.compile(r'^/[a-zA-Z0-9/_.\-]{1,200}$')
_DB_NAME_RE     = re.compile(r'^[a-zA-Z0-9_\-]{1,64}$')
_SAFE_CMD_RE    = re.compile(r'^[^\n\r`\x00-\x1f]{1,400}$')
_GIT_URL_RE = re.compile(
    r'^https?://[a-zA-Z0-9\-._~:/?=&@%+#]{1,280}$'
    r'|^git@[a-zA-Z0-9\-._]{1,100}:[a-zA-Z0-9_/.\-]{1,180}$'
)
_BACKUP_FILE_RE = re.compile(r'^[a-zA-Z0-9_.\-]{1,120}$')
_BACKUP_DIR     = '/opt/tux-backups'


# ---------------------------------------------------------------------------
# API — Backup Engine (Pillar 5)
# ---------------------------------------------------------------------------
@app.route("/api/servers/<server_id>/backups", methods=["GET"])
@login_required
def list_backups(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    cmd = (
        f"mkdir -p {_BACKUP_DIR} && "
        f"find {_BACKUP_DIR} -maxdepth 1 -type f "
        r"-printf '%f\t%s\t%TY-%Tm-%Td %TH:%TM\n' 2>/dev/null | sort -t$'\t' -k3 -r"
    )
    try:
        out, _ = _run_command(server, cmd)
        backups = []
        for line in out.splitlines():
            parts = line.split('\t')
            if len(parts) < 3:
                continue
            fname, size_bytes, date_str = parts[0], parts[1], parts[2]
            try:
                sb = int(size_bytes)
                if sb >= 1_073_741_824:
                    size_human = f"{sb/1_073_741_824:.1f} GB"
                elif sb >= 1_048_576:
                    size_human = f"{sb/1_048_576:.1f} MB"
                elif sb >= 1_024:
                    size_human = f"{sb/1_024:.1f} KB"
                else:
                    size_human = f"{sb} B"
            except ValueError:
                size_human = "?"
            btype = "database" if fname.startswith("db_") else "folder"
            backups.append({"filename": fname, "size": size_human,
                            "date": date_str, "type": btype})
        return jsonify({"success": True, "backups": backups, "backup_dir": _BACKUP_DIR})
    except Exception:
        return jsonify({"success": False, "message": "Couldn't list backups."})


@app.route("/api/servers/<server_id>/backups", methods=["POST"])
@login_required
def create_backup(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    body  = request.get_json(force=True) or {}
    btype = body.get("type", "folder")
    label = re.sub(r'[^a-zA-Z0-9_\-]', '_', body.get("label", "backup"))[:30]
    ts    = time.strftime("%Y%m%d_%H%M%S")

    if btype == "folder":
        source = body.get("source", "")
        if not _BACKUP_PATH_RE.match(source):
            return jsonify({"success": False,
                            "message": "Invalid source path. Use an absolute path like /var/www."})
        dest = f"{_BACKUP_DIR}/folder_{label}_{ts}.tar.gz"
        cmd  = f"mkdir -p {_BACKUP_DIR} && tar -czf {dest} {source} 2>&1 && echo 'DONE'"
    elif btype == "database":
        db = body.get("db_name", "")
        if not _DB_NAME_RE.match(db):
            return jsonify({"success": False, "message": "Invalid database name."})
        dest = f"{_BACKUP_DIR}/db_{label}_{ts}.sql.gz"
        cmd  = f"mkdir -p {_BACKUP_DIR} && mysqldump {db} 2>&1 | gzip > {dest} && echo 'DONE'"
    else:
        return jsonify({"success": False, "message": "Unknown backup type."})

    try:
        out, err = _run_command(server, cmd, timeout=300)
        fname = dest.split('/')[-1]
        if "DONE" in out:
            return jsonify({"success": True,
                            "message": f"Backup created: {fname}", "filename": fname})
        return jsonify({"success": False,
                        "message": out or err or "Backup failed — check paths and permissions."})
    except Exception:
        return jsonify({"success": False,
                        "message": "Backup failed. Check that the source path exists."})


@app.route("/api/servers/<server_id>/backups/restore", methods=["POST"])
@login_required
def restore_backup(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    body     = request.get_json(force=True) or {}
    filename = body.get("filename", "")
    if not _BACKUP_FILE_RE.match(filename):
        return jsonify({"success": False, "message": "Invalid filename."}), 400

    fpath = f"{_BACKUP_DIR}/{filename}"
    if filename.endswith(".tar.gz"):
        cmd = f"tar -xzf {fpath} -C / 2>&1 && echo 'RESTORED'"
    elif filename.endswith(".sql.gz"):
        db = body.get("db_name", "")
        if not _DB_NAME_RE.match(db):
            return jsonify({"success": False,
                            "message": "Invalid database name for restore."})
        cmd = f"zcat {fpath} | mysql {db} 2>&1 && echo 'RESTORED'"
    else:
        return jsonify({"success": False, "message": "Unsupported backup format."})

    try:
        out, err = _run_command(server, cmd)
        if "RESTORED" in out:
            return jsonify({"success": True, "message": "Restore complete."})
        return jsonify({"success": False,
                        "message": out or err or "Restore failed — check permissions."})
    except Exception:
        return jsonify({"success": False,
                        "message": "Restore failed. Verify the backup file and permissions."})


@app.route("/api/servers/<server_id>/backups/<filename>", methods=["DELETE"])
@login_required
def delete_backup(server_id, filename):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    if not _BACKUP_FILE_RE.match(filename):
        return jsonify({"success": False, "message": "Invalid filename."}), 400

    cmd = f"rm -f {_BACKUP_DIR}/{filename} && echo 'DONE'"
    try:
        out, _ = _run_command(server, cmd)
        if "DONE" in out:
            return jsonify({"success": True, "message": "Backup deleted."})
        return jsonify({"success": False, "message": "Delete failed."})
    except Exception:
        return jsonify({"success": False, "message": "Delete failed."})


# ---------------------------------------------------------------------------
# API — One-Click Deploy (Pillar 8)
# ---------------------------------------------------------------------------
@app.route("/api/servers/<server_id>/deploy", methods=["POST"])
@login_required
def deploy(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    body       = request.get_json(force=True) or {}
    repo_url   = body.get("repo_url", "").strip()
    target_dir = body.get("target_dir", "").strip()
    post_cmd   = body.get("post_cmd", "").strip()

    if not _GIT_URL_RE.match(repo_url):
        return jsonify({"success": False, "message": "Invalid Git repository URL."})
    if not _BACKUP_PATH_RE.match(target_dir):
        return jsonify({"success": False,
                        "message": "Invalid target directory. Use an absolute path."})
    if post_cmd and not _SAFE_CMD_RE.match(post_cmd):
        return jsonify({"success": False, "message": "Invalid post-deploy command."})

    safe_url = repo_url.replace("'", "")
    safe_dir = target_dir.replace("'", "")
    pull_step = (
        f"if [ -d .git ]; then "
        f"  echo '--- Pulling latest changes ---' && git pull 2>&1; "
        f"else "
        f"  echo '--- Cloning repository ---' && git clone '{safe_url}' . 2>&1; "
        f"fi"
    )
    steps = [f"cd '{safe_dir}'", pull_step]
    if post_cmd:
        steps.append(f"echo '--- Running post-deploy command ---' && {post_cmd} 2>&1")
    steps.append("echo '--- DEPLOY COMPLETE ---'")
    cmd = " && ".join(steps)

    try:
        out, err = _run_command(server, cmd, timeout=180)
        lines   = (out or err or "No output.").splitlines()
        success = "--- DEPLOY COMPLETE ---" in out
        if success:
            _audit("DEPLOY_SUCCESS", server.get("name", server_id), f"url={repo_url} dir={target_dir}")
        return jsonify({
            "success": success,
            "output":  lines,
            "message": "Deployment complete!" if success
                       else "Deployment may have failed — check output below.",
        })
    except Exception:
        return jsonify({"success": False, "output": [],
                        "message": "Deploy failed. Check the target directory and repository URL."})


# ---------------------------------------------------------------------------
# API — Cronjob Creator (Pillar 9)
# ---------------------------------------------------------------------------
def _cron_human(minute: str, hour: str, dom: str, month: str, dow: str) -> str:
    """Convert 5-field cron expression to a human-readable string."""
    days_short = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
    if all(f == '*' for f in [minute, hour, dom, month, dow]):
        return "Every minute"
    if minute.startswith('*/') and hour == '*' and dom == '*' and month == '*' and dow == '*':
        return f"Every {minute[2:]} minutes"
    if hour.startswith('*/') and dom == '*' and month == '*' and dow == '*':
        return f"Every {hour[2:]} hours"
    if dow != '*' and dom == '*':
        try:
            return f"Every {days_short[int(dow) % 7]} at {hour.zfill(2)}:{minute.zfill(2)}"
        except (ValueError, IndexError):
            pass
    if dom != '*' and dow == '*' and month == '*':
        return f"Monthly on day {dom} at {hour.zfill(2)}:{minute.zfill(2)}"
    if dom == '*' and dow == '*' and month == '*':
        try:
            return f"Daily at {hour.zfill(2)}:{minute.zfill(2)}"
        except Exception:
            pass
    return f"{minute} {hour} {dom} {month} {dow}"


@app.route("/api/servers/<server_id>/cron", methods=["GET"])
@login_required
def list_cron(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    cmd = "crontab -l 2>/dev/null || echo ''"
    try:
        out, _ = _run_command(server, cmd)
        all_lines = out.splitlines()
        cron_re   = re.compile(r'^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)$')
        jobs = []
        for i, raw in enumerate(all_lines):
            stripped = raw.strip()
            if not stripped or stripped.startswith('#'):
                continue
            m = cron_re.match(stripped)
            if m:
                expr = f"{m.group(1)} {m.group(2)} {m.group(3)} {m.group(4)} {m.group(5)}"
                jobs.append({
                    "raw":      stripped,
                    "line_idx": i,
                    "expr":     expr,
                    "cmd":      m.group(6).strip(),
                    "human":    _cron_human(m.group(1), m.group(2),
                                            m.group(3), m.group(4), m.group(5)),
                })
            else:
                jobs.append({"raw": stripped, "line_idx": i,
                             "expr": "?", "cmd": stripped, "human": "Custom"})
        return jsonify({"success": True, "jobs": jobs})
    except Exception:
        return jsonify({"success": False, "message": "Couldn't read crontab."})


@app.route("/api/servers/<server_id>/cron", methods=["POST"])
@login_required
def add_cron(server_id):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    body    = request.get_json(force=True) or {}
    expr    = body.get("expr", "").strip()
    cmd_str = body.get("cmd", "").strip()

    if len(expr.split()) != 5:
        return jsonify({"success": False,
                        "message": "Invalid cron expression — must have 5 fields."})
    if not _SAFE_CMD_RE.match(cmd_str):
        return jsonify({"success": False, "message": "Invalid command."})

    ts       = int(time.time())
    new_line = f"{expr} {cmd_str}"
    safe_line = new_line.replace("'", "'\\''")
    backup_cmd = f"crontab -l 2>/dev/null > /tmp/tux_cron_bak_{ts}.txt || true"
    add_cmd    = f"(crontab -l 2>/dev/null; echo '{safe_line}') | crontab -"
    cmd        = f"{backup_cmd} && {add_cmd} && echo 'DONE'"

    try:
        out, err = _run_command(server, cmd)
        if "DONE" in out:
            return jsonify({"success": True, "message": "Cron job added."})
        return jsonify({"success": False,
                        "message": out or err or "Failed to add cron job."})
    except Exception:
        return jsonify({"success": False, "message": "Failed to add cron job."})


@app.route("/api/servers/<server_id>/cron/<int:line_idx>", methods=["DELETE"])
@login_required
def delete_cron(server_id, line_idx):
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    if line_idx < 0 or line_idx > 999:
        return jsonify({"success": False, "message": "Invalid line index."}), 400

    ts         = int(time.time())
    sed_line   = line_idx + 1
    backup_cmd = f"crontab -l 2>/dev/null > /tmp/tux_cron_bak_{ts}.txt || true"
    delete_cmd = f"crontab -l 2>/dev/null | sed -e '{sed_line}d' | crontab -"
    cmd        = f"{backup_cmd} && {delete_cmd} && echo 'DONE'"

    try:
        out, err = _run_command(server, cmd)
        if "DONE" in out:
            return jsonify({"success": True, "message": "Cron job removed."})
        return jsonify({"success": False,
                        "message": out or err or "Failed to remove job."})
    except Exception:
        return jsonify({"success": False, "message": "Failed to remove cron job."})


# ---------------------------------------------------------------------------
# API — Maintenance & Security Suite (Pillar 10)
# ---------------------------------------------------------------------------

@app.route("/api/servers/<server_id>/maintenance/updates", methods=["GET"])
@login_required
def maintenance_updates(server_id):
    """Check for pending system package updates."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    try:
        # Try apt first (Debian/Ubuntu), fall back to dnf (Fedora/RHEL)
        out, err = _run_command(
            server,
            "apt list --upgradable 2>/dev/null | grep -v 'Listing...' "
            "|| dnf check-update --quiet 2>/dev/null | grep -v '^$'",
            timeout=30,
        )
        combined = (out + err).lower()
        if "reboot required" in combined or (
            "sudo reboot" in combined
        ):
            reboot_required = True
        else:
            # Check /var/run/reboot-required
            reboot_out, _ = _run_command(
                server, "test -f /var/run/reboot-required && echo 'YES' || echo 'NO'"
            )
            reboot_required = reboot_out.strip() == "YES"

        packages = []
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith("Listing") or line.startswith("Last"):
                continue
            packages.append(line)

        return jsonify({
            "success": True,
            "packages":        packages,
            "count":           len(packages),
            "reboot_required": reboot_required,
        })
    except Exception:
        return jsonify({"success": False, "message": "Couldn't check for updates."})


@app.route("/api/servers/<server_id>/maintenance/updates/run", methods=["POST"])
@login_required
def maintenance_run_updates(server_id):
    """Run security updates (apt upgrade or dnf upgrade)."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        # Try apt security updates first, fall back to full dnf upgrade
        cmd = (
            f"{prefix}sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y "
            "-o Dpkg::Options::='--force-confdef' "
            "-o Dpkg::Options::='--force-confold' 2>&1 | tail -20 "
            "|| sudo dnf upgrade -y 2>&1 | tail -20"
        )
        out, err = _run_command(server, cmd, timeout=300)
        combined = (out + err).lower()
        if "password" in combined and "sudo:" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        lines = (out or err or "No output.").splitlines()
        return jsonify({
            "success": True,
            "output":  lines,
            "message": "Updates applied. A reboot may be required.",
        })
    except Exception:
        return jsonify({"success": False, "message": "Failed to run updates."})


@app.route("/api/servers/<server_id>/maintenance/ssl", methods=["GET"])
@login_required
def maintenance_ssl(server_id):
    """List SSL certificates managed by Certbot."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        out, err = _run_command(server, f"{prefix}sudo certbot certificates 2>&1", timeout=30)
        combined = (out + err).lower()
        if "sudo:" in combined and "password" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        if "command not found" in combined or "not found" in combined:
            return jsonify({
                "success": False,
                "certbot_missing": True,
                "message": "Certbot is not installed. Install it with: sudo apt install certbot",
            })

        certs = []
        current: dict = {}
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("Certificate Name:"):
                if current:
                    certs.append(current)
                current = {"name": line.split(":", 1)[1].strip(), "domains": [], "days": None, "expiry": ""}
            elif "Domains:" in line and current:
                current["domains"] = line.split(":", 1)[1].strip().split()
            elif "Expiry Date:" in line and current:
                current["expiry"] = line.split(":", 1)[1].strip()
                # Extract days remaining
                m = re.search(r'\(VALID: (\d+) days?\)', line)
                if m:
                    current["days"] = int(m.group(1))
                elif "EXPIRED" in line.upper():
                    current["days"] = 0
            elif "INVALID" in line.upper() and current:
                current["days"] = 0
        if current:
            certs.append(current)

        return jsonify({"success": True, "certificates": certs})
    except Exception:
        return jsonify({"success": False, "message": "Couldn't retrieve SSL certificates."})


@app.route("/api/servers/<server_id>/maintenance/ssl/renew", methods=["POST"])
@login_required
def maintenance_ssl_renew(server_id):
    """Renew all Certbot certificates."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    sudo_pw = request.headers.get("X-Sudo-Password", "")
    try:
        prefix = _sudo_prefix(sudo_pw)
        out, err = _run_command(server, f"{prefix}sudo certbot renew 2>&1", timeout=120)
        combined = (out + err).lower()
        if "password" in combined and "sudo:" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        lines = (out or err or "No output.").splitlines()
        success = "no renewals were necessary" in combined or "congratulations" in combined or "renewed" in combined
        return jsonify({"success": True, "output": lines,
                        "message": "Renewal complete." if success else "Renewal finished — check output."})
    except Exception:
        return jsonify({"success": False, "message": "Certificate renewal failed."})


@app.route("/api/servers/<server_id>/maintenance/cleanup", methods=["POST"])
@login_required
def maintenance_cleanup(server_id):
    """Run one of three disk cleanup actions."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    body   = request.get_json(force=True) or {}
    action = body.get("action", "")
    sudo_pw = request.headers.get("X-Sudo-Password", "")

    if action not in ("docker", "system", "logs"):
        return jsonify({"success": False, "message": "Unknown cleanup action."}), 400

    prefix = _sudo_prefix(sudo_pw)
    cmds = {
        "docker": "docker system prune -f 2>&1",
        "system": f"{prefix}sudo apt-get autoremove -y 2>&1 && sudo apt-get clean 2>&1 || sudo dnf autoremove -y 2>&1",
        "logs":   f"{prefix}sudo journalctl --vacuum-time=7d 2>&1",
    }

    try:
        out, err = _run_command(server, cmds[action], timeout=120)
        combined = (out + err).lower()
        if "password" in combined and "sudo:" in combined:
            return jsonify({"success": False, "sudo_required": True,
                            "message": "Sudo password required."})
        lines = (out or err or "Nothing to clean.").splitlines()
        return jsonify({"success": True, "output": lines, "message": "Cleanup complete."})
    except Exception:
        return jsonify({"success": False, "message": "Cleanup failed."})


@app.route("/api/servers/<server_id>/maintenance/ssh-keys", methods=["GET"])
@login_required
def maintenance_ssh_keys(server_id):
    """List authorized SSH keys for the connected user."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404
    try:
        out, err = _run_command(server, "cat ~/.ssh/authorized_keys 2>/dev/null || echo ''")
        keys = []
        for i, line in enumerate(out.splitlines()):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            key_type = parts[0] if len(parts) > 0 else "unknown"
            comment  = parts[2] if len(parts) > 2 else f"Key #{i + 1}"
            # Truncate the actual key for display
            key_short = parts[1][:20] + "…" if len(parts) > 1 and len(parts[1]) > 20 else (parts[1] if len(parts) > 1 else "")
            keys.append({
                "idx":       i,
                "type":      key_type,
                "comment":   comment,
                "key_short": key_short,
                "full_line": line,
            })
        return jsonify({"success": True, "keys": keys})
    except Exception:
        return jsonify({"success": False, "message": "Couldn't read authorized_keys."})


@app.route("/api/servers/<server_id>/maintenance/ssh-keys/<int:key_idx>", methods=["DELETE"])
@login_required
def maintenance_delete_ssh_key(server_id, key_idx):
    """Remove an authorized SSH key by line index."""
    server, _ = _get_server_or_404(server_id)
    if not server:
        return jsonify({"success": False, "message": "Server not found."}), 404

    if key_idx < 0 or key_idx > 999:
        return jsonify({"success": False, "message": "Invalid key index."}), 400

    # sed uses 1-based line numbers; we must count only non-blank non-comment lines
    # Safer: rewrite the file excluding the target line by content match.
    # We first read all keys, then rewrite the file without the target index.
    try:
        out, _ = _run_command(server, "cat ~/.ssh/authorized_keys 2>/dev/null || echo ''")
        lines = out.splitlines()

        # Collect only the real key lines with their original positions
        key_lines = [(orig_idx, l) for orig_idx, l in enumerate(lines)
                     if l.strip() and not l.strip().startswith("#")]

        if key_idx >= len(key_lines):
            return jsonify({"success": False, "message": "Key index out of range."}), 400

        # Use grep -vxF (fixed-string, full-line match) — avoids all sed/regex injection.
        # Write to a temp file first, then atomically replace, to avoid truncation bugs.
        orig_line = key_lines[key_idx][1]
        safe_line = shlex.quote(orig_line)
        cmd = (
            f"grep -vxF {safe_line} ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.tmp"
            f" && mv ~/.ssh/authorized_keys.tmp ~/.ssh/authorized_keys"
            f" && echo 'DONE'"
        )
        run_out, run_err = _run_command(server, cmd)
        if "DONE" in run_out:
            _audit("SSH_KEY_REVOKED", server.get("name", ""), f"key_idx={key_idx}")
            return jsonify({"success": True, "message": "SSH key revoked."})
        return jsonify({"success": False, "message": run_out or run_err or "Delete failed."})
    except Exception:
        return jsonify({"success": False, "message": "Failed to remove SSH key."})


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    port       = int(os.environ.get("PORT", 5000))
    socketio.run(app, host="0.0.0.0", port=port, debug=debug_mode)
