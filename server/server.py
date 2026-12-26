"""
DLP Enterprise Incident Management Server & Web Dashboard
---------------------------------------------------------
Lightweight, zero-dependency, on-demand incident server.
- Built strictly with Python standard libraries (no pip dependencies required).
- Embedded SQLite database for reliable incident recording & dynamic exemptions.
- Modern real-time web dashboard (HTML5 + CSS + JavaScript) with Day/Night mode.
- In-memory Just-In-Time (JIT) Temporary Upload Pass Management.
- Ready for local loopback testing (127.0.0.1) and LAN office network demo.
"""

import os
import sys
import ssl
import json
import time
import hmac
import ctypes
import socket
import hashlib
import secrets
import sqlite3
import datetime
import threading
import urllib.parse
from http import cookies
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import csv
import io

PORT = 5000
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "dlp_incidents.db")
AUTH_CONFIG_FILE = os.path.join(BASE_DIR, "server_config.json")

SESSION_LOCK = threading.Lock()
SESSIONS = {}


def hash_password(password: str, salt: str = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt, expected_hex = stored_hash.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def load_auth_config() -> dict:
    if not os.path.isfile(AUTH_CONFIG_FILE):
        default_cfg = {
            "auth_mode": "local",
            "session_timeout_minutes": 480,
            "local_users": {
                "admin": {
                    "password_hash": hash_password("DlpAdmin@2026!"),
                    "display_name": "IT Security Admin",
                    "role": "Admin",
                }
            },
            "ldap": {
                "server": "ldaps://192.168.11.101:636",
                "domain": "cbvh66",
                "base_dn": "DC=cbvh66,DC=com",
                "allowed_group": "",
                "allowed_users": ["dina.lim", "admin"],
                "use_ssl": True,
                "ignore_cert_errors": True,
            },
        }
        try:
            with open(AUTH_CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(default_cfg, f, indent=2)
        except Exception:
            pass
        return default_cfg
    try:
        with open(AUTH_CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"auth_mode": "local", "session_timeout_minutes": 480, "local_users": {}}


def authenticate_ldap(username: str, password: str, ldap_cfg: dict):
    """
    Authenticates against Active Directory / LDAP when auth_mode == 'ldap'.
    Supports ldap3 (if installed) or native Windows Domain LogonUserW on domain-joined servers.
    """
    if not username or not password:
        return False, None
    domain = ldap_cfg.get("domain", "")
    server_url = ldap_cfg.get("server", "")

    # 1. Try ldap3 if installed
    try:
        import ldap3
        use_ssl = bool(ldap_cfg.get("use_ssl", True))
        tls_cfg = ldap3.Tls(validate=ssl.CERT_NONE) if ldap_cfg.get("ignore_cert_errors", True) else None
        srv = ldap3.Server(server_url, use_ssl=use_ssl, tls=tls_cfg, get_info=ldap3.NONE)
        bind_user = f"{domain}\\{username}" if domain and "\\" not in username and "@" not in username else username
        conn = ldap3.Connection(srv, user=bind_user, password=password, auto_bind=True)

        sam = username.split("\\")[-1].split("@")[0].lower()
        allowed_users = [u.lower() for u in ldap_cfg.get("allowed_users", [])]
        allowed_group = (ldap_cfg.get("allowed_group") or "").strip()

        if allowed_users and sam not in allowed_users and not allowed_group:
            conn.unbind()
            return False, None

        if allowed_group and ldap_cfg.get("base_dn"):
            conn.search(
                ldap_cfg["base_dn"],
                f"(&(sAMAccountName={sam})(memberOf:1.2.840.113556.1.4.1941:={allowed_group}))",
                attributes=["cn"],
            )
            if not conn.entries:
                conn.unbind()
                return False, None
        conn.unbind()
        return True, {"username": sam, "display_name": f"{domain}\\{sam}" if domain else sam, "role": "LDAP Admin", "auth_mode": "ldap"}
    except ImportError:
        pass
    except Exception:
        return False, None

    # 2. Fallback: Native Windows Domain LogonUserW (zero dependencies on Windows Server)
    if os.name == "nt":
        try:
            advapi32 = ctypes.windll.advapi32
            kernel32 = ctypes.windll.kernel32
            token = ctypes.c_void_p()
            LOGON32_LOGON_NETWORK = 3
            LOGON32_PROVIDER_DEFAULT = 0
            ok = advapi32.LogonUserW(
                username, domain or None, password,
                LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, ctypes.byref(token)
            )
            if ok:
                kernel32.CloseHandle(token)
                return True, {"username": username, "display_name": f"{domain}\\{username}" if domain else username, "role": "AD Admin", "auth_mode": "ldap"}
        except Exception:
            pass
    return False, None


def authenticate_user(username: str, password: str):
    cfg = load_auth_config()
    mode = cfg.get("auth_mode", "local").lower()
    if mode == "ldap":
        return authenticate_ldap(username, password, cfg.get("ldap", {}))

    users = cfg.get("local_users", {})
    user_rec = users.get(username)
    if not user_rec:
        return False, None
    if verify_password(password, user_rec.get("password_hash", "")):
        return True, {
            "username": username,
            "display_name": user_rec.get("display_name", username),
            "role": user_rec.get("role", "Admin"),
            "auth_mode": "local",
        }
    return False, None


def _extract_session_token(cookie_header: str) -> str:
    if not cookie_header:
        return ""
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith("dlp_session="):
            return part[len("dlp_session="):].strip().strip('"')
    return ""


def create_session(user_info: dict) -> str:
    cfg = load_auth_config()
    ttl_sec = max(60, int(cfg.get("session_timeout_minutes", 480)) * 60)
    token = secrets.token_hex(32)
    now = time.time()
    expires_at = now + ttl_sec
    with SESSION_LOCK:
        SESSIONS[token] = {**user_info, "expires_at": expires_at}
        try:
            conn = sqlite3.connect(DB_FILE)
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            conn.execute(
                "INSERT OR REPLACE INTO sessions (token, user_json, expires_at) VALUES (?, ?, ?)",
                (token, json.dumps(user_info), expires_at),
            )
            conn.commit()
            conn.close()
        except Exception:
            pass
    return token


def get_session(cookie_header: str):
    token = _extract_session_token(cookie_header)
    if not token:
        return None
    now = time.time()
    with SESSION_LOCK:
        sess = SESSIONS.get(token)
        if sess:
            if sess["expires_at"] <= now:
                del SESSIONS[token]
            else:
                return sess
        try:
            conn = sqlite3.connect(DB_FILE)
            row = conn.execute("SELECT user_json, expires_at FROM sessions WHERE token = ?", (token,)).fetchone()
            conn.close()
            if row and row[1] > now:
                user_info = json.loads(row[0])
                user_info["expires_at"] = row[1]
                SESSIONS[token] = user_info
                return user_info
        except Exception:
            pass
    return None


def delete_session(cookie_header: str):
    token = _extract_session_token(cookie_header)
    if not token:
        return
    with SESSION_LOCK:
        SESSIONS.pop(token, None)
        try:
            conn = sqlite3.connect(DB_FILE)
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            conn.close()
        except Exception:
            pass


def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            hostname TEXT,
            username TEXT,
            process TEXT,
            pid INTEGER,
            file_path TEXT,
            file_name TEXT,
            file_size_bytes INTEGER DEFAULT 0,
            file_size_str TEXT,
            reason TEXT,
            action_taken TEXT,
            sha256 TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS exemptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname TEXT NOT NULL,
            username TEXT DEFAULT '*',
            target_file TEXT NOT NULL,
            allowed_uses INTEGER DEFAULT 1,
            uses_remaining INTEGER DEFAULT 1,
            duration_minutes REAL DEFAULT 15.0,
            created_at TEXT NOT NULL,
            expires_at REAL NOT NULL,
            status TEXT DEFAULT 'ACTIVE',
            created_by TEXT DEFAULT 'Admin',
            notes TEXT DEFAULT ''
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_json TEXT NOT NULL,
            expires_at REAL NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def format_size(bytes_val: int) -> str:
    if bytes_val <= 0:
        return "N/A"
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_val < 1024.0:
            return f"{bytes_val:.1f} {unit}"
        bytes_val /= 1024.0
    return f"{bytes_val:.1f} TB"


def insert_incident(data: dict) -> int:
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    timestamp = data.get("timestamp") or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = data.get("host") or data.get("hostname") or "Unknown-Host"
    username = data.get("user") or data.get("username") or "Unknown-User"
    process = data.get("process") or "Unknown.exe"
    pid = data.get("pid") or 0
    file_path = data.get("file") or data.get("file_path") or ""
    file_name = data.get("file_name") or os.path.basename(file_path) if file_path else "Unknown"
    size_bytes = data.get("file_size_bytes") or data.get("file_size") or 0
    try:
        size_bytes = int(size_bytes)
    except Exception:
        size_bytes = 0
    size_str = format_size(size_bytes)
    reason = data.get("reason") or "Unauthorized file access detected"
    action = data.get("action_taken") or data.get("action") or "TERMINATED"
    sha256 = data.get("partial_sha256") or data.get("sha256") or "N/A"

    cursor.execute("""
        INSERT INTO incidents (
            timestamp, hostname, username, process, pid,
            file_path, file_name, file_size_bytes, file_size_str,
            reason, action_taken, sha256
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        timestamp, hostname, username, process, pid,
        file_path, file_name, size_bytes, size_str,
        reason, action, sha256
    ))
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return new_id


def get_incidents(limit=200):
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_stats():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM incidents")
    total_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT hostname) FROM incidents")
    unique_hosts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT username) FROM incidents")
    unique_users = cursor.fetchone()[0]

    today_str = datetime.datetime.now().strftime("%Y-%m-%d")
    cursor.execute("SELECT COUNT(*) FROM incidents WHERE timestamp LIKE ?", (f"{today_str}%",))
    today_count = cursor.fetchone()[0]

    now = time.time()
    cursor.execute("SELECT COUNT(*) FROM exemptions WHERE status = 'ACTIVE' AND expires_at > ? AND uses_remaining > 0", (now,))
    active_passes = cursor.fetchone()[0]

    conn.close()
    return {
        "total": total_count,
        "unique_hosts": unique_hosts,
        "unique_users": unique_users,
        "today_count": today_count,
        "active_passes": active_passes
    }


def clear_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM incidents")
    conn.commit()
    conn.close()


def create_exemption(data: dict) -> dict:
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    hostname = (data.get("hostname") or data.get("host") or "*").strip()
    username = (data.get("username") or data.get("user") or "*").strip()
    target_file = (data.get("target_file") or data.get("file_name") or "*").strip()
    allowed_uses = int(data.get("allowed_uses", 1))
    duration_min = float(data.get("duration_minutes", 15.0))
    created_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    expires_at = time.time() + (duration_min * 60)
    created_by = data.get("created_by") or "Admin"
    notes = data.get("notes") or ""

    cursor.execute("""
        INSERT INTO exemptions (
            hostname, username, target_file, allowed_uses, uses_remaining,
            duration_minutes, created_at, expires_at, status, created_by, notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
    """, (
        hostname, username, target_file, allowed_uses, allowed_uses,
        duration_min, created_at, expires_at, created_by, notes
    ))
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return {
        "id": new_id,
        "hostname": hostname,
        "username": username,
        "target_file": target_file,
        "allowed_uses": allowed_uses,
        "uses_remaining": allowed_uses,
        "duration_minutes": duration_min,
        "created_at": created_at,
        "expires_at": expires_at,
        "status": "ACTIVE",
        "created_by": created_by,
        "notes": notes
    }


def get_active_exemptions(hostname: str = "*", username: str = "*") -> list:
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    now = time.time()

    cursor.execute("""
        SELECT * FROM exemptions
        WHERE status = 'ACTIVE' AND expires_at > ? AND uses_remaining > 0
        ORDER BY id DESC
    """, (now,))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()

    filtered = []
    host_lower = hostname.lower() if hostname else ""
    user_lower = username.lower() if username else ""
    for r in rows:
        h = r["hostname"].lower()
        u = r["username"].lower()
        if h == "*" or host_lower == "*" or h == host_lower or (host_lower and host_lower in h):
            if u == "*" or user_lower == "*" or u == user_lower or not user_lower:
                filtered.append(r)
    return filtered


def consume_exemption(pass_id: int, hostname: str = "", file_name: str = "") -> bool:
    if not pass_id:
        return False
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT uses_remaining FROM exemptions WHERE id = ?", (pass_id,))
    row = cursor.fetchone()
    if row:
        rem = max(0, row[0] - 1)
        new_status = "CONSUMED" if rem <= 0 else "ACTIVE"
        cursor.execute("UPDATE exemptions SET uses_remaining = ?, status = ? WHERE id = ?", (rem, new_status, pass_id))
        conn.commit()
        conn.close()
        return True
    conn.close()
    return False


def revoke_exemption(pass_id: int) -> bool:
    if not pass_id:
        return False
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("UPDATE exemptions SET status = 'REVOKED' WHERE id = ?", (pass_id,))
    conn.commit()
    conn.close()
    return True


def get_all_exemptions(limit: int = 50) -> list:
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    now = time.time()

    # Automatically mark expired entries
    cursor.execute("UPDATE exemptions SET status = 'EXPIRED' WHERE status = 'ACTIVE' AND expires_at <= ?", (now,))
    conn.commit()

    cursor.execute("SELECT * FROM exemptions ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# Complete, self-contained HTML Dashboard
HTML_DASHBOARD = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DLP Incident & Security Operations Center</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Kantumruy+Pro:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            /* Night / Dark Theme */
            --bg-body: #0b1120;
            --bg-card: #151f32;
            --bg-card-hover: #1e2c45;
            --bg-card-subtle: #111a2c;
            --border-color: #24324d;
            --border-hover: #3b82f6;
            --text-main: #f8fafc;
            --text-secondary: #cbd5e1;
            --text-muted: #8496b0;
            --thead-bg: rgba(17, 26, 44, 0.95);
            
            --accent-red: #f43f5e;
            --accent-red-bg: rgba(244, 63, 94, 0.12);
            --accent-red-border: rgba(244, 63, 94, 0.35);
            
            --accent-green: #10b981;
            --accent-green-bg: rgba(16, 185, 129, 0.12);
            --accent-green-border: rgba(16, 185, 129, 0.35);
            
            --accent-blue: #3b82f6;
            --accent-blue-bg: rgba(59, 130, 246, 0.12);
            
            --accent-amber: #f59e0b;
            --accent-amber-bg: rgba(245, 158, 11, 0.12);
            
            --accent-purple: #8b5cf6;
            --accent-purple-bg: rgba(139, 92, 246, 0.12);
            
            --code-pill-bg: #0b1324;
            --code-pill-color: #38bdf8;
            --input-bg: #151f32;
            --table-hover: rgba(36, 50, 77, 0.5);
            --badge-gray-bg: #223048;
            --badge-gray-text: #94a3b8;
            --shadow-card: 0 4px 20px -2px rgba(0, 0, 0, 0.4);
            --shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.3);
        }

        [data-theme="light"] {
            /* Day / Light Theme - Crisp, High-Contrast Enterprise SOC */
            --bg-body: #f1f5f9;
            --bg-card: #ffffff;
            --bg-card-hover: #f8fafc;
            --bg-card-subtle: #f8fafc;
            --border-color: #e2e8f0;
            --border-hover: #3b82f6;
            --text-main: #0f172a;
            --text-secondary: #334155;
            --text-muted: #64748b;
            --thead-bg: #f8fafc;
            
            --accent-red: #e11d48;
            --accent-red-bg: #fff1f2;
            --accent-red-border: #fecdd3;
            
            --accent-green: #059669;
            --accent-green-bg: #ecfdf5;
            --accent-green-border: #a7f3d0;
            
            --accent-blue: #2563eb;
            --accent-blue-bg: #eff6ff;
            
            --accent-amber: #d97706;
            --accent-amber-bg: #fffbeb;
            
            --accent-purple: #7c3aed;
            --accent-purple-bg: #f5f3ff;
            
            --code-pill-bg: #f1f5f9;
            --code-pill-color: #0284c7;
            --input-bg: #ffffff;
            --table-hover: #f8fafc;
            --badge-gray-bg: #f1f5f9;
            --badge-gray-text: #475569;
            --shadow-card: 0 1px 3px rgba(0, 0, 0, 0.05), 0 20px 25px -5px rgba(0, 0, 0, 0.03);
            --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.05);
        }

        * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Kantumruy Pro", -apple-system, BlinkMacSystemFont, "Segoe UI", "Khmer UI", "Leelawadee UI", Roboto, "Inter", Helvetica, Arial, sans-serif; }
        html[lang="km"] body { line-height: 1.65; }
        body { background-color: var(--bg-body); color: var(--text-main); padding: 24px 28px; min-height: 100vh; transition: background-color 0.2s ease, color 0.2s ease; line-height: 1.5; }
        
        .container { max-width: 1520px; margin: 0 auto; }
        
        /* Header */
        header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; padding-bottom: 18px; border-bottom: 1px solid var(--border-color); }
        .logo-group { display: flex; align-items: center; gap: 16px; }
        .shield-icon-badge {
            width: 48px; height: 48px;
            background: linear-gradient(135deg, #3b82f6 0%, #1d4ed8 100%);
            border-radius: 14px;
            display: flex; align-items: center; justify-content: center;
            font-size: 26px;
            box-shadow: 0 4px 12px rgba(37, 99, 235, 0.35);
        }
        .header-title-row { display: flex; align-items: center; gap: 10px; }
        h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.4px; color: var(--text-main); }
        .version-tag {
            font-size: 11px; font-weight: 700;
            background: var(--accent-blue-bg); color: var(--accent-blue);
            padding: 2px 8px; border-radius: 999px;
            border: 1px solid rgba(59, 130, 246, 0.3);
            letter-spacing: 0.5px;
        }
        .subtitle { font-size: 13px; color: var(--text-muted); margin-top: 2px; }
        
        .header-actions { display: flex; align-items: center; gap: 14px; }
        
        /* Sleek Theme Switch */
        .theme-switch-btn {
            background: var(--bg-card);
            color: var(--text-main);
            border: 1px solid var(--border-color);
            padding: 7px 14px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            gap: 8px;
            cursor: pointer;
            box-shadow: var(--shadow-sm);
            transition: all 0.2s ease;
        }
        .theme-switch-btn:hover { background: var(--bg-card-hover); border-color: var(--accent-blue); }
        
        /* Status Pill */
        .status-pill {
            display: flex; align-items: center; gap: 8px;
            background: var(--accent-green-bg); color: var(--accent-green);
            padding: 7px 16px; border-radius: 999px;
            font-size: 12px; font-weight: 700; letter-spacing: 0.5px;
            border: 1px solid var(--accent-green-border);
            box-shadow: var(--shadow-sm);
        }
        .pulse-dot {
            width: 8px; height: 8px;
            background: var(--accent-green);
            border-radius: 50%;
            box-shadow: 0 0 10px var(--accent-green);
            animation: pulse 1.8s infinite;
        }
        @keyframes pulse { 0% { opacity: 0.3; transform: scale(0.9); } 50% { opacity: 1; transform: scale(1.1); } 100% { opacity: 0.3; transform: scale(0.9); } }

        /* Stats Grid */
        .stats-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 24px; }
        @media (max-width: 1200px) { .stats-grid { grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); } }
        
        .stat-card {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 14px;
            padding: 18px 20px;
            box-shadow: var(--shadow-card);
            position: relative;
            overflow: hidden;
            transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
            display: flex; flex-direction: column; justify-content: space-between;
        }
        .stat-card:hover {
            transform: translateY(-2px);
            border-color: var(--border-hover);
            box-shadow: 0 10px 25px -5px rgba(0,0,0,0.1);
        }
        .stat-card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
        .stat-label { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.6px; color: var(--text-muted); }
        .stat-icon {
            width: 34px; height: 34px; border-radius: 10px;
            display: flex; align-items: center; justify-content: center;
            font-size: 16px;
        }
        .icon-red { background: var(--accent-red-bg); color: var(--accent-red); }
        .icon-amber { background: var(--accent-amber-bg); color: var(--accent-amber); }
        .icon-green { background: var(--accent-green-bg); color: var(--accent-green); }
        .icon-blue { background: var(--accent-blue-bg); color: var(--accent-blue); }
        .icon-purple { background: var(--accent-purple-bg); color: var(--accent-purple); }

        .stat-value { font-size: 32px; font-weight: 800; line-height: 1.1; margin-bottom: 4px; }
        .stat-value.red { color: var(--accent-red); }
        .stat-value.amber { color: var(--accent-amber); }
        .stat-value.green { color: var(--accent-green); }
        .stat-value.blue { color: var(--accent-blue); }
        .stat-value.purple { color: var(--accent-purple); }
        .stat-subtext { font-size: 12px; color: var(--text-muted); display: flex; align-items: center; gap: 4px; }

        /* Active Passes Section */
        .passes-section {
            background: linear-gradient(135deg, var(--bg-card) 0%, var(--bg-card-subtle) 100%);
            border: 1px solid var(--accent-green-border);
            border-radius: 14px;
            padding: 16px 20px;
            margin-bottom: 24px;
            box-shadow: 0 4px 16px rgba(16, 185, 129, 0.1);
            animation: fadeIn 0.3s ease;
        }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(-4px); } to { opacity: 1; transform: translateY(0); } }
        
        .passes-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
        .passes-title-group { display: flex; align-items: center; gap: 10px; }
        .passes-title { font-size: 14px; font-weight: 700; color: var(--accent-green); }
        .passes-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 12px; }
        
        .pass-chip {
            background: var(--bg-body);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 14px 16px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            gap: 10px;
            box-shadow: var(--shadow-sm);
            transition: border-color 0.15s ease;
        }
        .pass-chip:hover { border-color: var(--accent-green-border); }
        .pass-chip-body { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
        .pass-chip-host {
            font-size: 13px; font-weight: 700; color: var(--text-main);
            display: flex; align-items: center; gap: 6px;
            white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
        }
        .pass-chip-file {
            font-size: 12px; font-weight: 700; color: var(--accent-green);
            display: flex; align-items: center; gap: 6px;
            word-break: break-all;
        }
        .pass-chip-footer {
            display: flex; justify-content: space-between; align-items: center;
            padding-top: 10px; border-top: 1px solid var(--border-color);
            gap: 8px;
        }
        .pass-chip-meta { font-size: 11px; color: var(--text-muted); display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
        .pass-badge-time {
            font-weight: 700; color: var(--accent-green);
            background: var(--accent-green-bg); padding: 2px 7px; border-radius: 5px;
            white-space: nowrap;
        }
        .btn-revoke-pass {
            background: var(--accent-red-bg);
            color: var(--accent-red);
            border: 1px solid var(--accent-red-border);
            padding: 5px 11px; border-radius: 7px;
            font-size: 11px; font-weight: 700;
            cursor: pointer; display: inline-flex; align-items: center; gap: 4px;
            white-space: nowrap; flex-shrink: 0;
            transition: all 0.15s ease;
        }
        .btn-revoke-pass:hover {
            background: var(--accent-red);
            color: #ffffff;
            box-shadow: 0 2px 8px rgba(244, 63, 94, 0.35);
        }

        /* Toolbar & Controls */
        .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 18px; flex-wrap: wrap; }
        .toolbar-left { display: flex; align-items: center; gap: 14px; flex: 1; min-width: 320px; }
        
        .search-wrapper { position: relative; flex: 1; max-width: 440px; }
        .search-icon { position: absolute; left: 14px; top: 50%; transform: translateY(-50%); font-size: 14px; color: var(--text-muted); pointer-events: none; }
        .search-input {
            width: 100%;
            background: var(--input-bg);
            border: 1px solid var(--border-color);
            color: var(--text-main);
            padding: 10px 14px 10px 40px;
            border-radius: 10px;
            font-size: 13px;
            outline: none;
            transition: all 0.2s ease;
            box-shadow: var(--shadow-sm);
        }
        .search-input:focus { border-color: var(--accent-blue); box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.15); }
        
        /* Filter Chips */
        .filter-chips { display: flex; align-items: center; gap: 6px; }
        .filter-chip {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            color: var(--text-muted);
            padding: 6px 12px;
            border-radius: 8px;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.15s;
        }
        .filter-chip:hover { color: var(--text-main); border-color: var(--border-hover); }
        .filter-chip.active { background: var(--accent-blue-bg); color: var(--accent-blue); border-color: var(--accent-blue); }

        .toolbar-right { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
        
        /* Buttons */
        .btn {
            cursor: pointer; border: none;
            font-size: 13px; font-weight: 600;
            border-radius: 9px; padding: 9px 15px;
            display: inline-flex; align-items: center; gap: 7px;
            transition: all 0.15s ease;
            box-shadow: var(--shadow-sm);
        }
        .btn:active { transform: scale(0.98); }
        
        .btn-grant-pass {
            background: linear-gradient(135deg, #10b981 0%, #059669 100%);
            color: #ffffff;
            box-shadow: 0 4px 12px rgba(16, 185, 129, 0.3);
        }
        .btn-grant-pass:hover { filter: brightness(1.08); }
        
        .btn-export {
            background: var(--bg-card);
            color: var(--text-main);
            border: 1px solid var(--border-color);
        }
        .btn-export:hover { background: var(--bg-card-hover); border-color: var(--accent-blue); color: var(--accent-blue); }
        
        .btn-simulate {
            background: var(--bg-card);
            color: var(--text-main);
            border: 1px solid var(--border-color);
        }
        .btn-simulate:hover { background: var(--bg-card-hover); border-color: var(--accent-purple); color: var(--accent-purple); }
        
        .btn-clear {
            background: var(--accent-red-bg);
            color: var(--accent-red);
            border: 1px solid var(--accent-red-border);
        }
        .btn-clear:hover { background: var(--accent-red); color: white; }

        /* Table Card & Full Height Flow */
        .table-card {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 14px;
            overflow: hidden;
            box-shadow: var(--shadow-card);
        }
        .table-responsive { width: 100%; overflow-x: auto; }
        
        table { width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }
        thead {
            position: sticky; top: 0; z-index: 10;
            background: var(--thead-bg);
            backdrop-filter: blur(8px);
            border-bottom: 1px solid var(--border-color);
        }
        th {
            padding: 14px 16px;
            font-weight: 700;
            color: var(--text-muted);
            text-transform: uppercase;
            font-size: 11px;
            letter-spacing: 0.6px;
            white-space: nowrap;
        }
        td {
            padding: 13px 16px;
            border-bottom: 1px solid var(--border-color);
            vertical-align: middle;
        }
        tr:last-child td { border-bottom: none; }
        tbody tr { transition: background 0.15s ease; }
        tbody tr:hover { background: var(--table-hover); }
        
        .new-row-flash { animation: flashHighlight 1.8s ease-out; }
        @keyframes flashHighlight { 0% { background: rgba(244, 63, 94, 0.25); } 100% { background: transparent; } }

        /* Table Elements & Badges */
        .status-badge {
            display: inline-flex; align-items: center; gap: 5px;
            padding: 4px 10px; border-radius: 6px;
            font-size: 11px; font-weight: 800; letter-spacing: 0.4px;
            text-transform: uppercase; white-space: nowrap;
        }
        .status-blocked {
            background: var(--accent-red-bg);
            color: var(--accent-red);
            border: 1px solid var(--accent-red-border);
        }
        .status-permitted {
            background: var(--accent-green-bg);
            color: var(--accent-green);
            border: 1px solid var(--accent-green-border);
        }

        .host-user-box { display: flex; flex-direction: column; gap: 2px; }
        .host-title { font-weight: 700; color: var(--text-main); font-size: 13px; display: flex; align-items: center; gap: 5px; }
        .user-title { font-size: 11px; color: var(--text-muted); display: flex; align-items: center; gap: 5px; }

        .process-pill {
            background: var(--code-pill-bg);
            color: var(--code-pill-color);
            border: 1px solid var(--border-color);
            padding: 3px 8px; border-radius: 6px;
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 12px; font-weight: 600;
            display: inline-flex; align-items: center; gap: 5px;
        }
        .pid-tag { font-size: 11px; color: var(--text-muted); margin-left: 3px; font-weight: normal; }

        .file-cell { display: flex; flex-direction: column; gap: 3px; max-width: 380px; }
        .file-title { font-weight: 700; color: var(--accent-red); font-size: 13px; display: flex; align-items: center; gap: 6px; word-break: break-all; }
        .file-title.permitted { color: var(--accent-green); }
        
        .path-row { display: flex; align-items: center; gap: 6px; }
        .path-text {
            font-size: 11px; color: var(--text-muted);
            white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
            max-width: 320px;
        }
        .btn-copy-path {
            background: none; border: none; cursor: pointer;
            color: var(--text-muted); font-size: 11px; padding: 2px 4px; border-radius: 4px;
            transition: all 0.15s;
        }
        .btn-copy-path:hover { color: var(--accent-blue); background: var(--accent-blue-bg); }

        .size-badge {
            background: var(--badge-gray-bg);
            color: var(--badge-gray-text);
            border: 1px solid var(--border-color);
            padding: 4px 10px; border-radius: 6px;
            font-size: 11px; font-weight: 700;
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            white-space: nowrap;
            display: inline-block;
            letter-spacing: 0.4px;
        }

        /* Pagination Bar */
        .pagination-bar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 20px;
            border-top: 1px solid var(--border-color);
            background: var(--bg-card);
            font-size: 12px;
            color: var(--text-muted);
            flex-wrap: wrap;
            gap: 12px;
        }
        .pagination-info strong {
            color: var(--text-main);
            font-weight: 700;
        }
        .pagination-controls {
            display: flex;
            align-items: center;
            gap: 16px;
        }
        .page-size-selector {
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 12px;
            color: var(--text-muted);
        }
        .page-size-select {
            background: var(--input-bg);
            border: 1px solid var(--border-color);
            color: var(--text-main);
            padding: 4px 8px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
            outline: none;
            cursor: pointer;
        }
        .page-buttons {
            display: flex;
            align-items: center;
            gap: 4px;
        }
        .page-btn {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            color: var(--text-main);
            min-width: 32px;
            height: 32px;
            padding: 0 8px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 700;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: all 0.15s;
        }
        .page-btn:hover:not(:disabled) {
            background: var(--bg-card-hover);
            border-color: var(--border-hover);
            color: var(--accent-blue);
        }
        .page-btn.active {
            background: var(--accent-blue);
            border-color: var(--accent-blue);
            color: #ffffff;
            box-shadow: 0 2px 6px rgba(37, 99, 235, 0.3);
        }
        .page-btn:disabled {
            opacity: 0.35;
            cursor: not-allowed;
        }
        .page-ellipsis {
            padding: 0 4px;
            color: var(--text-muted);
        }

        .reason-tag {
            font-size: 12px; line-height: 1.4;
            color: var(--text-secondary);
            display: flex; align-items: flex-start; gap: 6px;
        }

        /* Dedicated Action Column Button */
        .btn-quick-allow {
            background: var(--accent-green-bg);
            color: var(--accent-green);
            border: 1px solid var(--accent-green-border);
            padding: 6px 12px;
            font-size: 11px; font-weight: 700;
            border-radius: 7px;
            cursor: pointer;
            display: inline-flex; align-items: center; gap: 5px;
            transition: all 0.15s ease;
            white-space: nowrap;
        }
        .btn-quick-allow:hover {
            background: var(--accent-green);
            color: #ffffff;
            box-shadow: 0 2px 8px rgba(16, 185, 129, 0.35);
        }

        .empty-state { text-align: center; padding: 64px 20px; color: var(--text-muted); }
        .empty-icon { font-size: 44px; margin-bottom: 12px; opacity: 0.7; }

        /* Modal Dialog Refinement */
        .modal-overlay {
            display: none;
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(11, 17, 32, 0.75);
            backdrop-filter: blur(8px);
            z-index: 1000;
            justify-content: center; align-items: center;
            padding: 20px;
        }
        .modal-card {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 20px;
            width: 100%; max-width: 530px;
            padding: 26px 28px;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.45), 0 0 0 1px rgba(255, 255, 255, 0.05);
            animation: modalScale 0.22s cubic-bezier(0.16, 1, 0.3, 1);
            position: relative;
        }
        @keyframes modalScale { from { transform: scale(0.95); opacity: 0; } to { transform: scale(1); opacity: 1; } }
        
        .modal-header { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 16px; }
        .modal-title-box { display: flex; align-items: center; gap: 14px; }
        .modal-icon-badge {
            width: 44px; height: 44px; border-radius: 12px;
            background: linear-gradient(135deg, #10b981 0%, #059669 100%);
            display: flex; align-items: center; justify-content: center;
            font-size: 22px;
            box-shadow: 0 4px 12px rgba(16, 185, 129, 0.35);
        }
        .modal-title { font-size: 18px; font-weight: 700; color: var(--text-main); letter-spacing: -0.3px; }
        .modal-subtitle { font-size: 12px; color: var(--text-muted); margin-top: 1px; }
        
        .modal-close-btn {
            background: var(--bg-card-subtle);
            border: 1px solid var(--border-color);
            width: 32px; height: 32px; border-radius: 8px;
            font-size: 18px; color: var(--text-muted);
            cursor: pointer; display: flex; align-items: center; justify-content: center;
            transition: all 0.15s;
        }
        .modal-close-btn:hover { color: var(--accent-red); border-color: var(--accent-red); background: var(--accent-red-bg); }
        
        /* Notice Callout */
        .modal-notice {
            background: var(--bg-body);
            border: 1px solid var(--border-color);
            border-left: 3px solid var(--accent-green);
            border-radius: 10px;
            padding: 10px 14px;
            margin-bottom: 18px;
            display: flex; align-items: flex-start; gap: 10px;
            font-size: 12px; line-height: 1.45; color: var(--text-secondary);
        }
        .modal-notice-icon { font-size: 16px; margin-top: 1px; }
        
        .form-group { margin-bottom: 16px; }
        .form-label {
            display: flex; align-items: center; justify-content: space-between;
            height: 16px; line-height: 16px;
            font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px;
            color: var(--text-muted); margin-bottom: 8px;
        }
        .form-input {
            width: 100%;
            background: var(--input-bg);
            border: 1px solid var(--border-color);
            color: var(--text-main);
            padding: 10px 14px;
            border-radius: 10px;
            font-size: 13px;
            outline: none;
            transition: all 0.15s ease;
            box-shadow: var(--shadow-sm);
        }
        .form-input:focus { border-color: var(--accent-green); box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.18); }
        
        /* Preset row */
        .preset-row { display: flex; gap: 6px; margin-top: 7px; flex-wrap: wrap; }
        .preset-chip {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            color: var(--text-muted);
            padding: 4px 10px; border-radius: 6px;
            font-size: 11px; font-weight: 600; cursor: pointer;
            transition: all 0.15s;
            display: inline-flex; align-items: center; gap: 4px;
        }
        .preset-chip:hover {
            color: var(--accent-green);
            border-color: var(--accent-green);
            background: var(--accent-green-bg);
        }
        .preset-chip.active {
            color: var(--accent-green);
            border-color: var(--accent-green);
            background: var(--accent-green-bg);
            font-weight: 700;
        }

        .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; align-items: start; }
        
        /* Live Summary Pill */
        .modal-summary-box {
            background: var(--bg-body);
            border: 1px dashed var(--border-color);
            border-radius: 10px;
            padding: 10px 14px;
            margin-top: 18px;
            font-size: 12px;
            color: var(--text-muted);
            display: flex; align-items: center; gap: 8px;
        }
        .summary-dot {
            width: 8px; height: 8px; border-radius: 50%;
            background: var(--accent-green);
            box-shadow: 0 0 8px var(--accent-green);
            flex-shrink: 0;
        }

        .modal-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 22px; }

        /* Toast Popup */
        .toast-container {
            position: fixed; bottom: 24px; right: 24px;
            display: flex; flex-direction: column; gap: 10px;
            z-index: 2000; pointer-events: none;
        }
        .toast {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            color: var(--text-main);
            padding: 12px 18px; border-radius: 10px;
            font-size: 13px; font-weight: 600;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.25);
            display: flex; align-items: center; gap: 10px;
            animation: slideInToast 0.25s cubic-bezier(0.16, 1, 0.3, 1);
            pointer-events: auto;
        }
        @keyframes slideInToast { from { transform: translateX(100%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }

        footer {
            margin-top: 28px; padding-top: 16px;
            border-top: 1px solid var(--border-color);
            display: flex; justify-content: space-between; align-items: center;
            font-size: 12px; color: var(--text-muted);
            flex-wrap: wrap; gap: 10px;
        }
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <header>
            <div class="logo-group">
                <div class="shield-icon-badge">🛡️</div>
                <div>
                    <div class="header-title-row">
                        <h1 data-i18n="headerTitle">DLP Incident & Security Operations Center</h1>
                        <span class="version-tag" data-i18n="versionTag">ENTERPRISE JIT</span>
                    </div>
                    <div class="subtitle" data-i18n="headerSubtitle">Real-Time 3D Asset Leak Protection & Central Policy Authority</div>
                </div>
            </div>
            <div class="header-actions">
                <div class="status-pill" style="background: var(--accent-blue-bg); color: var(--accent-blue); border-color: rgba(59, 130, 246, 0.3);" id="adminUserBadge">
                    <span>👤</span>
                    <span id="adminUserLabel">Admin</span>
                </div>
                <button class="theme-switch-btn" id="langToggleBtn" onclick="toggleLanguage()" title="Switch Language (English / ខ្មែរ)">
                    <span id="langFlag">🇰🇭</span>
                    <span id="langLabel">ខ្មែរ</span>
                </button>
                <button class="theme-switch-btn" id="themeToggleBtn" onclick="toggleTheme()" title="Toggle Day/Night Mode">
                    <span id="themeIcon">☀️</span>
                    <span id="themeLabel">Light Mode</span>
                </button>
                <div class="status-pill">
                    <span class="pulse-dot"></span>
                    <span data-i18n="monitorListening">MONITOR LISTENING</span>
                </div>
                <button class="theme-switch-btn" onclick="logoutAdmin()" title="Sign out of Dashboard" style="color: var(--accent-red); border-color: var(--accent-red-border);">
                    <span>🚪</span>
                    <span data-i18n="logoutBtn">Logout</span>
                </button>
            </div>
        </header>

        <!-- Stats Overview -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-card-header">
                    <span class="stat-label" data-i18n="statTotalLabel">Total Interceptions</span>
                    <div class="stat-icon icon-red">🛡️</div>
                </div>
                <div class="stat-value red" id="stat-total">0</div>
                <div class="stat-subtext" data-i18n="statTotalSub">Total leaks stopped by agent</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-card-header">
                    <span class="stat-label" data-i18n="statTodayLabel">Blocked Today</span>
                    <div class="stat-icon icon-amber">⚡</div>
                </div>
                <div class="stat-value amber" id="stat-today">0</div>
                <div class="stat-subtext" data-i18n="statTodaySub">Incidents in the last 24h</div>
            </div>

            <div class="stat-card">
                <div class="stat-card-header">
                    <span class="stat-label" data-i18n="statPassesLabel">Active Upload Passes</span>
                    <div class="stat-icon icon-green">🎟️</div>
                </div>
                <div class="stat-value green" id="stat-passes">0</div>
                <div class="stat-subtext" data-i18n="statPassesSub">Temporary authorized passes</div>
            </div>

            <div class="stat-card">
                <div class="stat-card-header">
                    <span class="stat-label" data-i18n="statHostsLabel">Monitored PCs</span>
                    <div class="stat-icon icon-blue">💻</div>
                </div>
                <div class="stat-value blue" id="stat-hosts">0</div>
                <div class="stat-subtext" data-i18n="statHostsSub">Connected active workstations</div>
            </div>

            <div class="stat-card">
                <div class="stat-card-header">
                    <span class="stat-label" data-i18n="statUsersLabel">Identified Artists</span>
                    <div class="stat-icon icon-purple">👥</div>
                </div>
                <div class="stat-value purple" id="stat-users">0</div>
                <div class="stat-subtext" data-i18n="statUsersSub">Distinct accounts tracked</div>
            </div>
        </div>

        <!-- Active Passes Section (Appears dynamically when passes are active) -->
        <div id="passesSection" class="passes-section" style="display: none;">
            <div class="passes-header">
                <div class="passes-title-group">
                    <span style="font-size: 20px;">🎟️</span>
                    <div>
                        <strong class="passes-title" data-i18n="passesTitle">Active Temporary Upload Passes (In-Memory JIT)</strong>
                        <div style="font-size: 11px; color: var(--text-muted);" data-i18n="passesSub">Workstations authorized to upload restricted assets within active time-window</div>
                    </div>
                </div>
                <button onclick="openPassModal()" class="btn btn-grant-pass" style="padding: 6px 14px; font-size: 12px;" data-i18n="issueNewPassBtn">+ Issue New Pass</button>
            </div>
            <div id="passesGrid" class="passes-grid">
                <!-- Dynamically populated pass chips -->
            </div>
        </div>

        <!-- Toolbar & Filter Controls -->
        <div class="toolbar">
            <div class="toolbar-left">
                <div class="search-wrapper">
                    <span class="search-icon">🔍</span>
                    <input type="text" id="searchInput" class="search-input" data-i18n-placeholder="searchPlaceholder" placeholder="Filter by computer, artist, file name or reason..." oninput="filterIncidents()">
                </div>
                <div class="filter-chips">
                    <button class="filter-chip active" id="filterAll" onclick="setFilter('ALL')"><span data-i18n="filterAll">All</span> (<span id="countAll">0</span>)</button>
                    <button class="filter-chip" id="filterBlocked" onclick="setFilter('BLOCKED')">🛑 <span data-i18n="filterBlocked">Blocked</span> (<span id="countBlocked">0</span>)</button>
                    <button class="filter-chip" id="filterPermitted" onclick="setFilter('PERMITTED')">✅ <span data-i18n="filterPermitted">Permitted</span> (<span id="countPermitted">0</span>)</button>
                </div>
            </div>
            <div class="toolbar-right">
                <button class="btn btn-grant-pass" onclick="openPassModal()" data-i18n="btnGrantPass">🎟️ Grant Upload Pass</button>
                <button class="btn btn-export" onclick="exportCSV()" data-i18n="btnExport">📊 Export CSV</button>
                <button class="btn btn-simulate" onclick="triggerTestSimulation()" data-i18n="btnSimulate">🧪 Simulate Leak</button>
                <button class="btn btn-clear" onclick="clearLogs()" data-i18n="btnClear">🗑️ Clear Logs</button>
            </div>
        </div>

        <!-- Incident Feed Table -->
        <div class="table-card">
            <div class="table-responsive">
                <table>
                    <thead>
                        <tr>
                            <th style="width: 145px;" data-i18n="colStatus">Status</th>
                            <th style="width: 160px;" data-i18n="colTimestamp">Timestamp</th>
                            <th style="width: 210px;" data-i18n="colHostUser">Workstation & User</th>
                            <th style="width: 140px;" data-i18n="colProcess">Process</th>
                            <th data-i18n="colTargetFile">Target File & Path</th>
                            <th style="width: 110px; text-align: center;" data-i18n="colSize">Size</th>
                            <th data-i18n="colReason">Security Reason / Threat</th>
                            <th style="width: 145px; text-align: center;" data-i18n="colAction">Quick Action</th>
                        </tr>
                    </thead>
                    <tbody id="incidentTableBody">
                        <tr>
                            <td colspan="8">
                                <div class="empty-state">
                                    <div class="empty-icon">🛡️</div>
                                    <h3 data-i18n="loadingRecords">Loading security incident records...</h3>
                                </div>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <!-- Pagination Bar -->
            <div class="pagination-bar" id="paginationBar">
                <div class="pagination-info">
                    <span data-i18n="showing">Showing</span> <strong id="pageRangeStart">0</strong> <span data-i18n="to">to</span> <strong id="pageRangeEnd">0</strong> <span data-i18n="of">of</span> <strong id="pageTotalCount">0</strong> <span data-i18n="incidentsWord">incidents</span>
                </div>
                <div class="pagination-controls">
                    <div class="page-size-selector">
                        <span data-i18n="rowsPerPage">Rows per page:</span>
                        <select id="pageSizeSelect" class="page-size-select" onchange="changePageSize(this.value)">
                            <option value="10" selected>10</option>
                            <option value="25">25</option>
                            <option value="50">50</option>
                            <option value="100">100</option>
                        </select>
                    </div>
                    <div class="page-buttons" id="paginationButtons">
                        <!-- Buttons populated dynamically -->
                    </div>
                </div>
            </div>
        </div>

        <!-- Footer -->
        <footer>
            <div data-i18n="footerText">Enterprise Data Loss Prevention System &bull; Active Real-Time Telegram Interception &bull; In-Memory JIT Authority</div>
            <div><span data-i18n="localEndpoint">Local Endpoint:</span> <code id="localIpLabel" style="font-family: monospace; color: var(--accent-blue);">127.0.0.1:5000</code></div>
        </footer>
    </div>

    <!-- Grant Temporary Pass Modal -->
    <div id="passModal" class="modal-overlay">
        <div class="modal-card">
            <div class="modal-header">
                <div class="modal-title-box">
                    <div class="modal-icon-badge">🎟️</div>
                    <div>
                        <div class="modal-title" data-i18n="modalTitle">Grant Temporary Upload Pass</div>
                        <div class="modal-subtitle" data-i18n="modalSubtitle">In-Memory Just-In-Time Exemption Authority</div>
                    </div>
                </div>
                <button class="modal-close-btn" onclick="closePassModal()">&times;</button>
            </div>
            
            <div class="modal-notice">
                <span class="modal-notice-icon">🛡️</span>
                <div class="modal-notice-text" data-i18n="modalNoticeHtml">
                    <strong>Auto-Burning Pass:</strong> Authorized for legitimate asset transfer. In-flight uploads complete uninterrupted even if transmission exceeds the initial time window.
                </div>
            </div>

            <div class="form-group">
                <label class="form-label">
                    <span data-i18n="labelHost">Target Workstation (Hostname)</span>
                    <span style="font-weight: normal; color: var(--text-muted); font-size: 10px;" data-i18n="labelHostHint">Device Identifier</span>
                </label>
                <input type="text" id="passHostname" class="form-input" data-i18n-placeholder="phHost" placeholder="e.g. XAS0001095 or * (All Workstations)" oninput="updateModalSummary()">
                <div class="preset-row">
                    <span class="preset-chip active" onclick="fillHost('XAS0001095', this)">💻 <span data-i18n="presetThisPc">This PC</span> (XAS0001095)</span>
                    <span class="preset-chip" onclick="fillHost('*', this)">🌐 <span data-i18n="presetAllPcs">All PCs</span> (*)</span>
                </div>
            </div>

            <div class="form-group">
                <label class="form-label">
                    <span data-i18n="labelFile">Allowed File Name / Wildcard Pattern</span>
                    <span style="font-weight: normal; color: var(--text-muted); font-size: 10px;" data-i18n="labelFileHint">Exact or Pattern</span>
                </label>
                <input type="text" id="passTargetFile" class="form-input" data-i18n-placeholder="phFile" placeholder="e.g. Character_V2.fbx, *.zip, or * (Any file)" oninput="updateModalSummary()">
                <div class="preset-row">
                    <span class="preset-chip" onclick="fillFile('*', this)">📦 <span data-i18n="presetAnyFile">Any File</span> (*)</span>
                    <span class="preset-chip" onclick="fillFile('*.fbx', this)">🎨 *.fbx</span>
                    <span class="preset-chip" onclick="fillFile('*.zip', this)">🗜️ *.zip</span>
                    <span class="preset-chip" onclick="fillFile('*.blend', this)">🧊 *.blend</span>
                    <span class="preset-chip" onclick="fillFile('*.3dm', this)">💎 *.3dm</span>
                </div>
            </div>

            <div class="form-row">
                <div class="form-group">
                    <label class="form-label">
                        <span data-i18n="labelUses">Upload Allowance</span>
                    </label>
                    <select id="passAllowedUses" class="form-input" onchange="updateModalSummary()">
                        <option value="1" selected data-i18n="optUse1">1 Upload Only (Single-Use)</option>
                        <option value="2" data-i18n="optUse2">2 Uploads</option>
                        <option value="5" data-i18n="optUse5">5 Uploads</option>
                        <option value="999" data-i18n="optUseUnl">Unlimited during window</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">
                        <span data-i18n="labelDuration">Window to Start</span>
                    </label>
                    <select id="passDuration" class="form-input" onchange="updateModalSummary()">
                        <option value="15" selected data-i18n="optDur15">15 Minutes</option>
                        <option value="30" data-i18n="optDur30">30 Minutes</option>
                        <option value="60" data-i18n="optDur60">1 Hour</option>
                        <option value="120" data-i18n="optDur120">2 Hours</option>
                    </select>
                </div>
            </div>

            <!-- Live Summary Box -->
            <div class="modal-summary-box">
                <span class="summary-dot"></span>
                <span id="modalSummaryText">Authorizing 1 upload for XAS0001095 &bull; 15m window</span>
            </div>

            <div class="modal-footer">
                <button class="btn btn-export" onclick="closePassModal()" data-i18n="btnCancel">Cancel</button>
                <button class="btn btn-grant-pass" onclick="submitGrantPass()" data-i18n="btnGrantNow">🎟️ Grant Pass Now</button>
            </div>
        </div>
    </div>

    <!-- Toast Notifications Container -->
    <div id="toastContainer" class="toast-container"></div>

    <script>
        let allIncidents = [];
        let allExemptions = [];
        let highestKnownId = 0;
        let currentFilter = 'ALL';
        let currentPage = 1;
        let pageSize = 10;
        let currentLang = 'en';

        const I18N = {
            en: {
                headerTitle: 'DLP Incident & Security Operations Center',
                versionTag: 'ENTERPRISE JIT',
                headerSubtitle: 'Real-Time 3D Asset Leak Protection & Central Policy Authority',
                monitorListening: 'MONITOR LISTENING',
                logoutBtn: 'Logout',
                lightMode: 'Light Mode',
                nightMode: 'Night Mode',
                statTotalLabel: 'Total Interceptions',
                statTotalSub: 'Total leaks stopped by agent',
                statTodayLabel: 'Blocked Today',
                statTodaySub: 'Incidents in the last 24h',
                statPassesLabel: 'Active Upload Passes',
                statPassesSub: 'Temporary authorized passes',
                statHostsLabel: 'Monitored PCs',
                statHostsSub: 'Connected active workstations',
                statUsersLabel: 'Identified Artists',
                statUsersSub: 'Distinct accounts tracked',
                passesTitle: 'Active Temporary Upload Passes (In-Memory JIT)',
                passesSub: 'Workstations authorized to upload restricted assets within active time-window',
                issueNewPassBtn: '+ Issue New Pass',
                searchPlaceholder: 'Filter by computer, artist, file name or reason...',
                filterAll: 'All',
                filterBlocked: 'Blocked',
                filterPermitted: 'Permitted',
                btnGrantPass: '🎟️ Grant Upload Pass',
                btnExport: '📊 Export CSV',
                btnSimulate: '🧪 Simulate Leak',
                btnClear: '🗑️ Clear Logs',
                colStatus: 'Status',
                colTimestamp: 'Timestamp',
                colHostUser: 'Workstation & User',
                colProcess: 'Process',
                colTargetFile: 'Target File & Path',
                colSize: 'Size',
                colReason: 'Security Reason / Threat',
                colAction: 'Quick Action',
                loadingRecords: 'Loading security incident records...',
                showing: 'Showing',
                to: 'to',
                of: 'of',
                incidentsWord: 'incidents',
                rowsPerPage: 'Rows per page:',
                footerText: 'Enterprise Data Loss Prevention System • Active Real-Time Telegram Interception • In-Memory JIT Authority',
                localEndpoint: 'Local Endpoint:',
                modalTitle: 'Grant Temporary Upload Pass',
                modalSubtitle: 'In-Memory Just-In-Time Exemption Authority',
                modalNoticeHtml: '<strong>Auto-Burning Pass:</strong> Authorized for legitimate asset transfer. In-flight uploads complete uninterrupted even if transmission exceeds the initial time window.',
                labelHost: 'Target Workstation (Hostname)',
                labelHostHint: 'Device Identifier',
                phHost: 'e.g. XAS0001095 or * (All Workstations)',
                presetThisPc: 'This PC',
                presetAllPcs: 'All PCs',
                labelFile: 'Allowed File Name / Wildcard Pattern',
                labelFileHint: 'Exact or Pattern',
                phFile: 'e.g. Character_V2.fbx, *.zip, or * (Any file)',
                presetAnyFile: 'Any File',
                labelUses: 'Upload Allowance',
                optUse1: '1 Upload Only (Single-Use)',
                optUse2: '2 Uploads',
                optUse5: '5 Uploads',
                optUseUnl: 'Unlimited during window',
                labelDuration: 'Window to Start',
                optDur15: '15 Minutes',
                optDur30: '30 Minutes',
                optDur60: '1 Hour',
                optDur120: '2 Hours',
                btnCancel: 'Cancel',
                btnGrantNow: '🎟️ Grant Pass Now',
                badgePermitted: '✅ PERMITTED',
                badgeBlocked: '🛑 BLOCKED',
                passBurned: '✔️ Pass Burned',
                allowOneTime: '🎟️ Allow 1-Time',
                revokeBtn: '🚫 Revoke',
                usesLabel: 'Uses:',
                emptyTitleNone: 'No security violations intercepted yet.',
                emptyTitleMatch: 'No matching incidents found.',
                emptySub: 'Listening on active Telegram file transfers.',
                authorizingWord: 'Authorizing',
                ofWord: 'of',
                onWord: 'on',
                windowWord: 'window',
                confirmRevoke: 'Revoke this upload pass immediately? Workstation will return to strict block.',
                confirmClear: 'Are you sure you want to clear all recorded DLP incident logs?'
            },
            km: {
                headerTitle: 'មជ្ឈមណ្ឌលត្រួតពិនិត្យសុវត្ថិភាពទិន្នន័យ (DLP)',
                versionTag: 'ប្រព័ន្ធសហគ្រាស JIT',
                headerSubtitle: 'ប្រព័ន្ធការពារការលេចធ្លាយឯកសារ 3D និងគ្រប់គ្រងគោលការណ៍កណ្តាល',
                monitorListening: 'កំពុងត្រួតពិនិត្យផ្ទាល់',
                logoutBtn: 'ចាកចេញ',
                lightMode: 'ផ្ទៃភ្លឺ',
                nightMode: 'ផ្ទៃងងឹត',
                statTotalLabel: 'ការទប់ស្កាត់សរុប',
                statTotalSub: 'ចំនួនការផ្ញើឯកសារដែលបានទប់ស្កាត់',
                statTodayLabel: 'ទប់ស្កាត់ថ្ងៃនេះ',
                statTodaySub: 'ករណីក្នុងរយៈពេល ២៤ ម៉ោងចុងក្រោយ',
                statPassesLabel: 'លិខិតអនុញ្ញាតសកម្ម',
                statPassesSub: 'លិខិតអនុញ្ញាតផ្ញើឯកសារបណ្តោះអាសន្ន',
                statHostsLabel: 'កុំព្យូទ័រកំពុងតាមដាន',
                statHostsSub: 'ស្ថានីយ៍ការងារដែលបានភ្ជាប់',
                statUsersLabel: 'អ្នកប្រើប្រាស់បានកំណត់អត្តសញ្ញាណ',
                statUsersSub: 'គណនីបុគ្គលិកដែលបានកត់ត្រា',
                passesTitle: 'លិខិតអនុញ្ញាតផ្ញើឯកសារបណ្តោះអាសន្នដែលកំពុងសកម្ម',
                passesSub: 'កុំព្យូទ័រដែលត្រូវបានអនុញ្ញាតឱ្យផ្ញើឯកសារហាមឃាត់ក្នុងរយៈពេលកំណត់',
                issueNewPassBtn: '+ ចេញលិខិតអនុញ្ញាតថ្មី',
                searchPlaceholder: 'ស្វែងរកតាមឈ្មោះកុំព្យូទ័រ អ្នកប្រើប្រាស់ ឈ្មោះឯកសារ ឬមូលហេតុ...',
                filterAll: 'ទាំងអស់',
                filterBlocked: 'បានទប់ស្កាត់',
                filterPermitted: 'បានអនុញ្ញាត',
                btnGrantPass: '🎟️ ផ្តល់សិទ្ធិផ្ញើឯកសារ',
                btnExport: '📊 ទាញយក CSV',
                btnSimulate: '🧪 សាកល្បងការទប់ស្កាត់',
                btnClear: '🗑️ សម្អាតកំណត់ត្រា',
                colStatus: 'ស្ថានភាព',
                colTimestamp: 'ពេលវេលា',
                colHostUser: 'កុំព្យូទ័រ និងអ្នកប្រើ',
                colProcess: 'កម្មវិធី',
                colTargetFile: 'ឈ្មោះឯកសារ និងទីតាំង',
                colSize: 'ទំហំ',
                colReason: 'មូលហេតុសុវត្ថិភាព',
                colAction: 'សកម្មភាពរហ័ស',
                loadingRecords: 'កំពុងផ្ទុកកំណត់ត្រាសុវត្ថិភាព...',
                showing: 'បង្ហាញ',
                to: 'ដល់',
                of: 'នៃ',
                incidentsWord: 'ករណី',
                rowsPerPage: 'ចំនួនជួរក្នុងមួយទំព័រ៖',
                footerText: 'ប្រព័ន្ធការពារការលេចធ្លាយទិន្នន័យសហគ្រាស • ការទប់ស្កាត់ Telegram ផ្ទាល់ • ការគ្រប់គ្រង JIT',
                localEndpoint: 'អាសយដ្ឋានម៉ាស៊ីនមេ៖',
                modalTitle: 'ផ្តល់លិខិតអនុញ្ញាតផ្ញើឯកសារបណ្តោះអាសន្ន',
                modalSubtitle: 'សិទ្ធិលើកលែងភ្លាមៗក្នុងអង្គចងចាំ (JIT)',
                modalNoticeHtml: '<strong>លិខិតប្រើបានម្តង៖</strong> សម្រាប់ការផ្ញើឯកសារការងារស្របច្បាប់។ ឯកសារដែលកំពុងផ្ញើនឹងបញ្ចប់ដោយជោគជ័យទោះបីជាផុតម៉ោងកំណត់ក៏ដោយ។',
                labelHost: 'កុំព្យូទ័រគោលដៅ (Hostname)',
                labelHostHint: 'លេខសម្គាល់ឧបករណ៍',
                phHost: 'ឧ. XAS0001095 ឬ * (គ្រប់កុំព្យូទ័រ)',
                presetThisPc: 'កុំព្យូទ័រនេះ',
                presetAllPcs: 'គ្រប់កុំព្យូទ័រ',
                labelFile: 'ឈ្មោះឯកសារដែលអនុញ្ញាត / ទម្រង់',
                labelFileHint: 'ឈ្មោះជាក់លាក់ ឬទម្រង់',
                phFile: 'ឧ. Character_V2.fbx, *.zip, ឬ * (គ្រប់ឯកសារ)',
                presetAnyFile: 'គ្រប់ឯកសារ',
                labelUses: 'ចំនួនដងអនុញ្ញាត',
                optUse1: 'ផ្ញើបាន ១ ដងប៉ុណ្ណោះ',
                optUse2: 'ផ្ញើបាន ២ ដង',
                optUse5: 'ផ្ញើបាន ៥ ដង',
                optUseUnl: 'គ្មានដែនកំណត់ក្នុងម៉ោងអនុញ្ញាត',
                labelDuration: 'រយៈពេលសុពលភាព',
                optDur15: '១៥ នាទី',
                optDur30: '៣០ នាទី',
                optDur60: '១ ម៉ោង',
                optDur120: '២ ម៉ោង',
                btnCancel: 'បោះបង់',
                btnGrantNow: '🎟️ ផ្តល់សិទ្ធិឥឡូវនេះ',
                badgePermitted: '✅ បានអនុញ្ញាត',
                badgeBlocked: '🛑 បានទប់ស្កាត់',
                passBurned: '✔️ បានប្រើរួច',
                allowOneTime: '🎟️ អនុញ្ញាត ១ ដង',
                revokeBtn: '🚫 ដកហូត',
                usesLabel: 'នៅសល់៖',
                emptyTitleNone: 'មិនទាន់មានករណីបំពានសុវត្ថិភាពនៅឡើយទេ។',
                emptyTitleMatch: 'រកមិនឃើញករណីដែលត្រូវនឹងការស្វែងរកទេ។',
                emptySub: 'កំពុងត្រួតពិនិត្យការផ្ទេរឯកសារលើ Telegram។',
                authorizingWord: 'កំពុងអនុញ្ញាត',
                ofWord: 'សម្រាប់ឯកសារ',
                onWord: 'នៅលើ',
                windowWord: 'រយៈពេល',
                confirmRevoke: 'តើអ្នកចង់ដកហូតលិខិតអនុញ្ញាតនេះភ្លាមៗមែនទេ? កុំព្យូទ័រនឹងត្រឡប់ទៅការទប់ស្កាត់តឹងរ៉ឹងវិញ។',
                confirmClear: 'តើអ្នកប្រាកដថាចង់សម្អាតកំណត់ត្រាសុវត្ថិភាព DLP ទាំងអស់មែនទេ?'
            }
        };

        function t(key) {
            return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
        }

        function applyLanguage(lang) {
            currentLang = (lang === 'km') ? 'km' : 'en';
            try { localStorage.setItem('dlp_lang', currentLang); } catch(e) {}
            document.documentElement.setAttribute('lang', currentLang);

            document.querySelectorAll('[data-i18n]').forEach(el => {
                const key = el.getAttribute('data-i18n');
                const val = t(key);
                if (key.endsWith('Html')) el.innerHTML = val;
                else el.innerText = val;
            });

            document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
                el.placeholder = t(el.getAttribute('data-i18n-placeholder'));
            });

            const lFlag = document.getElementById('langFlag');
            const lLbl = document.getElementById('langLabel');
            if (currentLang === 'km') {
                if (lFlag) lFlag.innerText = '🇺🇸';
                if (lLbl) lLbl.innerText = 'English';
            } else {
                if (lFlag) lFlag.innerText = '🇰🇭';
                if (lLbl) lLbl.innerText = 'ខ្មែរ';
            }

            const theme = document.documentElement.getAttribute('data-theme') || 'light';
            const tLbl = document.getElementById('themeLabel');
            if (tLbl) tLbl.innerText = (theme === 'light') ? t('nightMode') : t('lightMode');

            updateModalSummary();
            renderExemptions();
            renderIncidents(false);
        }

        function toggleLanguage() {
            applyLanguage(currentLang === 'km' ? 'en' : 'km');
        }

        function changePageSize(size) {
            pageSize = parseInt(size, 10);
            currentPage = 1;
            renderIncidents(false);
        }

        function goToPage(page) {
            currentPage = page;
            renderIncidents(false);
        }

        function renderPaginationButtons(totalPages) {
            const container = document.getElementById('paginationButtons');
            if (!container) return;

            if (totalPages <= 1) {
                container.innerHTML = `<button class="page-btn active" disabled>1</button>`;
                return;
            }

            let html = '';
            html += `<button class="page-btn" onclick="goToPage(1)" ${currentPage === 1 ? 'disabled' : ''} title="First Page">⏮</button>`;
            html += `<button class="page-btn" onclick="goToPage(${currentPage - 1})" ${currentPage === 1 ? 'disabled' : ''} title="Previous Page">◀</button>`;

            let startPage = Math.max(1, currentPage - 2);
            let endPage = Math.min(totalPages, currentPage + 2);

            if (startPage > 1) {
                html += `<button class="page-btn" onclick="goToPage(1)">1</button>`;
                if (startPage > 2) html += `<span class="page-ellipsis">&hellip;</span>`;
            }

            for (let p = startPage; p <= endPage; p++) {
                html += `<button class="page-btn ${p === currentPage ? 'active' : ''}" onclick="goToPage(${p})">${p}</button>`;
            }

            if (endPage < totalPages) {
                if (endPage < totalPages - 1) html += `<span class="page-ellipsis">&hellip;</span>`;
                html += `<button class="page-btn" onclick="goToPage(${totalPages})">${totalPages}</button>`;
            }

            html += `<button class="page-btn" onclick="goToPage(${currentPage + 1})" ${currentPage === totalPages ? 'disabled' : ''} title="Next Page">▶</button>`;
            html += `<button class="page-btn" onclick="goToPage(${totalPages})" ${currentPage === totalPages ? 'disabled' : ''} title="Last Page">⏭</button>`;

            container.innerHTML = html;
        }

        function showToast(message, icon = '🛡️') {
            const container = document.getElementById('toastContainer');
            const toast = document.createElement('div');
            toast.className = 'toast';
            toast.innerHTML = `<span>${icon}</span> <span>${escapeHtml(message)}</span>`;
            container.appendChild(toast);
            setTimeout(() => {
                toast.style.transition = 'opacity 0.3s ease, transform 0.3s ease';
                toast.style.opacity = '0';
                toast.style.transform = 'translateY(10px)';
                setTimeout(() => toast.remove(), 300);
            }, 3200);
        }

        async function fetchDashboardData() {
            try {
                const [incidentsRes, statsRes, exemptionsRes] = await Promise.all([
                    fetch('/api/events'),
                    fetch('/api/stats'),
                    fetch('/api/exemptions')
                ]);

                if (incidentsRes.status === 401 || statsRes.status === 401 || exemptionsRes.status === 401) {
                    window.location.reload();
                    return;
                }

                if (incidentsRes.ok) {
                    const incidents = await incidentsRes.json();
                    const isNewIncident = incidents.length > 0 && incidents[0].id > highestKnownId && highestKnownId !== 0;
                    if (incidents.length > 0) highestKnownId = incidents[0].id;
                    allIncidents = incidents;
                    renderIncidents(isNewIncident);
                }

                if (statsRes.ok) {
                    const stats = await statsRes.json();
                    document.getElementById('stat-total').innerText = stats.total || 0;
                    document.getElementById('stat-today').innerText = stats.today_count || 0;
                    document.getElementById('stat-hosts').innerText = stats.unique_hosts || 0;
                    document.getElementById('stat-users').innerText = stats.unique_users || 0;
                    document.getElementById('stat-passes').innerText = stats.active_passes || 0;
                }

                if (exemptionsRes.ok) {
                    const exData = await exemptionsRes.json();
                    allExemptions = exData.exemptions || [];
                    renderExemptions();
                }

            } catch (err) {
                console.error("Dashboard sync error:", err);
            }
        }

        function renderExemptions() {
            const section = document.getElementById('passesSection');
            const grid = document.getElementById('passesGrid');
            const activeOnly = allExemptions.filter(e => e.status === 'ACTIVE' && e.uses_remaining > 0);

            if (activeOnly.length === 0) {
                section.style.display = 'none';
                return;
            }

            section.style.display = 'block';
            let html = "";
            const now = Date.now() / 1000;

            activeOnly.forEach(p => {
                const secLeft = Math.max(0, Math.floor(p.expires_at - now));
                const minLeft = Math.floor(secLeft / 60);
                const sLeft = secLeft % 60;
                const timeStr = `${minLeft}m ${sLeft}s`;

                html += `
                    <div class="pass-chip">
                        <div class="pass-chip-body">
                            <div class="pass-chip-host" title="${escapeHtml(p.hostname)}">💻 ${escapeHtml(p.hostname)}</div>
                            <div class="pass-chip-file" title="${escapeHtml(p.target_file)}">📦 ${escapeHtml(p.target_file)}</div>
                        </div>
                        <div class="pass-chip-footer">
                            <div class="pass-chip-meta">
                                <span>${t('usesLabel')} <strong>${p.uses_remaining}/${p.allowed_uses}</strong></span>
                                <span class="pass-badge-time">⏱️ ${timeStr}</span>
                            </div>
                            <button onclick="revokePass(${p.id})" class="btn-revoke-pass" title="Revoke this pass immediately">${t('revokeBtn')}</button>
                        </div>
                    </div>
                `;
            });
            grid.innerHTML = html;
        }

        function setFilter(filterType) {
            currentFilter = filterType;
            currentPage = 1;
            document.querySelectorAll('.filter-chip').forEach(el => el.classList.remove('active'));
            if (filterType === 'ALL') document.getElementById('filterAll').classList.add('active');
            if (filterType === 'BLOCKED') document.getElementById('filterBlocked').classList.add('active');
            if (filterType === 'PERMITTED') document.getElementById('filterPermitted').classList.add('active');
            renderIncidents(false);
        }

        function renderIncidents(highlightTop) {
            const tbody = document.getElementById("incidentTableBody");
            const filterText = document.getElementById("searchInput").value.toLowerCase().trim();

            const totalCount = allIncidents.length;
            const blockedCount = allIncidents.filter(i => !(i.action_taken || '').toUpperCase().includes('PERMITTED')).length;
            const permittedCount = allIncidents.filter(i => (i.action_taken || '').toUpperCase().includes('PERMITTED')).length;

            document.getElementById('countAll').innerText = totalCount;
            document.getElementById('countBlocked').innerText = blockedCount;
            document.getElementById('countPermitted').innerText = permittedCount;

            const filtered = allIncidents.filter(item => {
                const isPermitted = (item.action_taken || '').toUpperCase().includes('PERMITTED');
                if (currentFilter === 'BLOCKED' && isPermitted) return false;
                if (currentFilter === 'PERMITTED' && !isPermitted) return false;

                if (!filterText) return true;
                return (
                    (item.hostname && item.hostname.toLowerCase().includes(filterText)) ||
                    (item.username && item.username.toLowerCase().includes(filterText)) ||
                    (item.file_name && item.file_name.toLowerCase().includes(filterText)) ||
                    (item.file_path && item.file_path.toLowerCase().includes(filterText)) ||
                    (item.process && item.process.toLowerCase().includes(filterText)) ||
                    (item.reason && item.reason.toLowerCase().includes(filterText))
                );
            });

            const totalItems = filtered.length;
            const totalPages = Math.ceil(totalItems / pageSize) || 1;
            if (currentPage > totalPages) currentPage = totalPages;
            if (currentPage < 1) currentPage = 1;

            const startIdx = (currentPage - 1) * pageSize;
            const endIdx = Math.min(startIdx + pageSize, totalItems);
            const pageItems = filtered.slice(startIdx, endIdx);

            const rangeStartEl = document.getElementById('pageRangeStart');
            const rangeEndEl = document.getElementById('pageRangeEnd');
            const totalCountEl = document.getElementById('pageTotalCount');
            if (rangeStartEl) rangeStartEl.innerText = totalItems > 0 ? (startIdx + 1) : 0;
            if (rangeEndEl) rangeEndEl.innerText = endIdx;
            if (totalCountEl) totalCountEl.innerText = totalItems;
            renderPaginationButtons(totalPages);

            if (filtered.length === 0) {
                tbody.innerHTML = `
                    <tr>
                        <td colspan="8">
                            <div class="empty-state">
                                <div class="empty-icon">🛡️</div>
                                <h3>${allIncidents.length === 0 ? t('emptyTitleNone') : t('emptyTitleMatch')}</h3>
                                <p style="font-size: 13px; margin-top: 4px;">${t('emptySub')}</p>
                            </div>
                        </td>
                    </tr>
                `;
                return;
            }

            let html = "";
            pageItems.forEach((item, index) => {
                const isFlash = highlightTop && index === 0;
                const isPermitted = (item.action_taken || "").toUpperCase().includes("PERMITTED");
                const badgeHtml = isPermitted 
                    ? `<span class="status-badge status-permitted">${t('badgePermitted')}</span>`
                    : `<span class="status-badge status-blocked">${t('badgeBlocked')}</span>`;

                const actionBtnHtml = isPermitted 
                    ? `<span style="font-size: 11px; font-weight: 700; color: var(--accent-green);">${t('passBurned')}</span>`
                    : `<button onclick="quickAllow('${escapeHtml(item.hostname)}', '${escapeHtml(item.file_name)}')" class="btn-quick-allow" title="Grant 1-time upload pass for this file">${t('allowOneTime')}</button>`;

                // Format Threat / Security Reason with Icon
                let reasonHtml = escapeHtml(item.reason || 'DLP Policy Breach');
                if (reasonHtml.toLowerCase().includes('magic') || reasonHtml.toLowerCase().includes('signature')) {
                    reasonHtml = `<span>🧬 ${reasonHtml}</span>`;
                } else if (reasonHtml.toLowerCase().includes('extension')) {
                    reasonHtml = `<span>⚠️ ${reasonHtml}</span>`;
                }

                html += `
                    <tr class="${isFlash ? 'new-row-flash' : ''}">
                        <td>${badgeHtml}</td>
                        <td style="color: var(--text-secondary); font-family: ui-monospace, monospace; font-size: 12px;">${escapeHtml(item.timestamp)}</td>
                        <td>
                            <div class="host-user-box">
                                <span class="host-title">💻 ${escapeHtml(item.hostname || 'Unknown')}</span>
                                <span class="user-title">👤 ${escapeHtml(item.username || 'Unknown')}</span>
                            </div>
                        </td>
                        <td>
                            <div class="process-pill">
                                <span>${escapeHtml(item.process)}</span>
                                ${item.pid ? `<span class="pid-tag">#${item.pid}</span>` : ''}
                            </div>
                        </td>
                        <td>
                            <div class="file-cell">
                                <span class="file-title ${isPermitted ? 'permitted' : ''}">📦 ${escapeHtml(item.file_name || 'N/A')}</span>
                                <div class="path-row">
                                    <span class="path-text" title="${escapeHtml(item.file_path)}">${escapeHtml(item.file_path)}</span>
                                    <button class="btn-copy-path" onclick="copyToClipboard('${escapeHtml(item.file_path)}')" title="Copy full path">📋</button>
                                </div>
                            </div>
                        </td>
                        <td style="text-align: center;"><span class="size-badge">${escapeHtml(item.file_size_str || 'N/A')}</span></td>
                        <td><div class="reason-tag">${reasonHtml}</div></td>
                        <td style="text-align: center;">${actionBtnHtml}</td>
                    </tr>
                `;
            });
            tbody.innerHTML = html;
        }

        function filterIncidents() {
            currentPage = 1;
            renderIncidents(false);
        }

        function copyToClipboard(text) {
            if (!text) return;
            navigator.clipboard.writeText(text).then(() => {
                showToast("File path copied to clipboard!", "📋");
            }).catch(() => {
                showToast("Failed to copy path.", "❌");
            });
        }

        function escapeHtml(text) {
            if (!text) return "";
            return String(text)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#039;");
        }

        // Modal Controls & Presets
        function openPassModal() {
            document.getElementById('passModal').style.display = 'flex';
            updateModalSummary();
        }

        function closePassModal() {
            document.getElementById('passModal').style.display = 'none';
        }

        function fillHost(val, btn) {
            document.getElementById('passHostname').value = val;
            if (btn && btn.parentElement) {
                btn.parentElement.querySelectorAll('.preset-chip').forEach(c => c.classList.remove('active'));
                btn.classList.add('active');
            }
            updateModalSummary();
        }

        function fillFile(val, btn) {
            document.getElementById('passTargetFile').value = val;
            if (btn && btn.parentElement) {
                btn.parentElement.querySelectorAll('.preset-chip').forEach(c => c.classList.remove('active'));
                btn.classList.add('active');
            }
            updateModalSummary();
        }

        function updateModalSummary() {
            const host = document.getElementById('passHostname').value.trim() || "*";
            const file = document.getElementById('passTargetFile').value.trim() || "*";
            const usesEl = document.getElementById('passAllowedUses');
            const usesText = usesEl.options[usesEl.selectedIndex]?.text || "1 Upload Only";
            const durEl = document.getElementById('passDuration');
            const durText = durEl.options[durEl.selectedIndex]?.text || "15 Minutes";

            const summaryEl = document.getElementById('modalSummaryText');
            if (summaryEl) {
                summaryEl.innerHTML = `${t('authorizingWord')} <strong>${escapeHtml(usesText)}</strong> ${t('ofWord')} <code style="color:var(--accent-green);font-weight:600;">${escapeHtml(file)}</code> ${t('onWord')} <strong>${escapeHtml(host)}</strong> &bull; ${t('windowWord')} ${escapeHtml(durText)}`;
            }
        }

        function quickAllow(hostname, fileName) {
            document.getElementById('passHostname').value = hostname || "*";
            document.getElementById('passTargetFile').value = fileName || "*";
            document.getElementById('passAllowedUses').value = "1";
            document.getElementById('passDuration').value = "15";
            updateModalSummary();
            openPassModal();
        }

        async function submitGrantPass() {
            const host = document.getElementById('passHostname').value.trim() || "*";
            const file = document.getElementById('passTargetFile').value.trim() || "*";
            const uses = parseInt(document.getElementById('passAllowedUses').value, 10);
            const duration = parseFloat(document.getElementById('passDuration').value);

            try {
                const res = await fetch('/api/exemptions/create', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        hostname: host,
                        target_file: file,
                        allowed_uses: uses,
                        duration_minutes: duration,
                        created_by: "Admin SOC"
                    })
                });

                if (res.ok) {
                    closePassModal();
                    showToast(`Temporary Pass Granted for ${host} (${file})`, '🎟️');
                    fetchDashboardData();
                } else {
                    showToast("Error granting upload pass.", "❌");
                }
            } catch (err) {
                showToast("Network error: " + err, "❌");
            }
        }

        async function revokePass(passId) {
            if (!confirm(t('confirmRevoke'))) return;
            try {
                const res = await fetch('/api/exemptions/revoke', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: passId })
                });
                if (res.ok) {
                    showToast(`Pass #${passId} Revoked.`, '🚫');
                    fetchDashboardData();
                }
            } catch (err) {
                showToast("Error revoking pass: " + err, "❌");
            }
        }

        async function triggerTestSimulation() {
            try {
                const testPayload = {
                    hostname: "TEST-WORKSTATION-01",
                    username: "artist.demo",
                    process: "Telegram.exe",
                    pid: Math.floor(Math.random() * 9000) + 1000,
                    file_path: "D:\\3D_Projects\\Characters\\Hero_Dragon_Model.fbx",
                    file_name: "Hero_Dragon_Model.fbx",
                    file_size_bytes: 48500000,
                    reason: "Detected 3D binary signature: Kaydara FBX Binary",
                    action_taken: "kill"
                };

                const res = await fetch('/api/report', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(testPayload)
                });

                if (res.ok) {
                    showToast("Simulated 3D leak intercepted!", "🧪");
                    fetchDashboardData();
                }
            } catch (e) {
                showToast("Failed to simulate leak: " + e, "❌");
            }
        }

        async function clearLogs() {
            if (!confirm(t('confirmClear'))) return;
            try {
                await fetch('/api/clear', { method: 'POST' });
                highestKnownId = 0;
                showToast("All incident logs cleared.", "🗑️");
                fetchDashboardData();
            } catch (e) {
                showToast("Error clearing logs: " + e, "❌");
            }
        }

        function exportCSV() {
            showToast("Generating CSV report...", "📊");
            window.location.href = '/api/export';
        }

        // Theme Management
        function applyTheme(theme) {
            document.documentElement.setAttribute('data-theme', theme);
            try { localStorage.setItem('dlp_theme', theme); } catch(e) {}
            const icon = document.getElementById('themeIcon');
            const label = document.getElementById('themeLabel');
            if (theme === 'light') {
                if (icon) icon.innerText = '🌙';
                if (label) label.innerText = t('nightMode');
            } else {
                if (icon) icon.innerText = '☀️';
                if (label) label.innerText = t('lightMode');
            }
        }

        function toggleTheme() {
            const current = document.documentElement.getAttribute('data-theme') || 'dark';
            const next = current === 'light' ? 'dark' : 'light';
            applyTheme(next);
        }

        (function() {
            let saved = 'light'; // Default to light or saved preference
            try { saved = localStorage.getItem('dlp_theme') || 'light'; } catch(e) {}
            applyTheme(saved);
            let savedLang = 'en';
            try { savedLang = localStorage.getItem('dlp_lang') || 'en'; } catch(e) {}
            applyLanguage(savedLang);
        })();

        async function logoutAdmin() {
            try {
                await fetch('/api/logout', { method: 'POST' });
            } catch (e) {}
            window.location.reload();
        }

        (async function() {
            try {
                const authRes = await fetch('/api/auth/status');
                if (authRes.ok) {
                    const authData = await authRes.json();
                    if (authData.user && authData.user.display_name) {
                        const lbl = document.getElementById('adminUserLabel');
                        if (lbl) lbl.innerText = authData.user.display_name;
                    }
                }
            } catch (e) {}
        })();

        // Start live polling (every 2.5s)
        fetchDashboardData();
        setInterval(fetchDashboardData, 2500);
    </script>
</body>
</html>"""


HTML_LOGIN = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In - DLP Security Operations Center</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Kantumruy+Pro:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-body: #0b1120;
            --bg-card: #151f32;
            --border-color: #24324d;
            --text-main: #f8fafc;
            --text-muted: #8496b0;
            --input-bg: #0f172a;
            --accent-blue: #3b82f6;
            --accent-green: #10b981;
            --accent-red: #f43f5e;
            --accent-red-bg: rgba(244, 63, 94, 0.12);
            --accent-red-border: rgba(244, 63, 94, 0.35);
            --shadow-card: 0 25px 50px -12px rgba(0, 0, 0, 0.55);
        }
        [data-theme="light"] {
            --bg-body: #f1f5f9;
            --bg-card: #ffffff;
            --border-color: #e2e8f0;
            --text-main: #0f172a;
            --text-muted: #64748b;
            --input-bg: #ffffff;
            --accent-blue: #2563eb;
            --accent-green: #059669;
            --accent-red: #e11d48;
            --accent-red-bg: #fff1f2;
            --accent-red-border: #fecdd3;
            --shadow-card: 0 20px 35px -10px rgba(0, 0, 0, 0.08);
        }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Kantumruy Pro", -apple-system, BlinkMacSystemFont, "Segoe UI", "Khmer UI", "Leelawadee UI", Roboto, "Inter", Arial, sans-serif; }
        body {
            background-color: var(--bg-body);
            color: var(--text-main);
            min-height: 100vh;
            display: flex; align-items: center; justify-content: center;
            padding: 24px;
            transition: background-color 0.2s, color 0.2s;
        }
        .login-card {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 20px;
            width: 100%; max-width: 420px;
            padding: 34px 32px;
            box-shadow: var(--shadow-card);
        }
        .brand-row { display: flex; align-items: center; gap: 14px; margin-bottom: 22px; }
        .shield-badge {
            width: 48px; height: 48px; border-radius: 14px;
            background: linear-gradient(135deg, #3b82f6 0%, #1d4ed8 100%);
            display: flex; align-items: center; justify-content: center;
            font-size: 26px; flex-shrink: 0;
            box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
        }
        h1 { font-size: 19px; font-weight: 700; letter-spacing: -0.3px; }
        .subtitle { font-size: 12px; color: var(--text-muted); margin-top: 2px; }
        .auth-mode-pill {
            display: inline-flex; align-items: center; gap: 6px;
            font-size: 11px; font-weight: 700;
            padding: 5px 11px; border-radius: 999px;
            background: rgba(59, 130, 246, 0.12);
            color: var(--accent-blue);
            border: 1px solid rgba(59, 130, 246, 0.3);
            margin-bottom: 20px;
        }
        .form-group { margin-bottom: 16px; }
        label {
            display: block; font-size: 11px; font-weight: 700;
            text-transform: uppercase; letter-spacing: 0.5px;
            color: var(--text-muted); margin-bottom: 7px;
        }
        input {
            width: 100%; background: var(--input-bg);
            border: 1px solid var(--border-color); color: var(--text-main);
            padding: 11px 14px; border-radius: 10px;
            font-size: 14px; outline: none; transition: border-color 0.15s, box-shadow 0.15s;
        }
        input:focus { border-color: var(--accent-blue); box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.18); }
        .btn-login {
            width: 100%; margin-top: 6px;
            background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%);
            color: #ffffff; border: none;
            padding: 12px 16px; border-radius: 10px;
            font-size: 14px; font-weight: 700; cursor: pointer;
            box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
            transition: filter 0.15s, transform 0.1s;
        }
        .btn-login:hover { filter: brightness(1.08); }
        .btn-login:active { transform: scale(0.99); }
        .error-box {
            display: none; margin-bottom: 16px;
            background: var(--accent-red-bg); color: var(--accent-red);
            border: 1px solid var(--accent-red-border);
            padding: 10px 12px; border-radius: 9px;
            font-size: 12px; font-weight: 600;
        }
        .hint-box {
            margin-top: 18px; padding-top: 14px;
            border-top: 1px solid var(--border-color);
            font-size: 11px; color: var(--text-muted); line-height: 1.5;
            text-align: center;
        }
    </style>
</head>
<body>
    <div class="login-card" style="position: relative;">
        <button type="button" onclick="toggleLoginLang()" id="loginLangBtn" style="position: absolute; top: 18px; right: 18px; background: var(--input-bg); color: var(--text-main); border: 1px solid var(--border-color); border-radius: 8px; padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer;">🇰🇭 ខ្មែរ</button>
        <div class="brand-row">
            <div class="shield-badge">🛡️</div>
            <div>
                <h1 id="loginTitle">DLP Security Operations</h1>
                <div class="subtitle" id="loginSubtitle">Central Policy & Incident Authority</div>
            </div>
        </div>

        <div class="auth-mode-pill" id="authModeBadge">__AUTH_MODE_BADGE__</div>

        <div class="error-box" id="errorBox">Invalid username or password.</div>

        <form onsubmit="handleLogin(event)">
            <div class="form-group">
                <label for="username" id="lblUser">Username</label>
                <input type="text" id="username" autocomplete="username" placeholder="Enter admin username" required autofocus>
            </div>
            <div class="form-group">
                <label for="password" id="lblPass">Password</label>
                <input type="password" id="password" autocomplete="current-password" placeholder="Enter password" required>
            </div>
            <button type="submit" class="btn-login" id="loginBtn">🔐 Sign In to Dashboard</button>
        </form>

        <div class="hint-box" id="authHint">__AUTH_HINT__</div>
    </div>

    <script>
        let loginLang = 'en';
        const LOGIN_I18N = {
            en: {
                btnToggle: '🇰🇭 ខ្មែរ',
                title: 'DLP Security Operations',
                subtitle: 'Central Policy & Incident Authority',
                lblUser: 'Username',
                phUser: 'Enter admin username',
                lblPass: 'Password',
                phPass: 'Enter password',
                btnSign: '🔐 Sign In to Dashboard',
                verifying: 'Verifying...',
                errInvalid: 'Invalid username or password.',
                errNet: 'Network error connecting to server.'
            },
            km: {
                btnToggle: '🇺🇸 English',
                title: 'មជ្ឈមណ្ឌលសុវត្ថិភាព DLP',
                subtitle: 'ការគ្រប់គ្រងគោលការណ៍កណ្តាល និងកំណត់ត្រាសុវត្ថិភាព',
                lblUser: 'ឈ្មោះគណនី',
                phUser: 'បញ្ចូលឈ្មោះអ្នកគ្រប់គ្រង',
                lblPass: 'ពាក្យសម្ងាត់',
                phPass: 'បញ្ចូលពាក្យសម្ងាត់',
                btnSign: '🔐 ចូលទៅកាន់ផ្ទាំងគ្រប់គ្រង',
                verifying: 'កំពុងផ្ទៀងផ្ទាត់...',
                errInvalid: 'ឈ្មោះគណនី ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវទេ។',
                errNet: 'បរាជ័យក្នុងការភ្ជាប់ទៅកាន់ម៉ាស៊ីនមេ។'
            }
        };

        function applyLoginLang(lang) {
            loginLang = (lang === 'km') ? 'km' : 'en';
            try { localStorage.setItem('dlp_lang', loginLang); } catch(e) {}
            const tr = LOGIN_I18N[loginLang];
            document.getElementById('loginLangBtn').innerText = tr.btnToggle;
            document.getElementById('loginTitle').innerText = tr.title;
            document.getElementById('loginSubtitle').innerText = tr.subtitle;
            document.getElementById('lblUser').innerText = tr.lblUser;
            document.getElementById('username').placeholder = tr.phUser;
            document.getElementById('lblPass').innerText = tr.lblPass;
            document.getElementById('password').placeholder = tr.phPass;
            document.getElementById('loginBtn').innerText = tr.btnSign;
        }

        function toggleLoginLang() {
            applyLoginLang(loginLang === 'km' ? 'en' : 'km');
        }

        (function() {
            let saved = 'light';
            try { saved = localStorage.getItem('dlp_theme') || 'light'; } catch(e) {}
            document.documentElement.setAttribute('data-theme', saved);
            let savedLang = 'en';
            try { savedLang = localStorage.getItem('dlp_lang') || 'en'; } catch(e) {}
            applyLoginLang(savedLang);
        })();

        async function handleLogin(e) {
            e.preventDefault();
            const tr = LOGIN_I18N[loginLang];
            const btn = document.getElementById('loginBtn');
            const errBox = document.getElementById('errorBox');
            errBox.style.display = 'none';
            btn.disabled = true;
            btn.innerText = tr.verifying;

            const username = document.getElementById('username').value.trim();
            const password = document.getElementById('password').value;

            try {
                const res = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });
                if (res.ok) {
                    window.location.href = '/';
                } else {
                    const data = await res.json().catch(() => ({}));
                    errBox.innerText = data.error || tr.errInvalid;
                    errBox.style.display = 'block';
                }
            } catch (err) {
                errBox.innerText = tr.errNet;
                errBox.style.display = 'block';
            } finally {
                btn.disabled = false;
                btn.innerText = tr.btnSign;
            }
        }
    </script>
</body>
</html>"""


class DLPRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Suppress standard HTTP terminal spam
        return

    def _send_json(self, code: int, payload: dict):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))

    def _require_auth(self):
        sess = get_session(self.headers.get("Cookie", ""))
        if not sess:
            self._send_json(401, {"error": "Authentication required"})
            return None
        return sess

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            sess = get_session(self.headers.get("Cookie", ""))
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            if not sess:
                cfg = load_auth_config()
                mode = cfg.get("auth_mode", "local").lower()
                if mode == "ldap":
                    badge = "🏢 Active Directory / LDAP Auth"
                    hint = "Sign in using your corporate Active Directory domain credentials."
                else:
                    badge = "🔑 Local Auth Mode (LDAP-Ready)"
                    hint = "Sample login: <strong>admin</strong> / <strong>DlpAdmin@2026!</strong> &bull; Configurable in <code>server_config.json</code>"
                page = HTML_LOGIN.replace("__AUTH_MODE_BADGE__", badge).replace("__AUTH_HINT__", hint)
                self.wfile.write(page.encode("utf-8"))
            else:
                self.wfile.write(HTML_DASHBOARD.encode("utf-8"))

        elif path == "/api/auth/status":
            sess = get_session(self.headers.get("Cookie", ""))
            cfg = load_auth_config()
            self._send_json(200, {
                "authenticated": bool(sess),
                "auth_mode": cfg.get("auth_mode", "local"),
                "user": {
                    "username": sess["username"],
                    "display_name": sess["display_name"],
                    "role": sess["role"],
                } if sess else None,
            })

        elif path == "/api/policy":
            # Open to endpoint workstation agents
            query = urllib.parse.parse_qs(parsed.query)
            host = query.get("host", ["*"])[0]
            user = query.get("user", ["*"])[0]
            active = get_active_exemptions(host, user)
            self._send_json(200, {"status": "ok", "host": host, "exemptions": active})

        elif path == "/api/events":
            if not self._require_auth():
                return
            incidents = get_incidents(200)
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps(incidents).encode("utf-8"))

        elif path == "/api/stats":
            if not self._require_auth():
                return
            self._send_json(200, get_stats())

        elif path == "/api/exemptions":
            if not self._require_auth():
                return
            self._send_json(200, {"status": "ok", "exemptions": get_all_exemptions(50)})

        elif path == "/api/export":
            if not self._require_auth():
                return
            incidents = get_incidents(1000)
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow([
                "Incident ID", "Timestamp", "Computer Name", "Artist Username",
                "Application", "Process ID", "File Name", "File Path",
                "File Size (Bytes)", "Violation Reason", "Action Taken"
            ])
            for inc in incidents:
                writer.writerow([
                    inc.get("id"), inc.get("timestamp"), inc.get("hostname"),
                    inc.get("username"), inc.get("process"), inc.get("pid"),
                    inc.get("file_name"), inc.get("file_path"), inc.get("file_size_bytes"),
                    inc.get("reason"), inc.get("action_taken")
                ])

            csv_data = output.getvalue().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="dlp_incident_report.csv"')
            self.end_headers()
            self.wfile.write(csv_data)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/login":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)
                username = (data.get("username") or "").strip()
                password = data.get("password") or ""
                ok, user_info = authenticate_user(username, password)
                if not ok:
                    self._send_json(401, {"error": "Invalid username or password."})
                    return
                token = create_session(user_info)
                print(f"[🔐 ADMIN LOGIN] User '{user_info['username']}' signed in ({user_info['auth_mode']}).")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Set-Cookie", f"dlp_session={token}; HttpOnly; Path=/; Max-Age=28800; SameSite=Lax")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "ok", "user": user_info}).encode("utf-8"))
            except Exception as e:
                self._send_json(400, {"error": str(e)})

        elif path == "/api/logout":
            delete_session(self.headers.get("Cookie", ""))
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Set-Cookie", "dlp_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "logged_out"}).encode("utf-8"))

        elif path == "/api/report":
            # Open to endpoint workstation agents
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)

                # Resolve client LAN IP (supports Nginx X-Forwarded-For / X-Real-IP)
                xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                client_ip = xff or self.headers.get("X-Real-IP", "").strip() or (
                    self.client_address[0] if self.client_address else "Unknown-IP"
                )
                if not data.get("host") and not data.get("hostname"):
                    data["host"] = client_ip
                elif (data.get("host") or "").lower() == "browser":
                    data["host"] = client_ip
                if (data.get("user") or data.get("username") or "").lower() in ("", "browser-user"):
                    data["user"] = f"IP: {client_ip}"

                new_id = insert_incident(data)
                
                host = data.get("host") or data.get("hostname") or "Unknown"
                user = data.get("user") or data.get("username") or "Unknown"
                fname = data.get("file_name") or os.path.basename(data.get("file", ""))
                event = data.get("event") or ""
                
                if event == "EXEMPTION_PASS_CONSUMED":
                    pass_id = data.get("pass_id")
                    consume_exemption(pass_id, host, fname)
                    print(f"[🎟️ PASS CONSUMED] Pass #{pass_id} | Host: {host} | User: {user} | Uploaded: {fname}")
                else:
                    print(f"[🚨 DLP ALERT RECEIVED] ID #{new_id} | Host: {host} | User: {user} | Blocked: {fname}")

                self._send_json(201, {"status": "recorded", "id": new_id})
            except Exception as e:
                self._send_json(400, {"error": str(e)})

        elif path == "/api/exemptions/create":
            sess = self._require_auth()
            if not sess:
                return
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)
                data["created_by"] = sess["username"]
                created = create_exemption(data)
                print(f"[🎟️ UPLOAD PASS ISSUED] Pass #{created['id']} by {sess['username']} | Host: {created['hostname']} | File: {created['target_file']} | Uses: {created['allowed_uses']} | Window: {created['duration_minutes']}m")
                self._send_json(201, {"status": "created", "exemption": created})
            except Exception as e:
                self._send_json(400, {"error": str(e)})

        elif path == "/api/exemptions/revoke":
            sess = self._require_auth()
            if not sess:
                return
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)
                pass_id = int(data.get("id", 0))
                revoke_exemption(pass_id)
                print(f"[🚫 UPLOAD PASS REVOKED] Pass #{pass_id} revoked by {sess['username']}.")
                self._send_json(200, {"status": "revoked"})
            except Exception as e:
                self._send_json(400, {"error": str(e)})

        elif path == "/api/clear":
            if not self._require_auth():
                return
            clear_db()
            self._send_json(200, {"status": "cleared"})

        else:
            self.send_response(404)
            self.end_headers()


def run_server():
    init_db()
    auth_cfg = load_auth_config()
    local_ip = get_local_ip()

    server_address = ("0.0.0.0", PORT)
    httpd = ThreadingHTTPServer(server_address, DLPRequestHandler)

    print("=" * 68)
    print("  🛡️  DLP INCIDENT MANAGEMENT CENTER (LOCAL TEST & AUDIT SERVER)")
    print("=" * 68)
    print(f"  [+] Local Dashboard:       http://localhost:{PORT}")
    print(f"  [+] Localhost Loopback:    http://127.0.0.1:{PORT}")
    print(f"  [+] Office LAN Network IP: http://{local_ip}:{PORT}")
    print(f"  [+] SQLite Database:       {DB_FILE}")
    print(f"  [+] Auth Mode:             {auth_cfg.get('auth_mode', 'local').upper()} (Config: {os.path.basename(AUTH_CONFIG_FILE)})")
    print("=" * 68)
    print("  Ready! Open http://127.0.0.1:5000 in your browser.")
    print("  To stop the server at any time, press Ctrl+C.")
    print("=" * 68 + "\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down DLP Dashboard Server. Clean exit.")
        httpd.server_close()


if __name__ == "__main__":
    run_server()
