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
import json
import time
import socket
import sqlite3
import datetime
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import csv
import io

PORT = 5000
DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dlp_incidents.db")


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
        if h == "*" or h == host_lower or (host_lower and host_lower in h):
            if u == "*" or u == user_lower or not user_lower:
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
    <style>
        :root {
            /* Night (Dark) Theme - Default */
            --bg-primary: #0f172a;
            --bg-card: #1e293b;
            --bg-card-hover: #334155;
            --border-color: #334155;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --thead-bg: rgba(15, 23, 42, 0.75);
            --accent-red: #ef4444;
            --accent-red-bg: rgba(239, 68, 68, 0.15);
            --accent-green: #10b981;
            --accent-green-bg: rgba(16, 185, 129, 0.15);
            --accent-blue: #3b82f6;
            --accent-amber: #f59e0b;
            --accent-amber-bg: rgba(245, 158, 11, 0.15);
            --code-pill-bg: #0f172a;
            --code-pill-color: #38bdf8;
            --input-bg: #1e293b;
            --table-hover: rgba(51, 65, 85, 0.4);
            --badge-gray-bg: #334155;
            --badge-gray-text: #cbd5e1;
            --file-color: #f43f5e;
        }

        [data-theme="light"] {
            /* Day (Light) Theme - Crisp & Clean */
            --bg-primary: #f8fafc;
            --bg-card: #ffffff;
            --bg-card-hover: #f1f5f9;
            --border-color: #e2e8f0;
            --text-main: #0f172a;
            --text-muted: #64748b;
            --thead-bg: #f1f5f9;
            --accent-red: #e11d48;
            --accent-red-bg: rgba(225, 29, 72, 0.1);
            --accent-green: #059669;
            --accent-green-bg: rgba(5, 150, 105, 0.1);
            --accent-blue: #2563eb;
            --accent-amber: #d97706;
            --accent-amber-bg: rgba(217, 119, 6, 0.1);
            --code-pill-bg: #f1f5f9;
            --code-pill-color: #0284c7;
            --input-bg: #ffffff;
            --table-hover: #f8fafc;
            --badge-gray-bg: #e2e8f0;
            --badge-gray-text: #475569;
            --file-color: #e11d48;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
        body { background-color: var(--bg-primary); color: var(--text-main); padding: 24px; min-height: 100vh; transition: background-color 0.2s ease, color 0.2s ease; }
        
        .container { max-width: 1440px; margin: 0 auto; }
        
        /* Header */
        header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; padding-bottom: 16px; border-bottom: 1px solid var(--border-color); }
        .logo-group { display: flex; align-items: center; gap: 14px; }
        .shield-icon { font-size: 32px; }
        h1 { font-size: 24px; font-weight: 700; letter-spacing: -0.5px; }
        .subtitle { font-size: 13px; color: var(--text-muted); margin-top: 2px; }
        
        .header-actions { display: flex; align-items: center; gap: 12px; }
        .theme-toggle-btn {
            background: var(--bg-card);
            color: var(--text-main);
            border: 1px solid var(--border-color);
            padding: 8px 14px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            gap: 7px;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        .theme-toggle-btn:hover { background: var(--bg-card-hover); border-color: var(--accent-blue); }
        .status-pill { display: flex; align-items: center; gap: 8px; background: var(--accent-green-bg); color: var(--accent-green); padding: 6px 14px; border-radius: 999px; font-size: 12px; font-weight: 600; border: 1px solid rgba(16, 185, 129, 0.3); }
        .pulse-dot { width: 8px; height: 8px; background: var(--accent-green); border-radius: 50%; box-shadow: 0 0 8px var(--accent-green); animation: pulse 1.8s infinite; }
        @keyframes pulse { 0% { opacity: 0.4; } 50% { opacity: 1; } 100% { opacity: 0.4; } }

        /* Stats Cards */
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 24px; }
        .stat-card { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 12px; padding: 18px 20px; transition: transform 0.2s, border-color 0.2s, background-color 0.2s; box-shadow: 0 2px 4px rgba(0,0,0,0.04); }
        .stat-card:hover { transform: translateY(-2px); border-color: var(--accent-blue); }
        .stat-label { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-muted); margin-bottom: 6px; }
        .stat-value { font-size: 30px; font-weight: 700; color: var(--text-main); }
        .stat-value.red { color: var(--accent-red); }
        .stat-value.blue { color: var(--accent-blue); }
        .stat-value.green { color: var(--accent-green); }
        .stat-value.amber { color: var(--accent-amber); }

        /* Toolbar */
        .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 16px; flex-wrap: wrap; }
        .search-box { flex: 1; min-width: 260px; max-width: 450px; position: relative; }
        .search-input { width: 100%; background: var(--input-bg); border: 1px solid var(--border-color); color: var(--text-main); padding: 10px 16px 10px 38px; border-radius: 8px; font-size: 14px; outline: none; transition: border-color 0.2s, background-color 0.2s; }
        .search-input:focus { border-color: var(--accent-blue); }
        .search-icon { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); font-size: 14px; color: var(--text-muted); }

        .btn-group { display: flex; gap: 10px; flex-wrap: wrap; }
        button { cursor: pointer; border: none; font-size: 13px; font-weight: 600; border-radius: 8px; padding: 10px 16px; display: inline-flex; align-items: center; gap: 8px; transition: all 0.2s; }
        .btn-primary { background: var(--accent-blue); color: white; }
        .btn-primary:hover { background: #2563eb; }
        .btn-success { background: var(--accent-green); color: white; }
        .btn-success:hover { background: #059669; }
        .btn-secondary { background: var(--bg-card); color: var(--text-main); border: 1px solid var(--border-color); }
        .btn-secondary:hover { background: var(--bg-card-hover); }
        .btn-danger { background: var(--accent-red-bg); color: var(--accent-red); border: 1px solid rgba(239, 68, 68, 0.3); }
        .btn-danger:hover { background: var(--accent-red); color: white; }

        /* Active Passes Card Section */
        .passes-card { background: var(--bg-card); border: 1px solid var(--accent-green); border-radius: 12px; padding: 16px 20px; margin-bottom: 24px; box-shadow: 0 4px 12px rgba(16, 185, 129, 0.08); }
        .passes-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
        .passes-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px; }
        .pass-item { background: var(--bg-primary); border: 1px solid var(--border-color); border-radius: 8px; padding: 12px 14px; display: flex; justify-content: space-between; align-items: center; }
        .pass-details { display: flex; flex-direction: column; gap: 2px; }
        .pass-target { font-weight: 600; font-size: 13px; color: var(--accent-green); }
        .pass-meta { font-size: 11px; color: var(--text-muted); }

        /* Table */
        .table-card { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 12px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.04); }
        table { width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }
        thead { background: var(--thead-bg); border-bottom: 1px solid var(--border-color); }
        th { padding: 14px 16px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; font-size: 11px; letter-spacing: 0.5px; }
        td { padding: 14px 16px; border-bottom: 1px solid var(--border-color); vertical-align: middle; }
        tr:last-child td { border-bottom: none; }
        tbody tr { transition: background 0.15s; }
        tbody tr:hover { background: var(--table-hover); }
        .new-row-flash { animation: flashRed 1.8s ease-out; }
        @keyframes flashRed { 0% { background: rgba(239, 68, 68, 0.35); } 100% { background: transparent; } }

        /* Badges & Elements */
        .badge { display: inline-block; padding: 4px 10px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; }
        .badge-red { background: var(--accent-red-bg); color: var(--accent-red); border: 1px solid rgba(239, 68, 68, 0.4); }
        .badge-green { background: var(--accent-green-bg); color: var(--accent-green); border: 1px solid rgba(16, 185, 129, 0.4); }
        .badge-amber { background: var(--accent-amber-bg); color: var(--accent-amber); border: 1px solid rgba(245, 158, 11, 0.4); }
        .badge-gray { background: var(--badge-gray-bg); color: var(--badge-gray-text); border: 1px solid var(--border-color); }
        .code-pill { background: var(--code-pill-bg); color: var(--code-pill-color); border: 1px solid var(--border-color); padding: 3px 7px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
        .host-user { display: flex; flex-direction: column; }
        .host-name { font-weight: 600; color: var(--text-main); }
        .user-name { font-size: 11px; color: var(--text-muted); }
        .file-info { display: flex; flex-direction: column; }
        .file-name { font-weight: 600; color: var(--file-color); display: flex; align-items: center; gap: 6px; }
        .file-path { font-size: 11px; color: var(--text-muted); max-width: 380px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

        .btn-mini-allow {
            background: var(--accent-green-bg);
            color: var(--accent-green);
            border: 1px solid rgba(16, 185, 129, 0.3);
            padding: 4px 8px;
            font-size: 11px;
            border-radius: 6px;
            cursor: pointer;
            font-weight: 600;
            margin-left: 6px;
            transition: all 0.2s;
        }
        .btn-mini-allow:hover { background: var(--accent-green); color: white; }

        .empty-state { text-align: center; padding: 60px 20px; color: var(--text-muted); }
        .empty-icon { font-size: 42px; margin-bottom: 12px; opacity: 0.6; }

        /* Modal Styles */
        .modal-overlay {
            display: none;
            position: fixed;
            top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0, 0, 0, 0.7);
            z-index: 1000;
            justify-content: center;
            align-items: center;
        }
        .modal-content {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 14px;
            width: 90%; max-width: 520px;
            padding: 24px;
            box-shadow: 0 12px 36px rgba(0,0,0,0.5);
            animation: modalPop 0.2s ease-out;
        }
        @keyframes modalPop { 0% { transform: scale(0.95); opacity: 0; } 100% { transform: scale(1); opacity: 1; } }
        .modal-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
        .modal-title { font-size: 18px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
        .modal-close { cursor: pointer; font-size: 22px; color: var(--text-muted); line-height: 1; }
        .modal-close:hover { color: var(--accent-red); }
        .form-group { margin-bottom: 14px; }
        .form-label { display: block; font-size: 12px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.5px; }
        .form-input { width: 100%; background: var(--input-bg); border: 1px solid var(--border-color); color: var(--text-main); padding: 10px 14px; border-radius: 8px; font-size: 14px; outline: none; }
        .form-input:focus { border-color: var(--accent-blue); }
        .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
        .modal-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }

        footer { margin-top: 24px; text-align: center; font-size: 12px; color: var(--text-muted); }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="logo-group">
                <span class="shield-icon">🛡️</span>
                <div>
                    <h1>DLP Incident & Security Operations Center</h1>
                    <div class="subtitle">Real-Time 3D Asset Leak Protection & Central Policy Authority</div>
                </div>
            </div>
            <div class="header-actions">
                <button class="theme-toggle-btn" id="themeToggleBtn" onclick="toggleTheme()" title="Switch Day/Night Mode">
                    <span id="themeIcon">☀️</span>
                    <span id="themeLabel">Day Mode</span>
                </button>
                <div class="status-pill">
                    <span class="pulse-dot"></span>
                    <span>MONITOR LISTENING</span>
                </div>
            </div>
        </header>

        <!-- Stats Overview -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-label">Total Violations Intercepted</div>
                <div class="stat-value red" id="stat-total">0</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Blocked Today</div>
                <div class="stat-value amber" id="stat-today">0</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Active Upload Passes</div>
                <div class="stat-value green" id="stat-passes">0</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Monitored Workstations</div>
                <div class="stat-value blue" id="stat-hosts">0</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Identified Artists</div>
                <div class="stat-value green" id="stat-users">0</div>
            </div>
        </div>

        <!-- Active Passes Section (Appears dynamically when passes are active) -->
        <div id="passesSection" class="passes-card" style="display: none;">
            <div class="passes-header">
                <div style="display: flex; align-items: center; gap: 10px;">
                    <span style="font-size: 20px;">🎟️</span>
                    <div>
                        <strong style="font-size: 14px; color: var(--accent-green);">Active Temporary Upload Passes</strong>
                        <div style="font-size: 11px; color: var(--text-muted);">Workstations authorized for temporary upload exemptions</div>
                    </div>
                </div>
                <button onclick="openPassModal()" class="btn-success" style="padding: 6px 12px; font-size: 12px;">+ Grant Another Pass</button>
            </div>
            <div id="passesGrid" class="passes-grid">
                <!-- Dynamically populated pass cards -->
            </div>
        </div>

        <!-- Controls Toolbar -->
        <div class="toolbar">
            <div class="search-box">
                <span class="search-icon">🔍</span>
                <input type="text" id="searchInput" class="search-input" placeholder="Filter by computer, artist, file name or reason..." oninput="filterIncidents()">
            </div>
            <div class="btn-group">
                <button class="btn-success" onclick="openPassModal()">🎟️ Grant Upload Pass</button>
                <button class="btn-primary" onclick="exportCSV()">📊 Export CSV</button>
                <button class="btn-secondary" onclick="triggerTestSimulation()">🧪 Simulate Leak</button>
                <button class="btn-danger" onclick="clearLogs()">🗑️ Clear Logs</button>
            </div>
        </div>

        <!-- Incident Feed Table -->
        <div class="table-card">
            <table>
                <thead>
                    <tr>
                        <th style="width: 140px;">Action Taken</th>
                        <th style="width: 170px;">Timestamp</th>
                        <th style="width: 220px;">Workstation & User</th>
                        <th style="width: 150px;">Process</th>
                        <th>Target File</th>
                        <th style="width: 110px;">File Size</th>
                        <th>Security Reason</th>
                    </tr>
                </thead>
                <tbody id="incidentTableBody">
                    <tr>
                        <td colspan="7">
                            <div class="empty-state">
                                <div class="empty-icon">🛡️</div>
                                <h3>Loading security incident records...</h3>
                            </div>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>

        <footer>
            Enterprise Data Loss Prevention System &bull; Active Real-Time Protection &bull; Zero External Dependencies
        </footer>
    </div>

    <!-- Grant Temporary Pass Modal -->
    <div id="passModal" class="modal-overlay">
        <div class="modal-content">
            <div class="modal-header">
                <div class="modal-title">🎟️ Grant Temporary Upload Pass</div>
                <div class="modal-close" onclick="closePassModal()">&times;</div>
            </div>
            <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 16px;">
                Permits an artist to legitimately upload a restricted 3D asset or archive. The pass is enforced centrally and automatically burns/expires upon use.
            </p>
            <div class="form-group">
                <label class="form-label">Workstation Computer Name</label>
                <input type="text" id="passHostname" class="form-input" placeholder="e.g. XAS0001095 or * (All Workstations)">
            </div>
            <div class="form-group">
                <label class="form-label">Allowed File Name / Pattern</label>
                <input type="text" id="passTargetFile" class="form-input" placeholder="e.g. Hero_Dragon.fbx, *.zip, or * (Any file)">
            </div>
            <div class="form-row">
                <div class="form-group">
                    <label class="form-label">Upload Allowance</label>
                    <select id="passAllowedUses" class="form-input">
                        <option value="1">1 Upload Only (Single-Use)</option>
                        <option value="2">2 Uploads</option>
                        <option value="5">5 Uploads</option>
                        <option value="999">Unlimited during window</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">Time Window Duration</label>
                    <select id="passDuration" class="form-input">
                        <option value="15">15 Minutes</option>
                        <option value="30">30 Minutes</option>
                        <option value="60">1 Hour</option>
                        <option value="120">2 Hours</option>
                    </select>
                </div>
            </div>
            <div class="modal-footer">
                <button class="btn-secondary" onclick="closePassModal()">Cancel</button>
                <button class="btn-success" onclick="submitGrantPass()">Grant Pass Now</button>
            </div>
        </div>
    </div>

    <script>
        let allIncidents = [];
        let allExemptions = [];
        let highestKnownId = 0;

        async function fetchDashboardData() {
            try {
                // Parallel fetch incidents, stats, and active passes
                const [incidentsRes, statsRes, exemptionsRes] = await Promise.all([
                    fetch('/api/events'),
                    fetch('/api/stats'),
                    fetch('/api/exemptions')
                ]);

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
                    <div class="pass-item">
                        <div class="pass-details">
                            <span class="pass-target">💻 ${escapeHtml(p.hostname)} &bull; ${escapeHtml(p.target_file)}</span>
                            <span class="pass-meta">Uses: <strong>${p.uses_remaining}/${p.allowed_uses}</strong> &bull; Time Left: <strong>${timeStr}</strong></span>
                        </div>
                        <button onclick="revokePass(${p.id})" class="btn-danger" style="padding: 4px 8px; font-size: 11px;">Revoke</button>
                    </div>
                `;
            });
            grid.innerHTML = html;
        }

        function renderIncidents(highlightTop) {
            const tbody = document.getElementById("incidentTableBody");
            const filterText = document.getElementById("searchInput").value.toLowerCase().trim();

            const filtered = allIncidents.filter(item => {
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

            if (filtered.length === 0) {
                tbody.innerHTML = `
                    <tr>
                        <td colspan="7">
                            <div class="empty-state">
                                <div class="empty-icon">🛡️</div>
                                <h3>${allIncidents.length === 0 ? "No security violations recorded yet." : "No matching incidents found."}</h3>
                                <p style="font-size: 13px; margin-top: 4px;">Ready and listening for endpoint reports.</p>
                            </div>
                        </td>
                    </tr>
                `;
                return;
            }

            let html = "";
            filtered.forEach((item, index) => {
                const isFlash = highlightTop && index === 0;
                const isPermitted = (item.action_taken || "").toUpperCase().includes("PERMITTED");
                const badgeHtml = isPermitted 
                    ? `<span class="badge badge-green">PERMITTED</span>`
                    : `<span class="badge badge-red">BLOCKED</span>`;

                const allowBtn = isPermitted 
                    ? '' 
                    : `<button onclick="quickAllow('${escapeHtml(item.hostname)}', '${escapeHtml(item.file_name)}')" class="btn-mini-allow" title="Grant 1-time upload pass for this file">Allow 1-Time</button>`;

                html += `
                    <tr class="${isFlash ? 'new-row-flash' : ''}">
                        <td>
                            <div style="display: flex; align-items: center;">
                                ${badgeHtml}
                                ${allowBtn}
                            </div>
                        </td>
                        <td style="color: var(--text-main); font-family: ui-monospace, monospace;">${escapeHtml(item.timestamp)}</td>
                        <td>
                            <div class="host-user">
                                <span class="host-name">💻 ${escapeHtml(item.hostname || 'Unknown')}</span>
                                <span class="user-name">👤 ${escapeHtml(item.username || 'Unknown')}</span>
                            </div>
                        </td>
                        <td>
                            <span class="code-pill">${escapeHtml(item.process)}</span>
                            ${item.pid ? `<span style="font-size: 11px; color: var(--text-muted); margin-left: 4px;">#${item.pid}</span>` : ''}
                        </td>
                        <td>
                            <div class="file-info">
                                <span class="file-name" style="${isPermitted ? 'color: var(--accent-green);' : ''}">📦 ${escapeHtml(item.file_name || 'N/A')}</span>
                                <span class="file-path" title="${escapeHtml(item.file_path)}">${escapeHtml(item.file_path)}</span>
                            </div>
                        </td>
                        <td><span class="badge badge-gray">${escapeHtml(item.file_size_str || 'N/A')}</span></td>
                        <td style="color: var(--text-muted); font-size: 12px;">${escapeHtml(item.reason || 'DLP Policy Breach')}</td>
                    </tr>
                `;
            });
            tbody.innerHTML = html;
        }

        function filterIncidents() {
            renderIncidents(false);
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

        // Modal Controls
        function openPassModal() {
            document.getElementById('passModal').style.display = 'flex';
        }

        function closePassModal() {
            document.getElementById('passModal').style.display = 'none';
        }

        function quickAllow(hostname, fileName) {
            document.getElementById('passHostname').value = hostname || "*";
            document.getElementById('passTargetFile').value = fileName || "*";
            document.getElementById('passAllowedUses').value = "1";
            document.getElementById('passDuration').value = "15";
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
                        created_by: "Admin Dashboard"
                    })
                });

                if (res.ok) {
                    closePassModal();
                    fetchDashboardData();
                } else {
                    alert("Error granting upload pass.");
                }
            } catch (err) {
                alert("Network error: " + err);
            }
        }

        async function revokePass(passId) {
            if (!confirm("Revoke this upload pass immediately? Workstation will return to strict block.")) return;
            try {
                await fetch('/api/exemptions/revoke', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: passId })
                });
                fetchDashboardData();
            } catch (err) {
                alert("Error revoking pass: " + err);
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
                    fetchDashboardData();
                }
            } catch (e) {
                alert("Failed to send test simulation: " + e);
            }
        }

        async function clearLogs() {
            if (!confirm("Are you sure you want to clear all recorded DLP incident logs?")) return;
            try {
                await fetch('/api/clear', { method: 'POST' });
                highestKnownId = 0;
                fetchDashboardData();
            } catch (e) {
                alert("Error clearing logs: " + e);
            }
        }

        function exportCSV() {
            window.location.href = '/api/export';
        }

        // Day / Night Theme Management
        function applyTheme(theme) {
            document.documentElement.setAttribute('data-theme', theme);
            try { localStorage.setItem('dlp_theme', theme); } catch(e) {}
            const icon = document.getElementById('themeIcon');
            const label = document.getElementById('themeLabel');
            if (theme === 'light') {
                if (icon) icon.innerText = '🌙';
                if (label) label.innerText = 'Night Mode';
            } else {
                if (icon) icon.innerText = '☀️';
                if (label) label.innerText = 'Day Mode';
            }
        }

        function toggleTheme() {
            const current = document.documentElement.getAttribute('data-theme') || 'dark';
            const next = current === 'light' ? 'dark' : 'light';
            applyTheme(next);
        }

        (function() {
            let saved = 'dark';
            try { saved = localStorage.getItem('dlp_theme') || 'dark'; } catch(e) {}
            applyTheme(saved);
        })();

        // Start live polling (every 2.5s)
        fetchDashboardData();
        setInterval(fetchDashboardData, 2500);
    </script>
</body>
</html>
"""


class DLPRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Suppress standard HTTP terminal spam
        return

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_DASHBOARD.encode("utf-8"))

        elif path == "/api/events":
            incidents = get_incidents(200)
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps(incidents).encode("utf-8"))

        elif path == "/api/stats":
            stats = get_stats()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps(stats).encode("utf-8"))

        elif path == "/api/policy":
            query = urllib.parse.parse_qs(parsed.query)
            host = query.get("host", ["*"])[0]
            user = query.get("user", ["*"])[0]
            active = get_active_exemptions(host, user)
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok", "host": host, "exemptions": active}).encode("utf-8"))

        elif path == "/api/exemptions":
            exemptions = get_all_exemptions(50)
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok", "exemptions": exemptions}).encode("utf-8"))

        elif path == "/api/export":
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

        if path == "/api/report":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)
                new_id = insert_incident(data)
                
                host = data.get("host") or data.get("hostname") or "Unknown"
                user = data.get("user") or data.get("username") or "Unknown"
                fname = data.get("file_name") or os.path.basename(data.get("file", ""))
                event = data.get("event") or ""
                
                # Check if this was a consumed pass
                if event == "EXEMPTION_PASS_CONSUMED":
                    pass_id = data.get("pass_id")
                    consume_exemption(pass_id, host, fname)
                    print(f"[🎟️ PASS CONSUMED] Pass #{pass_id} | Host: {host} | User: {user} | Uploaded: {fname}")
                else:
                    print(f"[🚨 DLP ALERT RECEIVED] ID #{new_id} | Host: {host} | User: {user} | Blocked: {fname}")

                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "recorded", "id": new_id}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))

        elif path == "/api/exemptions/create":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)
                created = create_exemption(data)
                print(f"[🎟️ UPLOAD PASS ISSUED] Pass #{created['id']} | Host: {created['hostname']} | File: {created['target_file']} | Uses: {created['allowed_uses']} | Window: {created['duration_minutes']}m")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "created", "exemption": created}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))

        elif path == "/api/exemptions/revoke":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)
                pass_id = int(data.get("id", 0))
                revoke_exemption(pass_id)
                print(f"[🚫 UPLOAD PASS REVOKED] Pass #{pass_id} revoked by Admin.")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "revoked"}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))

        elif path == "/api/clear":
            clear_db()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "cleared"}).encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()


def run_server():
    init_db()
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
