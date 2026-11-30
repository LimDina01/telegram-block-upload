"""
Telegram 3D File Upload DLP Watchdog Service
--------------------------------------------
Monitors Telegram (and other specified messaging/browser processes) in real-time.
If an unauthorized process attempts to read or upload sensitive 3D assets
(.fbx, .obj, .blend, .max, .ztl, etc.) or archive files, this watchdog:
  1. Immediately terminates the offending process (kill).
  2. Prevents the data transfer from finishing.
  3. Logs the security violation with timestamp, user, hash, and file path.
  4. Optionally sends an alert popup to the employee and sends a webhook to SecOps.
"""

import os
import sys
import glob
import time
import json
import shutil
import socket
import logging
import hashlib
import threading
import ctypes
import subprocess
import urllib.request
from typing import Dict, Any, List, Optional, Set
import psutil

try:
    from etw_monitor import ETWFileMonitor
except ImportError:
    ETWFileMonitor = None

# Windows API constants
MB_OK = 0x00000000
MB_ICONSTOP = 0x00000010
MB_SYSTEMMODAL = 0x00001000
MB_SERVICE_NOTIFICATION = 0x00200000

# Windows Shell & OS runtime extensions ignored unless containing a disguised 3D/archive magic header
SAFE_SYSTEM_EXTENSIONS = {
    ".ini", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".ldb",
    ".log", ".tmp", ".dll", ".exe", ".sys", ".mui", ".pak", ".bin",
    ".dat", ".etl", ".evtx", ".lnk", ".url", ".json", ".xml", ".yaml",
    ".yml", ".cfg", ".conf", ".lock", ".ttf", ".otf", ".woff", ".woff2",
    ".ico", ".cur", ".svg", ".css", ".js", ".html", ".htm", ".cat",
    ".manifest", ".winmd", ".pri", ".xbf", ".resources", ".resx", ".pyc",
    ".cache", ".idx", ".vdf", ".pma", ".crx", ".asar", ".crc",
}

# Embedded Default Configuration (Used if no external config.json is present)
DEFAULT_CONFIG = {
    "mode": "whitelist",
    "target_processes": ["Telegram.exe", "TelegramInternal.exe"],
    "allowed_extensions": [
        ".png", ".jpg", ".jpeg", ".gif", ".webp",
        ".pdf", ".txt", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".csv"
    ],
    "blocked_extensions": [
        ".fbx", ".obj", ".blend", ".max", ".mb", ".ma", ".c4d",
        ".ztl", ".zpr", ".step", ".stp", ".iges", ".igs", ".3ds", ".3dm",
        ".stl", ".glb", ".gltf", ".dae", ".ply", ".abc", ".usd",
        ".zip", ".rar", ".7z", ".tar", ".gz"
    ],
    "magic_signatures": [
        {"name": "Rhino 3D Model", "hex_prefix": "3344204D6F64656C"},
        {"name": "Blender 3D Project", "hex_prefix": "424C454E444552"},
        {"name": "Kaydara FBX Binary", "hex_prefix": "4B617964617261204642582042696E617279"},
        {"name": "glTF Binary 3D", "hex_prefix": "676C5446"},
        {"name": "Windows Executable (EXE/DLL)", "hex_prefix": "4D5A"},
        {"name": "ZIP Archive", "hex_prefix": "504B0304"},
        {"name": "7-Zip Archive", "hex_prefix": "377ABCAF271C"},
        {"name": "RAR Archive", "hex_prefix": "526172211A07"}
    ],
    "sensitive_directories": [],
    "action": "kill",
    "show_user_popup": True,
    "auto_relaunch": True,
    "relaunch_delay_seconds": 1.5,
    "poll_interval_ms": 50,
    "log_file": "dlp_violations.log",
    "webhook_url": "http://172.16.230.41:5000/api/report"
}

# Locate directory (works both in Python script and compiled PyInstaller .exe)
if getattr(sys, 'frozen', False):
    SCRIPT_DIR = os.path.dirname(sys.executable)
else:
    SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

CONFIG_PATH = os.path.join(SCRIPT_DIR, "config.json")


def load_config() -> Dict[str, Any]:
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return DEFAULT_CONFIG.copy()


def setup_logger(log_file_path: str) -> logging.Logger:
    logger = logging.getLogger("DLP_Watchdog")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter(
        '{"timestamp": "%(asctime)s", "level": "%(levelname)s", %(message)s}'
    )

    # File handler (full path or relative to script dir)
    if not os.path.isabs(log_file_path):
        log_file_path = os.path.join(SCRIPT_DIR, log_file_path)

    fh = logging.FileHandler(log_file_path, encoding="utf-8")
    fh.setFormatter(formatter)
    logger.addHandler(fh)

    # Console handler
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s: %(message)s"))
    logger.addHandler(ch)

    return logger


def show_alert_popup(title: str, message: str) -> None:
    """Displays a modal alert box on the active Windows desktop."""
    def _popup():
        try:
            flags = MB_OK | MB_ICONSTOP | MB_SYSTEMMODAL | MB_SERVICE_NOTIFICATION
            ctypes.windll.user32.MessageBoxW(0, message, title, flags)
        except Exception as e:
            print(f"[ERROR] Failed to show Windows popup: {e}", file=sys.stderr)

    thread = threading.Thread(target=_popup, daemon=True)
    thread.start()


def get_file_header_hex(file_path: str, byte_count: int = 32) -> Optional[str]:
    """Reads the first N bytes of a file to inspect magic signatures."""
    try:
        with open(file_path, "rb") as f:
            data = f.read(byte_count)
            return data.hex().upper()
    except Exception:
        return None


def calculate_partial_sha256(file_path: str, max_bytes: int = 1024 * 1024) -> str:
    """Calculates SHA-256 for auditing purposes (up to 1MB)."""
    hasher = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(max_bytes)
            hasher.update(chunk)
        return hasher.hexdigest()
    except Exception:
        return "UNKNOWN_ACCESS_LOCKED"


def check_magic_signature(file_path: str, magic_signatures: List[Dict[str, str]]) -> Optional[str]:
    """Inspects file magic bytes to detect disguised files (e.g. .fbx renamed to .txt)."""
    hex_header = get_file_header_hex(file_path, 32)
    if not hex_header:
        return None

    for sig in magic_signatures:
        target_hex = sig.get("hex_prefix", "").upper()
        if target_hex and hex_header.startswith(target_hex):
            return sig.get("name", "Unknown 3D / Archive format")
    return None


class IncidentReporter:
    """
    Asynchronous Incident Dispatcher with Smart Offline Buffer.
    - Delivers incident JSON to the Central Management Dashboard via HTTP POST.
    - If server is offline, securely queues incidents locally in a capped buffer (max 50 events, <=15KB).
    - Automatically drains the buffer and delivers all pending logs when the server starts.
    """
    def __init__(self, webhook_url: str, cache_dir: str, max_buffer_size: int = 50):
        self.webhook_url = webhook_url
        self.max_buffer_size = max_buffer_size
        self.lock = threading.Lock()
        self.wake_event = threading.Event()
        self.running = True

        # Cache file path in script directory or user temp
        try:
            self.cache_file = os.path.join(cache_dir, "pending_dlp_events.json")
            with open(self.cache_file, "a", encoding="utf-8") as _:
                pass
        except Exception:
            fallback = os.environ.get("LOCALAPPDATA", os.environ.get("TEMP", cache_dir))
            self.cache_file = os.path.join(fallback, "pending_dlp_events.json")

        self.queue: List[Dict[str, Any]] = self._load_cache()

        # Start background worker thread
        self.worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self.worker_thread.start()

    def _load_cache(self) -> List[Dict[str, Any]]:
        try:
            if os.path.exists(self.cache_file):
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return data[-self.max_buffer_size:]
        except Exception:
            pass
        return []

    def _save_cache(self):
        try:
            with open(self.cache_file, "w", encoding="utf-8") as f:
                json.dump(self.queue, f)
        except Exception:
            pass

    def enqueue(self, event: Dict[str, Any]):
        if not self.webhook_url:
            return
        with self.lock:
            self.queue.append(event)
            # Strictly enforce max buffer size (FIFO drop oldest so it never gets heavy)
            if len(self.queue) > self.max_buffer_size:
                self.queue = self.queue[-self.max_buffer_size:]
            self._save_cache()
        # Wake up worker to send immediately
        self.wake_event.set()

    def _worker_loop(self):
        import urllib.request
        while self.running:
            if not self.webhook_url:
                time.sleep(5)
                continue

            event_to_send = None
            with self.lock:
                if self.queue:
                    event_to_send = self.queue[0]

            if not event_to_send:
                self.wake_event.wait(timeout=5)
                self.wake_event.clear()
                continue

            # Attempt delivery to server (tries configured URL, auto-fallbacks to loopback if local)
            urls_to_try = [self.webhook_url]
            if "127.0.0.1" not in self.webhook_url and "localhost" not in self.webhook_url:
                urls_to_try.append("http://127.0.0.1:5000/api/report")

            delivered = False
            for target_url in urls_to_try:
                try:
                    req = urllib.request.Request(
                        target_url,
                        data=json.dumps(event_to_send).encode("utf-8"),
                        headers={"Content-Type": "application/json"}
                    )
                    with urllib.request.urlopen(req, timeout=2) as resp:
                        if resp.status in (200, 201):
                            delivered = True
                            break
                except Exception:
                    continue

            if delivered:
                with self.lock:
                    if self.queue and self.queue[0] == event_to_send:
                        self.queue.pop(0)
                        self._save_cache()
                # Deliver next pending event without delay
                continue
            else:
                # Server offline, sleep 5 seconds before retrying
                time.sleep(5)


def protect_current_process():
    """
    Hardens this process's Security Descriptor (DACL) to DENY PROCESS_TERMINATE rights.
    When an employee opens Task Manager and clicks 'End Task', Windows blocks them
    with 'Access is Denied. Unable to terminate process.'
    """
    try:
        advapi32 = ctypes.windll.advapi32
        kernel32 = ctypes.windll.kernel32
        WRITE_DAC = 0x00040000
        DACL_SECURITY_INFORMATION = 4
        SDDL_REVISION_1 = 1

        pid = kernel32.GetCurrentProcessId()
        hProcess = kernel32.OpenProcess(WRITE_DAC, False, pid)
        if hProcess:
            pSD = ctypes.wintypes.LPVOID()
            # Explicitly DENY PROCESS_TERMINATE (0x0001) to Everyone (WD)
            sddl = "D:(D;;0x0001;;;WD)(A;;0x1FFFFF;;;SY)(A;;0x1FFFFF;;;BA)"
            if advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, SDDL_REVISION_1, ctypes.byref(pSD), None
            ):
                advapi32.SetKernelObjectSecurity(hProcess, DACL_SECURITY_INFORMATION, pSD)
            kernel32.CloseHandle(hProcess)
    except Exception:
        pass


def clear_whatsapp_cache(username: str = "") -> None:
    """
    Clears WhatsApp WebView2 IndexedDB outbox + media/asset caches (Option A)
    after killing WhatsApp so failed uploads cannot be retried via Red-Dot Retry.
    """
    time.sleep(0.35)
    user_part = username.split("\\")[-1] if username else "*"
    if not user_part or user_part == "N/A":
        user_part = "*"
    pattern = rf"C:\Users\{user_part}\AppData\Local\Packages\5319275A.WhatsAppDesktop_*\LocalCache\EBWebView\Default"
    bases = glob.glob(pattern)
    if not bases and user_part != "*":
        bases = glob.glob(r"C:\Users\*\AppData\Local\Packages\5319275A.WhatsAppDesktop_*\LocalCache\EBWebView\Default")

    targets = (
        "IndexedDB",
        "Cache",
        os.path.join("Service Worker", "CacheStorage"),
        "blob_storage",
        "Local Storage",
        "Session Storage",
    )
    for attempt in range(2):
        for base in bases:
            for sub in targets:
                target = os.path.join(base, sub)
                if os.path.isdir(target):
                    try:
                        shutil.rmtree(target, ignore_errors=True)
                    except Exception:
                        pass
        if attempt == 0:
            time.sleep(0.15)


def relaunch_application(exe_path: str, delay: float = 1.5) -> None:
    """
    Relaunches the application on the active user's desktop after a brief delay.
    Uses explorer.exe to ensure the application opens inside the user's interactive
    desktop session (Session 1), even when watchdog runs under elevated or SYSTEM rights.
    """
    def _worker():
        time.sleep(delay)
        if not exe_path:
            return
        exe_lower = exe_path.lower()
        # Handle Microsoft Store UWP / WindowsApps (cannot always launch .exe directly)
        if "windowsapps" in exe_lower and "whatsapp" in exe_lower:
            try:
                subprocess.Popen(["explorer.exe", "whatsapp:"])
                return
            except Exception:
                pass
        if not os.path.isfile(exe_path):
            return
        try:
            # 1. First attempt: Launch via explorer.exe (guarantees interactive desktop session)
            subprocess.Popen(["explorer.exe", exe_path])
        except Exception:
            try:
                # 2. Fallback: os.startfile
                os.startfile(exe_path)
            except Exception:
                try:
                    # 3. Direct subprocess invocation
                    subprocess.Popen([exe_path])
                except Exception:
                    pass

    t = threading.Thread(target=_worker, daemon=True)
    t.start()


class DLPWatchdog:
    def __init__(self, config: Dict[str, Any]):
        protect_current_process()
        self.config = config
        self.mode = config.get("mode", "whitelist").lower()
        self.target_processes = {p.lower() for p in config.get("target_processes", [])}
        self.allowed_extensions = {ext.lower() for ext in config.get("allowed_extensions", [])}
        self.blocked_extensions = {ext.lower() for ext in config.get("blocked_extensions", [])}
        self.magic_signatures = config.get("magic_signatures", [])
        self.sensitive_directories = [
            os.path.abspath(d).lower() for d in config.get("sensitive_directories", []) if d
        ]
        self.action = config.get("action", "kill").lower()
        self.show_popup = config.get("show_user_popup", True)
        self.auto_relaunch = config.get("auto_relaunch", True)
        self.relaunch_delay = float(config.get("relaunch_delay_seconds", 1.5))
        self.poll_interval = max(0.05, config.get("poll_interval_ms", 150) / 1000.0)
        self.logger = setup_logger(config.get("log_file", "dlp_violations.log"))
        self.webhook_url = config.get("webhook_url", "")
        self.hostname = socket.gethostname()
        self.reporter = IncidentReporter(self.webhook_url, SCRIPT_DIR) if self.webhook_url else None

        # In-Memory Active Exemptions (Dynamic JIT Passes from Server)
        self.active_exemptions = []
        self.exemptions_lock = threading.Lock()
        # In-Flight Authorized Upload Sessions: set of (pid, norm_path_lower)
        # Keeps large uploads alive uninterrupted even if transmission exceeds the initial time window
        self.active_in_flight_uploads = set()
        self.watched_pid_to_root: Dict[int, int] = {}
        self._etw_kill_lock = threading.Lock()
        self._recent_killed_pids: Dict[int, float] = {}

        self.policy_sync_thread = threading.Thread(target=self._policy_sync_worker, daemon=True)
        self.policy_sync_thread.start()

        # Real-Time Windows ETW Kernel-File Monitor (0ms file-open interception for WebView2/UWP apps)
        self.etw_monitor = None
        if ETWFileMonitor is not None and self.action == "kill":
            try:
                mon = ETWFileMonitor(self._get_watched_pids, self._on_etw_file_open)
                if mon.start():
                    self.etw_monitor = mon
            except Exception:
                self.etw_monitor = None

    def _policy_sync_worker(self):
        """Periodically syncs active admin exemptions from Central Management Server."""
        import urllib.request
        import urllib.parse
        while True:
            try:
                if self.webhook_url:
                    parsed = urllib.parse.urlparse(self.webhook_url)
                    user = os.environ.get("USERNAME", "")
                    base_url = f"{parsed.scheme}://{parsed.netloc}"
                    base_urls = [base_url]
                    if "127.0.0.1" not in base_url and "localhost" not in base_url:
                        base_urls.append("http://127.0.0.1:5000")

                    for b_url in base_urls:
                        policy_url = f"{b_url}/api/policy?host={urllib.parse.quote(self.hostname)}&user={urllib.parse.quote(user)}"
                        try:
                            req = urllib.request.Request(policy_url, headers={"User-Agent": "DLP-Watchdog-Agent"})
                            with urllib.request.urlopen(req, timeout=2) as resp:
                                if resp.status == 200:
                                    data = json.loads(resp.read().decode("utf-8"))
                                    new_exemptions = data.get("exemptions", [])
                                    with self.exemptions_lock:
                                        self.active_exemptions = new_exemptions
                                    break
                        except Exception:
                            continue
            except Exception:
                pass
            time.sleep(3.0)

    def is_violation(self, file_path: str, pid: Optional[int] = None) -> Optional[str]:
        """
        Determines whether the accessed file violates DLP policy.
        Supports both Whitelist (Default Deny) and Blacklist modes.
        """
        norm_path = os.path.normpath(file_path)
        norm_path_lower = norm_path.lower()

        # 0. Check Active In-Flight Authorized Upload Sessions
        # If this process handle was already authorized under an active pass, allow it to complete
        # without interruption, even if uploading 2GB+ takes longer than the initial pass duration.
        if pid is not None and (pid, norm_path_lower) in self.active_in_flight_uploads:
            return None

        # 1. Ignore Windows OS, Program Files, Packages, System Apps, & Fonts
        if norm_path_lower.startswith("c:\\windows") or "\\windows\\" in norm_path_lower:
            return None
        if "c:\\program files" in norm_path_lower or "c:\\program files (x86)" in norm_path_lower:
            return None
        if "\\appdata\\local\\packages\\" in norm_path_lower:
            return None
        # Ignore NTFS Alternate Data Streams (e.g. :Zone.Identifier, OneDrive :${...}.SyncRootIdentity)
        if len(norm_path_lower) > 2 and ":" in norm_path_lower[2:]:
            return None

        # 2. Ignore Telegram/WhatsApp/App internal directories, caches, and OS runtime folders
        if "\\tdata" in norm_path_lower or "\\shadercache" in norm_path_lower:
            return None
        if "\\appdata\\" in norm_path_lower or norm_path_lower.startswith("c:\\programdata\\") or "\\programdata\\microsoft\\" in norm_path_lower:
            # Never ignore if someone hid an actual 3D model or archive extension inside AppData/ProgramData
            if not any(norm_path_lower.endswith(e) for e in self.blocked_extensions):
                return None
        if "\\xwechat_files\\all_users\\" in norm_path_lower or "\\wechat files\\all users\\" in norm_path_lower:
            if not any(norm_path_lower.endswith(e) for e in self.blocked_extensions):
                return None

        # 3. Check active In-Memory Admin Exemptions (Just-In-Time Upload Pass)
        base_name = os.path.basename(norm_path).lower()
        now = time.time()
        with self.exemptions_lock:
            for ex in self.active_exemptions:
                if ex.get("expires_at", 0) > now and ex.get("uses_remaining", 0) > 0:
                    target_file = (ex.get("target_file") or "*").lower().strip()
                    matched = False
                    if target_file == "*" or target_file == base_name:
                        matched = True
                    elif target_file.startswith("*.") and base_name.endswith(target_file[1:]):
                        matched = True

                    if matched:
                        # Consume one use immediately in memory
                        ex["uses_remaining"] -= 1
                        pass_id = ex.get("id")

                        # Register active in-flight session so long uploads are not killed mid-transfer
                        if pid is not None:
                            self.active_in_flight_uploads.add((pid, norm_path_lower))

                        # Enqueue audit record that this pass was used
                        if self.reporter:
                            self.reporter.enqueue({
                                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                                "event": "EXEMPTION_PASS_CONSUMED",
                                "reason": f"Authorized via Admin Pass #{pass_id}",
                                "process": "Telegram.exe",
                                "pid": os.getpid(),
                                "exe": "Telegram.exe",
                                "user": os.environ.get("USERNAME", "N/A"),
                                "host": self.hostname,
                                "file": file_path,
                                "file_name": os.path.basename(file_path),
                                "file_size_bytes": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                                "partial_sha256": calculate_partial_sha256(file_path),
                                "action_taken": "UPLOAD_PERMITTED",
                                "pass_id": pass_id
                            })
                        self.logger.info(f'"event": "UPLOAD_PERMITTED", "pass_id": {pass_id}, "file": "{file_path}"')
                        return None  # PERMIT THE UPLOAD!

        _, ext = os.path.splitext(norm_path_lower)

        # 4. Universal Download Protection:
        # Ignore active incoming download streams & temporary download files anywhere on PC
        # (Telegram Desktop uses .tdesktop temporary streaming files during download)
        if ".tdesktop" in norm_path_lower or ext in ('.part', '.tdesktop', '.crdownload', '.download', '.tmp'):
            return None

        # Check if file is freshly created by Telegram (0-byte file initialization during Save As)
        try:
            stat = os.stat(file_path)
            if (time.time() - stat.st_ctime) < 10 and stat.st_size == 0:
                return None
        except Exception:
            pass

        # 4. If file has NO extension (e.g. named pipes, device handles, OS locks):
        # Do NOT kill on whitelist. Only kill if it actually contains 3D binary magic bytes!
        if not ext:
            matched_sig = check_magic_signature(file_path, self.magic_signatures)
            if matched_sig:
                return f"Detected 3D binary signature in extensionless file: {matched_sig}"
            return None

        # 4b. Ignore Windows Shell metadata (desktop.ini, thumbs.db, .lnk, .dll, fonts, etc.)
        # unless disguised with a 3D/archive binary magic header
        if base_name in ("desktop.ini", "thumbs.db", "ehthumbs.db", "iconcache.db") or ext in SAFE_SYSTEM_EXTENSIONS:
            matched_sig = check_magic_signature(file_path, self.magic_signatures)
            if matched_sig:
                return f"Detected 3D binary signature disguised as system file ({ext or base_name}): {matched_sig}"
            return None

        # 5. Extension Policy Check
        if self.mode == "whitelist":
            if ext not in self.allowed_extensions:
                return f"Extension ({ext}) not in approved corporate whitelist"
        else:
            if ext in self.blocked_extensions:
                return f"Blocked 3D/Archive extension: {ext}"

        # 6. Magic Header check (catches disguised files, e.g. model.fbx -> notes.txt or photo.jpg)
        matched_sig = check_magic_signature(file_path, self.magic_signatures)
        if matched_sig:
            return f"Detected 3D binary signature: {matched_sig}"

        return None

    def handle_violation(self, proc: psutil.Process, file_path: str, reason: str):
        pid = proc.pid
        name = proc.name()
        try:
            exe_path = proc.exe()
        except Exception:
            exe_path = "N/A"
        try:
            username = proc.username()
        except Exception:
            username = os.environ.get("USERNAME", "N/A")

        # 1. EXECUTE ENFORCEMENT ACTION IMMEDIATELY (0ms before hashing, logging, or stdout!)
        terminated_ok = False
        kill_error = None
        if self.action == "kill":
            try:
                try:
                    for child in proc.children(recursive=True):
                        try:
                            child.kill()
                        except Exception:
                            pass
                except Exception:
                    pass
                proc.kill()
                terminated_ok = True
                if "whatsapp" in name.lower():
                    def _wa_cleanup_and_relaunch(u=username, ep=exe_path, do_relaunch=self.auto_relaunch, d=self.relaunch_delay):
                        clear_whatsapp_cache(u)
                        if do_relaunch and ep and ep != "N/A":
                            rem = max(0.0, d - 0.5)
                            relaunch_application(ep, delay=rem)
                    threading.Thread(target=_wa_cleanup_and_relaunch, daemon=True).start()
                elif self.auto_relaunch and exe_path and exe_path != "N/A" and os.path.isfile(exe_path):
                    relaunch_application(exe_path, delay=self.relaunch_delay)
            except Exception as e:
                kill_error = str(e)

        # 2. Gather metadata, log, and report to dashboard
        file_size = 0
        try:
            file_size = os.path.getsize(file_path)
        except Exception:
            pass

        file_hash = calculate_partial_sha256(file_path)

        incident_info = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "event": "DATA_LEAK_PREVENTION_TRIGGER",
            "reason": reason,
            "process": name,
            "pid": pid,
            "exe": exe_path,
            "user": username,
            "host": self.hostname,
            "file": file_path,
            "file_name": os.path.basename(file_path),
            "file_size_bytes": file_size,
            "partial_sha256": file_hash,
            "action_taken": self.action
        }

        # Log event in JSON
        log_msg = f'"event": "DLP_VIOLATION", "process": "{name}", "pid": {pid}, "user": "{username}", "file": "{file_path.replace(chr(92), "/")}", "reason": "{reason}", "action": "{self.action}"'
        self.logger.warning(log_msg)

        if self.action == "kill":
            if terminated_ok:
                self.logger.info(f'"event": "PROCESS_TERMINATED", "pid": {pid}, "process": "{name}"')
            elif kill_error:
                self.logger.error(f'"event": "TERMINATION_FAILED", "pid": {pid}, "error": "{kill_error}"')

        # Enqueue for delivery to central management dashboard (with smart offline buffer)
        if self.reporter:
            self.reporter.enqueue(incident_info)

        # Notify user on desktop
        if self.show_popup:
            popup_title = "SECURITY POLICY ALERT - UPLOAD BLOCKED"
            if self.auto_relaunch:
                action_desc = "The upload was aborted and the application has been restarted for you."
            else:
                action_desc = "The application has been closed and this event has been logged."
            popup_msg = (
                f"A security violation was detected.\n\n"
                f"Application: {name} (PID: {pid})\n"
                f"Attempted File: {os.path.basename(file_path)}\n"
                f"Reason: {reason}\n\n"
                f"Company policy prohibits sharing proprietary 3D assets or archives.\n"
                f"{action_desc}"
            )
            show_alert_popup(popup_title, popup_msg)

    def _get_watched_pids(self) -> Set[int]:
        return set(self.watched_pid_to_root.keys())

    def _on_etw_file_open(self, pid: int, file_path: str):
        """Real-time 0ms callback from Windows Kernel-File ETW when a watched process opens a file."""
        root_pid = self.watched_pid_to_root.get(pid)
        if not root_pid:
            return
        if not file_path or not os.path.isfile(file_path):
            return

        violation_reason = self.is_violation(file_path, pid=root_pid)
        if not violation_reason:
            return

        now = time.time()
        with self._etw_kill_lock:
            last_kill = self._recent_killed_pids.get(root_pid, 0.0)
            if now - last_kill < 2.0:
                return
            self._recent_killed_pids[root_pid] = now

        try:
            proc = psutil.Process(root_pid)
            self.handle_violation(proc, file_path, violation_reason)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    def scan_cycle(self):
        """Scans all running instances of target processes and their open handles."""
        current_open_handles = set()
        new_pid_map: Dict[int, int] = {}

        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pname = proc.info['name']
                if not pname or pname.lower() not in self.target_processes:
                    continue

                pid = proc.pid
                new_pid_map[pid] = pid
                # Inspect main process and WebView2 child worker processes (for UWP WhatsApp)
                procs_to_scan = [proc]
                try:
                    for child in proc.children(recursive=True):
                        cname = (child.name() or "").lower()
                        if cname in ("msedgewebview2.exe", "wechatappex.exe") or cname in self.target_processes:
                            procs_to_scan.append(child)
                            new_pid_map[child.pid] = pid
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

                killed = False
                for scan_proc in procs_to_scan:
                    try:
                        open_files = scan_proc.open_files()
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        continue

                    for f in open_files:
                        norm_p = os.path.normpath(f.path).lower()
                        current_open_handles.add((pid, norm_p))

                        violation_reason = self.is_violation(f.path, pid=pid)
                        if violation_reason:
                            self.handle_violation(proc, f.path, violation_reason)
                            killed = True
                            break
                    if killed:
                        break

            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except Exception as e:
                # Catch unexpected per-process exceptions so watcher doesn't crash
                continue

        # Clean up completed uploads whose file handles have now been closed
        self.watched_pid_to_root = new_pid_map
        if self.active_in_flight_uploads:
            self.active_in_flight_uploads.intersection_update(current_open_handles)

    def run(self):
        print("=" * 65)
        print("  DLP WATCHDOG SERVICE ACTIVE")
        print(f"  Target Processes: {list(self.target_processes)}")
        print(f"  Blocked 3D Formats: {len(self.blocked_extensions)} extensions")
        print(f"  Action on detection: {self.action.upper()}")
        print(f"  Poll interval: {int(self.poll_interval * 1000)}ms")
        etw_status = "ACTIVE (0ms Kernel-File Hook)" if (self.etw_monitor and self.etw_monitor.active) else "INACTIVE (Run as Admin/SYSTEM for 0ms WebView2 hook)"
        print(f"  Real-Time ETW Hook: {etw_status}")
        print("=" * 65)
        print("Monitoring... Press Ctrl+C to stop.")

        try:
            while True:
                self.scan_cycle()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            print("\n[INFO] DLP Watchdog stopped by user.")
        finally:
            if self.etw_monitor:
                self.etw_monitor.stop()


def run_supervisor():
    """
    Self-Healing Supervisor: Launches the worker and immediately revives it
    the microsecond an employee attempts to click 'End Task' in Task Manager.
    """
    exe = sys.executable if getattr(sys, 'frozen', False) else [sys.executable, os.path.abspath(__file__)]
    my_pid = os.getpid()
    CREATE_NO_WINDOW = 0x08000000 if os.name == 'nt' else 0

    while True:
        try:
            if isinstance(exe, list):
                cmd = exe + ["--worker", f"--parent={my_pid}"]
            else:
                cmd = [exe, "--worker", f"--parent={my_pid}"]

            p = subprocess.Popen(cmd, creationflags=CREATE_NO_WINDOW)
            # Wait for worker. If killed in Task Manager, wait() returns immediately!
            p.wait()
            # Revive immediately!
            time.sleep(0.1)
        except Exception:
            time.sleep(1)


def watch_and_revive_supervisor(parent_pid: int):
    """
    Worker background thread: Monitors the supervisor process.
    If an employee kills the supervisor in Task Manager, the worker revives it!
    """
    def _watcher():
        try:
            if not parent_pid or parent_pid <= 0:
                return
            kernel32 = ctypes.windll.kernel32
            SYNCHRONIZE = 0x00100000
            hParent = kernel32.OpenProcess(SYNCHRONIZE, False, parent_pid)
            if hParent and hParent != 0 and hParent != -1:
                # Blocks until supervisor is terminated
                wait_res = kernel32.WaitForSingleObject(hParent, 0xFFFFFFFF)
                kernel32.CloseHandle(hParent)
                if wait_res == 0:  # WAIT_OBJECT_0: Supervisor actually terminated!
                    exe = sys.executable if getattr(sys, 'frozen', False) else [sys.executable, os.path.abspath(__file__)]
                    CREATE_NO_WINDOW = 0x08000000 if os.name == 'nt' else 0
                    if isinstance(exe, list):
                        subprocess.Popen(exe, creationflags=CREATE_NO_WINDOW)
                    else:
                        subprocess.Popen([exe], creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass

    t = threading.Thread(target=_watcher, daemon=True)
    t.start()


def disable_console_quickedit():
    """Prevents accidental mouse clicks in PowerShell/CMD from pausing stdout and freezing the agent."""
    try:
        if os.name != "nt":
            return
        kernel32 = ctypes.windll.kernel32
        STD_INPUT_HANDLE = -10
        h_stdin = kernel32.GetStdHandle(STD_INPUT_HANDLE)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(h_stdin, ctypes.byref(mode)):
            ENABLE_QUICK_EDIT_MODE = 0x0040
            ENABLE_EXTENDED_FLAGS = 0x0080
            new_mode = (mode.value & ~ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS
            kernel32.SetConsoleMode(h_stdin, new_mode)
    except Exception:
        pass


if __name__ == "__main__":
    # Check if launched as worker or supervisor
    is_worker = "--worker" in sys.argv
    parent_pid = 0
    for arg in sys.argv:
        if arg.startswith("--parent="):
            try:
                parent_pid = int(arg.split("=")[1])
            except Exception:
                pass

    if not is_worker:
        # Run as Self-Healing Supervisor
        run_supervisor()
    else:
        # Run as DLP Monitoring Worker
        if parent_pid > 0:
            watch_and_revive_supervisor(parent_pid)
        else:
            disable_console_quickedit()

        cfg = load_config()
        watchdog = DLPWatchdog(cfg)
        watchdog.run()

