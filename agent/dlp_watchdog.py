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
import time
import json
import struct
import zipfile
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
    ".log", ".tmp", ".dll", ".exe", ".sys", ".mui", ".mun", ".pak", ".bin",
    ".dat", ".etl", ".evtx", ".lnk", ".url", ".json", ".xml", ".yaml",
    ".yml", ".cfg", ".conf", ".lock", ".ttf", ".otf", ".woff", ".woff2",
    ".ico", ".cur", ".svg", ".css", ".js", ".html", ".htm", ".cat",
    ".manifest", ".winmd", ".pri", ".xbf", ".resources", ".resx", ".pyc",
    ".cache", ".idx", ".vdf", ".pma", ".crx", ".asar", ".crc", ".rhl",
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
        ".stl", ".slc", ".3mf", ".mesh", ".glb", ".gltf", ".dae", ".ply", ".abc", ".usd",
        ".usda", ".usdc", ".usdz", ".bvh", ".dwg", ".dxf",
        ".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".bz2", ".cab", ".iso"
    ],
    "magic_signatures": [
        {"name": "Rhino 3D Model (.3dm)", "hex_prefix": "33442047656F6D65747279"},
        {"name": "Rhino 3D Model (Legacy)", "hex_prefix": "3344204D6F64656C"},
        {"name": "Blender 3D Project", "hex_prefix": "424C454E444552"},
        {"name": "Kaydara FBX Binary", "hex_prefix": "4B617964617261204642582042696E617279"},
        {"name": "FBX ASCII 3D", "hex_prefix": "3B20464258"},
        {"name": "glTF Binary 3D", "hex_prefix": "676C5446"},
        {"name": "Ogre 3D Mesh", "hex_prefix": "5B4D65736853657269616C697A6572"},
        {"name": "Windows Executable (EXE/DLL)", "hex_prefix": "4D5A"},
        {"name": "ZIP / 3MF Archive", "hex_prefix": "504B0304"},
        {"name": "7-Zip Archive", "hex_prefix": "377ABCAF271C"},
        {"name": "RAR Archive", "hex_prefix": "526172211A07"},
        {"name": "GZIP Archive", "hex_prefix": "1F8B08"},
        {"name": "XZ Archive", "hex_prefix": "FD377A585A00"},
        {"name": "BZIP2 Archive", "hex_prefix": "425A68"}
    ],
    "sensitive_directories": [],
    "action": "kill",
    "show_user_popup": True,
    "auto_relaunch": True,
    "relaunch_delay_seconds": 1.5,
    "poll_interval_ms": 50,
    "log_file": "dlp_violations.log",
    "webhook_url": "http://192.168.11.17/api/report"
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


def _get_process_session_id(pid: int) -> Optional[int]:
    """Returns the Windows Terminal Services session ID owning `pid` (Console or RDP)."""
    if os.name != "nt" or not pid or pid <= 0:
        return None
    try:
        import ctypes.wintypes as wt
        sid = wt.DWORD(0)
        kernel32 = ctypes.windll.kernel32
        kernel32.ProcessIdToSessionId.argtypes = [wt.DWORD, ctypes.POINTER(wt.DWORD)]
        kernel32.ProcessIdToSessionId.restype = wt.BOOL
        if kernel32.ProcessIdToSessionId(int(pid), ctypes.byref(sid)):
            return int(sid.value)
    except Exception:
        pass
    return None


def _get_active_user_session_id(preferred_session_id: Optional[int] = None) -> Optional[int]:
    """
    Resolves the active user desktop Session ID cleanly across physical console,
    Windows 10/11 VMs, and RDP sessions (where Console session != active RDP session).
    """
    if os.name != "nt":
        return None
    if preferred_session_id is not None and preferred_session_id > 0:
        return preferred_session_id

    import ctypes.wintypes as wt
    try:
        class WTS_SESSION_INFOW(ctypes.Structure):
            _fields_ = [
                ("SessionId", wt.DWORD),
                ("pWinStationName", wt.LPWSTR),
                ("State", ctypes.c_int),
            ]

        wtsapi32 = ctypes.windll.wtsapi32
        wtsapi32.WTSEnumerateSessionsW.argtypes = [
            wt.HANDLE, wt.DWORD, wt.DWORD,
            ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFOW)),
            ctypes.POINTER(wt.DWORD),
        ]
        wtsapi32.WTSEnumerateSessionsW.restype = wt.BOOL
        wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]

        p_sessions = ctypes.POINTER(WTS_SESSION_INFOW)()
        count = wt.DWORD(0)
        if wtsapi32.WTSEnumerateSessionsW(0, 0, 1, ctypes.byref(p_sessions), ctypes.byref(count)):
            try:
                WTSActive = 0
                for i in range(count.value):
                    s = p_sessions[i]
                    if s.State == WTSActive and s.SessionId > 0:
                        return int(s.SessionId)
            finally:
                wtsapi32.WTSFreeMemory(p_sessions)
    except Exception:
        pass

    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.WTSGetActiveConsoleSessionId.argtypes = []
        kernel32.WTSGetActiveConsoleSessionId.restype = wt.DWORD
        sid = kernel32.WTSGetActiveConsoleSessionId()
        if sid != 0xFFFFFFFF and sid > 0:
            return int(sid)
    except Exception:
        pass
    return None


def _wts_send_popup(title: str, message: str, session_id: Optional[int] = None) -> bool:
    """Fallback native Windows Service -> Desktop popup via WTSSendMessageW (works on Console & RDP)."""
    if os.name != "nt":
        return False
    try:
        import ctypes.wintypes as wt
        sid = _get_active_user_session_id(session_id)
        if sid is None:
            return False
        wtsapi32 = ctypes.windll.wtsapi32
        wtsapi32.WTSSendMessageW.argtypes = [
            wt.HANDLE, wt.DWORD,
            wt.LPWSTR, wt.DWORD,
            wt.LPWSTR, wt.DWORD,
            wt.DWORD, wt.DWORD,
            ctypes.POINTER(wt.DWORD), wt.BOOL,
        ]
        wtsapi32.WTSSendMessageW.restype = wt.BOOL
        response = wt.DWORD(0)
        title_bytes = len(title.encode("utf-16-le"))
        msg_bytes = len(message.encode("utf-16-le"))
        return bool(
            wtsapi32.WTSSendMessageW(
                0,
                sid,
                title, title_bytes,
                message, msg_bytes,
                MB_OK | MB_ICONSTOP | MB_SYSTEMMODAL,
                0,
                ctypes.byref(response),
                False,
            )
        )
    except Exception:
        return False


def show_alert_popup(
    title: str,
    message: str,
    app_name: str = "Telegram.exe",
    pid: int = 0,
    file_name: str = "",
    reason: str = "",
    summary_text: str = "",
    target_session_id: Optional[int] = None,
) -> None:
    """Displays a centered, topmost light-theme WPF alert card on the active Windows desktop."""
    def _popup():
        try:
            if os.name == "nt":
                import base64
                import html

                e_app = html.escape(f"{app_name} (PID {pid})" if pid else app_name)
                e_file = html.escape(file_name or "Unknown File")
                e_reason = html.escape(reason or "Blocked by corporate DLP policy")
                e_summary = html.escape(
                    summary_text
                    or "Unauthorized transfer of proprietary 3D assets or archive files is prohibited."
                )
                e_time = html.escape(time.strftime("%Y-%m-%d %H:%M:%S"))

                xaml = f"""<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="{html.escape(title)}"
        Width="490" SizeToContent="Height"
        WindowStartupLocation="CenterScreen"
        WindowStyle="None"
        AllowsTransparency="True"
        Background="Transparent"
        Topmost="True"
        ShowInTaskbar="False">
    <Border Margin="16" CornerRadius="14" Background="#FFFFFF" BorderBrush="#E2E8F0" BorderThickness="1">
        <Border.Effect>
            <DropShadowEffect BlurRadius="24" ShadowDepth="6" Opacity="0.28" Color="#0F172A"/>
        </Border.Effect>
        <StackPanel>
            <Border Height="5" CornerRadius="14,14,0,0" Background="#DC2626"/>
            <Grid Margin="22,18,22,12">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <Border Grid.Column="0" Width="42" Height="42" CornerRadius="10" Background="#FEF2F2" BorderBrush="#FECACA" BorderThickness="1" VerticalAlignment="Center">
                    <Path Data="M12,1 L3,5 L3,11 C3,16.55 6.84,21.74 12,23 C17.16,21.74 21,16.55 21,11 L21,5 L12,1 Z M13,17 L11,17 L11,15 L13,15 L13,17 Z M13,13 L11,13 L11,7 L13,7 L13,13 Z"
                          Fill="#DC2626" Stretch="Uniform" Width="20" Height="20" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                </Border>
                <StackPanel Grid.Column="1" Margin="14,0,10,0" VerticalAlignment="Center">
                    <TextBlock Text="UPLOAD BLOCKED" FontFamily="Segoe UI" FontSize="16" FontWeight="Bold" Foreground="#0F172A"/>
                    <TextBlock Text="Corporate Data Loss Prevention Policy" FontFamily="Segoe UI" FontSize="12" Foreground="#64748B" Margin="0,2,0,0"/>
                </StackPanel>
                <Border Grid.Column="2" CornerRadius="10" Background="#FEF2F2" BorderBrush="#FECACA" BorderThickness="1" Padding="9,4" VerticalAlignment="Top">
                    <TextBlock Text="LOGGED" FontFamily="Segoe UI" FontSize="10" FontWeight="Bold" Foreground="#DC2626"/>
                </Border>
            </Grid>
            <TextBlock Margin="22,0,22,14" FontFamily="Segoe UI" FontSize="12.5" Foreground="#334155" TextWrapping="Wrap" Text="{e_summary}"/>
            <Border Margin="22,0,22,16" CornerRadius="10" Background="#F8FAFC" BorderBrush="#E2E8F0" BorderThickness="1" Padding="14,12">
                <Grid>
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="115"/>
                        <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>
                    <TextBlock Grid.Row="0" Grid.Column="0" Text="Application" FontFamily="Segoe UI" FontSize="12" Foreground="#64748B" Margin="0,0,0,7"/>
                    <TextBlock Grid.Row="0" Grid.Column="1" Text="{e_app}" FontFamily="Segoe UI" FontSize="12" FontWeight="SemiBold" Foreground="#0F172A" Margin="0,0,0,7"/>
                    <TextBlock Grid.Row="1" Grid.Column="0" Text="Blocked File" FontFamily="Segoe UI" FontSize="12" Foreground="#64748B" Margin="0,0,0,7"/>
                    <TextBlock Grid.Row="1" Grid.Column="1" Text="{e_file}" FontFamily="Segoe UI" FontSize="12" FontWeight="SemiBold" Foreground="#DC2626" TextTrimming="CharacterEllipsis" Margin="0,0,0,7"/>
                    <TextBlock Grid.Row="2" Grid.Column="0" Text="Policy Reason" FontFamily="Segoe UI" FontSize="12" Foreground="#64748B" Margin="0,0,0,7"/>
                    <TextBlock Grid.Row="2" Grid.Column="1" Text="{e_reason}" FontFamily="Segoe UI" FontSize="12" Foreground="#334155" TextWrapping="Wrap" Margin="0,0,0,7"/>
                    <TextBlock Grid.Row="3" Grid.Column="0" Text="Timestamp" FontFamily="Segoe UI" FontSize="12" Foreground="#64748B"/>
                    <TextBlock Grid.Row="3" Grid.Column="1" Text="{e_time}" FontFamily="Segoe UI" FontSize="12" Foreground="#475569"/>
                </Grid>
            </Border>
            <Grid Margin="22,0,22,20">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <TextBlock Grid.Column="0" Text="Need to send this file? Request a 1-Time Pass from IT."
                           FontFamily="Segoe UI" FontSize="11" Foreground="#64748B" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,0,12,0"/>
                <Button Grid.Column="1" x:Name="BtnOk" Content="Understood" IsDefault="True" IsCancel="True"
                        FontFamily="Segoe UI" FontSize="12.5" FontWeight="SemiBold" Foreground="#FFFFFF"
                        Padding="20,8" Cursor="Hand" BorderThickness="0">
                    <Button.Template>
                        <ControlTemplate TargetType="Button">
                            <Border x:Name="bd" CornerRadius="8" Background="#DC2626" Padding="{{TemplateBinding Padding}}">
                                <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                            </Border>
                            <ControlTemplate.Triggers>
                                <Trigger Property="IsMouseOver" Value="True">
                                    <Setter TargetName="bd" Property="Background" Value="#EF4444"/>
                                </Trigger>
                                <Trigger Property="IsPressed" Value="True">
                                    <Setter TargetName="bd" Property="Background" Value="#B91C1C"/>
                                </Trigger>
                            </ControlTemplate.Triggers>
                        </ControlTemplate>
                    </Button.Template>
                </Button>
            </Grid>
        </StackPanel>
    </Border>
</Window>"""

                xaml_b64 = base64.b64encode(xaml.encode("utf-8")).decode("ascii")
                ps_script = (
                    "Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase;"
                    "$x=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('" + xaml_b64 + "'));"
                    "$r=New-Object System.Xml.XmlNodeReader ([xml]$x);"
                    "$w=[Windows.Markup.XamlReader]::Load($r);"
                    "$w.FindName('BtnOk').Add_Click({$w.Close()});"
                    "$w.Add_MouseLeftButtonDown({$w.DragMove()});"
                    "$w.ShowDialog()|Out-Null"
                )
                enc = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
                ps_exe = os.path.join(
                    os.environ.get("WINDIR", r"C:\Windows"),
                    "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
                )
                cmd = f'"{ps_exe}" -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {enc}'
                if _launch_in_active_user_session(
                    ps_exe,
                    cmd_line=cmd,
                    hide_window=True,
                    session_id=target_session_id,
                    verify_alive_ms=1500,
                ):
                    return
                if _wts_send_popup(title, message, session_id=target_session_id):
                    return
        except Exception:
            pass

        try:
            MB_SETFOREGROUND = 0x00010000
            MB_TOPMOST = 0x00040000
            flags = MB_OK | MB_ICONSTOP | MB_SYSTEMMODAL | MB_SETFOREGROUND | MB_TOPMOST | MB_SERVICE_NOTIFICATION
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


STRICT_IMAGE_PDF_HEADERS = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
}

OFFICE_OPENXML_FOLDERS = {
    ".docx": "word/",
    ".xlsx": "xl/",
    ".pptx": "ppt/",
}


def verify_allowed_file_content(file_path: str, ext: str, blocked_extensions: set) -> Optional[str]:
    """
    Validates that an allowed-extension file actually matches its genuine format.
    Stops employees from bypassing extension blocks by renaming .stl, .slc, .obj,
    .mesh, .3dm, .3mf, .fbx, or archives to .png/.jpg/.pdf/.docx/.txt.
    """
    try:
        file_size = os.path.getsize(file_path)
        if file_size == 0:
            return None
        with open(file_path, "rb") as f:
            sample = f.read(4096)
    except Exception:
        return None

    if not sample:
        return None

    # 1. Strict magic-byte check for images & PDF
    if ext in STRICT_IMAGE_PDF_HEADERS:
        if not any(sample.startswith(prefix) for prefix in STRICT_IMAGE_PDF_HEADERS[ext]):
            return f"Disguised or invalid {ext} file (binary header mismatch)"
        return None

    if ext == ".webp":
        if not (len(sample) >= 12 and sample[:4] == b"RIFF" and sample[8:12] == b"WEBP"):
            return "Disguised or invalid .webp file (binary header mismatch)"
        return None

    if ext == ".pdf":
        if b"%PDF-" not in sample[:32]:
            return "Disguised or invalid .pdf file (missing %PDF- header)"
        return None

    # 2. Modern Office Open XML (.docx, .xlsx, .pptx)
    if ext in OFFICE_OPENXML_FOLDERS:
        # Encrypted Office documents use OLE2 Compound File format
        if sample.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            return None
        if not sample.startswith(b"PK\x03\x04"):
            return f"Disguised or invalid {ext} file (not a valid Office document)"
        required_folder = OFFICE_OPENXML_FOLDERS[ext]
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                has_ct = "[Content_Types].xml" in names
                has_office_dir = any(n.lower().startswith(required_folder) for n in names)
                if not (has_ct and has_office_dir):
                    return f"Disguised archive or 3D container renamed to {ext}"
                for entry in names:
                    el = entry.lower()
                    if el == "3d/3dmodel.model" or any(el.endswith(be) for be in blocked_extensions):
                        return f"Blocked 3D/archive asset hidden inside {ext}: {entry}"
        except Exception:
            return f"Corrupt or disguised archive renamed to {ext}"
        return None

    # 3. Text / CSV: block binary 3D files (STL/SLC/Mesh) & ASCII 3D formats (OBJ/ASCII STL)
    if ext in (".txt", ".csv"):
        # Binary STL exact size check: 80-byte header + 4-byte uint32 count + 50 bytes/triangle
        if file_size >= 84 and len(sample) >= 84:
            tri_count = struct.unpack("<I", sample[80:84])[0]
            if tri_count > 0 and file_size == 84 + (50 * tri_count):
                return f"Disguised Binary STL 3D model renamed to {ext}"

        has_utf16_bom = sample.startswith(b"\xff\xfe") or sample.startswith(b"\xfe\xff")
        if not has_utf16_bom and b"\x00" in sample[:512]:
            return f"Disguised binary payload (potential 3D/archive file) renamed to {ext}"

        text_low = sample.decode("utf-8", errors="ignore").lower().lstrip()
        if text_low.startswith("solid ") and ("facet normal" in text_low or "outer loop" in text_low or "vertex " in text_low):
            return f"Disguised ASCII STL 3D model renamed to {ext}"
        lines = text_low.splitlines()
        has_v = any(ln.startswith("v ") for ln in lines)
        has_obj_geom = any(ln.startswith(("f ", "vn ", "vt ", "mtllib ", "usemtl ")) for ln in lines)
        if has_v and has_obj_geom:
            return f"Disguised Wavefront OBJ 3D model renamed to {ext}"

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


def _launch_in_active_user_session(
    exe_path: str,
    cmd_line: Optional[str] = None,
    hide_window: bool = False,
    session_id: Optional[int] = None,
    verify_alive_ms: int = 0,
) -> bool:
    """
    Launches a GUI application in the active interactive user's desktop session
    (Console OR RDP session) when this watchdog runs under NT AUTHORITY\\SYSTEM (Session 0).
    """
    if os.name != "nt":
        return False

    import ctypes.wintypes

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.wintypes.DWORD),
            ("lpReserved", ctypes.wintypes.LPWSTR),
            ("lpDesktop", ctypes.wintypes.LPWSTR),
            ("lpTitle", ctypes.wintypes.LPWSTR),
            ("dwX", ctypes.wintypes.DWORD),
            ("dwY", ctypes.wintypes.DWORD),
            ("dwXSize", ctypes.wintypes.DWORD),
            ("dwYSize", ctypes.wintypes.DWORD),
            ("dwXCountChars", ctypes.wintypes.DWORD),
            ("dwYCountChars", ctypes.wintypes.DWORD),
            ("dwFillAttribute", ctypes.wintypes.DWORD),
            ("dwFlags", ctypes.wintypes.DWORD),
            ("wShowWindow", ctypes.wintypes.WORD),
            ("cbReserved2", ctypes.wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", ctypes.wintypes.HANDLE),
            ("hStdOutput", ctypes.wintypes.HANDLE),
            ("hStdError", ctypes.wintypes.HANDLE),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", ctypes.wintypes.HANDLE),
            ("hThread", ctypes.wintypes.HANDLE),
            ("dwProcessId", ctypes.wintypes.DWORD),
            ("dwThreadId", ctypes.wintypes.DWORD),
        ]

    kernel32 = ctypes.windll.kernel32
    wtsapi32 = ctypes.windll.wtsapi32
    advapi32 = ctypes.windll.advapi32
    userenv = ctypes.windll.userenv

    kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
    kernel32.CloseHandle.restype = ctypes.wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = ctypes.wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = ctypes.wintypes.BOOL

    wtsapi32.WTSQueryUserToken.argtypes = [ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.HANDLE)]
    wtsapi32.WTSQueryUserToken.restype = ctypes.wintypes.BOOL

    advapi32.DuplicateTokenEx.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(ctypes.wintypes.HANDLE),
    ]
    advapi32.DuplicateTokenEx.restype = ctypes.wintypes.BOOL

    userenv.CreateEnvironmentBlock.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.BOOL,
    ]
    userenv.CreateEnvironmentBlock.restype = ctypes.wintypes.BOOL
    userenv.DestroyEnvironmentBlock.argtypes = [ctypes.c_void_p]
    userenv.DestroyEnvironmentBlock.restype = ctypes.wintypes.BOOL

    advapi32.CreateProcessAsUserW.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    advapi32.CreateProcessAsUserW.restype = ctypes.wintypes.BOOL

    user_token = ctypes.wintypes.HANDLE()
    primary_token = ctypes.wintypes.HANDLE()
    env_block = ctypes.c_void_p()
    pi = PROCESS_INFORMATION()

    try:
        sid = _get_active_user_session_id(session_id)
        if sid is None:
            return False

        if not wtsapi32.WTSQueryUserToken(sid, ctypes.byref(user_token)):
            return False

        MAXIMUM_ALLOWED = 0x02000000
        SecurityImpersonation = 2
        TokenPrimary = 1
        if not advapi32.DuplicateTokenEx(
            user_token, MAXIMUM_ALLOWED, None, SecurityImpersonation, TokenPrimary, ctypes.byref(primary_token)
        ):
            return False

        userenv.CreateEnvironmentBlock(ctypes.byref(env_block), primary_token, False)

        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(STARTUPINFOW)
        si.lpDesktop = "winsta0\\default"
        if hide_window:
            si.dwFlags = 0x00000001  # STARTF_USESHOWWINDOW
            si.wShowWindow = 0       # SW_HIDE

        CREATE_UNICODE_ENVIRONMENT = 0x00000400
        CREATE_NO_WINDOW = 0x08000000
        creation_flags = CREATE_UNICODE_ENVIRONMENT | (CREATE_NO_WINDOW if hide_window else 0)
        work_dir = os.path.dirname(exe_path) or None
        cmd_buf = ctypes.create_unicode_buffer(cmd_line) if cmd_line else None

        ok = advapi32.CreateProcessAsUserW(
            primary_token,
            None if cmd_buf is not None else exe_path,
            cmd_buf,
            None,
            None,
            False,
            creation_flags,
            env_block if env_block.value else None,
            work_dir,
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            return False

        if verify_alive_ms > 0 and pi.hProcess:
            wait_res = kernel32.WaitForSingleObject(pi.hProcess, verify_alive_ms)
            if wait_res == 0:  # Exited quickly: only count success if exit code == 0
                exit_code = ctypes.wintypes.DWORD(1)
                kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code))
                return exit_code.value == 0

        return True
    except Exception:
        return False
    finally:
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)
        if pi.hProcess:
            kernel32.CloseHandle(pi.hProcess)
        if env_block.value:
            userenv.DestroyEnvironmentBlock(env_block)
        if primary_token.value:
            kernel32.CloseHandle(primary_token)
        if user_token.value:
            kernel32.CloseHandle(user_token)


def relaunch_application(exe_path: str, delay: float = 1.5, target_session_id: Optional[int] = None) -> None:
    """
    Relaunches the application on the active user's desktop after a brief delay.
    Supports both normal Telegram Desktop and Microsoft Store (WindowsApps) Telegram
    across Console and RDP sessions on Windows 10/11.
    """
    def _worker():
        time.sleep(delay)
        if not exe_path:
            return
        exe_lower = exe_path.lower()
        explorer_exe = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "explorer.exe")

        # Handle Microsoft Store (WindowsApps) Telegram / WhatsApp cleanly
        if "windowsapps" in exe_lower and "telegram" in exe_lower:
            if _launch_in_active_user_session(explorer_exe, cmd_line=f'"{explorer_exe}" tg:', session_id=target_session_id):
                return
            try:
                subprocess.Popen(["explorer.exe", "tg:"])
                return
            except Exception:
                pass

        if not os.path.isfile(exe_path):
            return
        # 1. Preferred when running as SYSTEM (Session 0): spawn directly into user's desktop session
        if _launch_in_active_user_session(exe_path, cmd_line=f'"{exe_path}"', session_id=target_session_id):
            return
        try:
            # 2. Fallback for normal interactive user sessions: explorer.exe
            subprocess.Popen(["explorer.exe", exe_path])
        except Exception:
            try:
                # 3. Fallback: os.startfile
                os.startfile(exe_path)
            except Exception:
                try:
                    # 4. Direct subprocess invocation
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
        # In-Flight Authorized Upload Sessions: (pid, norm_path_lower) -> session state dict
        # Tracks 2 stages: "PREVIEW_WAITING" (up to 60s before clicking Send) -> "SENDING" (active upload + 1.5s tail).
        # Also locks (size, partial_sha256) so swapping/renaming a different file to the allowed filename is blocked.
        self.active_in_flight_uploads: Dict[tuple, Dict[str, Any]] = {}
        self.watched_pids: Set[int] = set()
        self.pids_with_open_dialog: Set[int] = set()
        self._dialog_lock = threading.Lock()
        self._last_dialog_heartbeat = 0.0
        self._last_dialog_spawn_try = 0.0
        self._kill_lock = threading.Lock()
        self._recent_killed_pids: Dict[int, float] = {}
        self._recent_downloads_lock = threading.Lock()
        self._recent_downloads: Dict[str, float] = {}  # norm_path_lower -> expires_at (15s TTL)
        self.active_in_flight_downloads = set()        # set of (pid, norm_path_lower) kept alive until handle closes
        self.policy_sync_thread = threading.Thread(target=self._policy_sync_worker, daemon=True)
        self.policy_sync_thread.start()
        self.identity_thread = threading.Thread(target=self._start_identity_bridge, daemon=True)
        self.identity_thread.start()
        self.dialog_udp_thread = threading.Thread(target=self._start_dialog_udp_listener, daemon=True)
        self.dialog_udp_thread.start()

        # On-demand 0ms Kernel-File ETW Create Hook (only active while Telegram is running!)
        self.etw_monitor = None
        self._last_target_seen_at = 0.0
        self._etw_retry_after = 0.0

    def _get_interactive_username(self) -> str:
        """Resolves the active interactive desktop user (e.g. DOMAIN\\user) even when running as SYSTEM."""
        try:
            for proc in psutil.process_iter(["name", "username"]):
                pname = (proc.info.get("name") or "").lower()
                if pname in ("explorer.exe", "chrome.exe", "msedge.exe", "telegram.exe"):
                    uname = proc.info.get("username")
                    if uname and not uname.upper().startswith("NT AUTHORITY\\"):
                        return uname
        except Exception:
            pass
        dom = os.environ.get("USERDOMAIN", "")
        usr = os.environ.get("USERNAME", "Unknown")
        return f"{dom}\\{usr}" if dom and usr else usr

    def _start_identity_bridge(self):
        """Exposes read-only 127.0.0.1:47291/identity so the browser extension can log the real PC/user."""
        from http.server import BaseHTTPRequestHandler, HTTPServer
        watchdog_ref = self

        class _IdentityHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.split("?", 1)[0] == "/identity":
                    payload = json.dumps({
                        "hostname": watchdog_ref.hostname,
                        "username": watchdog_ref._get_interactive_username(),
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format, *args):
                return

        try:
            srv = HTTPServer(("127.0.0.1", 47291), _IdentityHandler)
            srv.serve_forever()
        except Exception:
            pass

    def _start_dialog_udp_listener(self):
        """Receives instant 0.02ms UDP updates from Session 1 about open #32770 File Dialogs."""
        if os.name != "nt":
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 47292))
        except Exception:
            return
        while True:
            try:
                data, _ = sock.recvfrom(4096)
                msg = json.loads(data.decode("utf-8"))
                pids = {int(p) for p in msg.get("pids", [])}
                with self._dialog_lock:
                    self.pids_with_open_dialog = pids
                    self._last_dialog_heartbeat = time.time()
            except Exception:
                time.sleep(0.1)

    def _ensure_dialog_monitor(self):
        """Ensures a Session 1 #32770 dialog monitor is active while Telegram is running."""
        if os.name != "nt" or self.action != "kill":
            return
        now = time.time()
        with self._dialog_lock:
            if (now - self._last_dialog_heartbeat) < 6.0:
                return
            self.pids_with_open_dialog.clear()
        if (now - self._last_dialog_spawn_try) < 5.0:
            return
        self._last_dialog_spawn_try = now

        cur_sid = _get_process_session_id(os.getpid())
        if cur_sid is not None and cur_sid > 0:
            if not getattr(self, "_local_dialog_thread_started", False):
                self._local_dialog_thread_started = True
                threading.Thread(target=run_dialog_monitor, args=(0,), daemon=True).start()
            return

        exe = sys.executable if getattr(sys, "frozen", False) else sys.executable
        script_arg = "" if getattr(sys, "frozen", False) else f' "{os.path.abspath(__file__)}"'
        cmd = f'"{exe}"{script_arg} --dialog-monitor --parent={os.getpid()}'
        _launch_in_active_user_session(exe, cmd_line=cmd, hide_window=True)

    def _has_open_dialog(self, pid: int) -> bool:
        with self._dialog_lock:
            if (time.time() - self._last_dialog_heartbeat) > 6.0:
                return False
            return pid in self.pids_with_open_dialog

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

        # 0. Check Active In-Flight Authorized Upload Sessions & Active/Recent Telegram Downloads
        now_ts = time.time()
        if pid is not None:
            key = (pid, norm_path_lower)
            sess = self.active_in_flight_uploads.get(key)
            if sess is not None:
                # 0a. Verify file wasn't swapped/renamed to match the allowed filename!
                try:
                    cur_size = os.path.getsize(file_path)
                    if cur_size != sess["size"]:
                        self.active_in_flight_uploads.pop(key, None)
                        return "File swapped or renamed after 1-Time Pass authorization (size mismatch)"
                    if sess["hash"] != "UNKNOWN_ACCESS_LOCKED":
                        cur_hash = calculate_partial_sha256(file_path)
                        if cur_hash != "UNKNOWN_ACCESS_LOCKED" and cur_hash != sess["hash"]:
                            self.active_in_flight_uploads.pop(key, None)
                            return "File swapped or renamed after 1-Time Pass authorization (content mismatch)"
                except Exception:
                    pass

                # 0b. Two-stage Preview -> Send transition:
                # Wait in PREVIEW_WAITING until preview handle closes (saw_closed=True) or >0.5s elapses,
                # then clicking Send transitions once to SENDING.
                if sess["stage"] == "PREVIEW_WAITING":
                    if sess["saw_closed"] or (now_ts - sess["opened_at"]) > 0.5:
                        sess["stage"] = "SENDING"
                        sess["sending_started_at"] = now_ts
                        sess["sending_saw_closed"] = False
                        sess["grace_until"] = now_ts + 1.5
                    return None

                # Already in SENDING:
                # Allow same active upload while handle stays open (or initial 0.4s open burst);
                # reject if Telegram already closed the upload handle and user tries a 2nd send!
                if not sess.get("sending_saw_closed") and sess["grace_until"] > now_ts:
                    return None
                self.active_in_flight_uploads.pop(key, None)

            if key in self.active_in_flight_downloads:
                return None

        with self._recent_downloads_lock:
            dl_exp = self._recent_downloads.get(norm_path_lower)
            if dl_exp is not None:
                if dl_exp > now_ts:
                    return None
                self._recent_downloads.pop(norm_path_lower, None)

        # 1. Ignore Windows OS, Program Files, Packages, System Apps, & Fonts
        if norm_path_lower.startswith("c:\\windows") or "\\windows\\" in norm_path_lower:
            return None
        if "c:\\program files" in norm_path_lower or "c:\\program files (x86)" in norm_path_lower:
            return None
        if "\\appdata\\local\\packages\\" in norm_path_lower:
            return None
        # Ignore NTFS Alternate Data Streams (e.g. :Zone.Identifier)
        if len(norm_path_lower) > 2 and ":" in norm_path_lower[2:]:
            return None

        # 2. Ignore Telegram's own internal app binaries, databases, and UI caches
        if "\\tdata" in norm_path_lower:
            return None
        if "\\shadercache" in norm_path_lower:
            return None
        if "\\appdata\\local\\temp\\" in norm_path_lower:
            # Never ignore if user dragged a 3D model/archive out of WinRAR/7-Zip Temp!
            if not any(norm_path_lower.endswith(e) for e in self.blocked_extensions):
                return None
        if "\\appdata\\roaming\\microsoft\\" in norm_path_lower or "\\appdata\\local\\microsoft\\" in norm_path_lower:
            return None

        # Ignore Telegram's internal AppData roaming directory ONLY for internal files (e.g. app logs, config)
        if "\\appdata\\roaming\\telegram desktop\\" in norm_path_lower or "\\appdata\\local\\telegramdesktop\\" in norm_path_lower:
            # If someone placed a 3D model or archive here to evade, do not ignore!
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
                        f_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
                        f_hash = calculate_partial_sha256(file_path)

                        # Register active in-flight session + 60s preview wait locked to file fingerprint
                        if pid is not None:
                            key = (pid, norm_path_lower)
                            self.active_in_flight_uploads[key] = {
                                "stage": "PREVIEW_WAITING",
                                "opened_at": now,
                                "saw_closed": False,
                                "grace_until": now + 60.0,
                                "size": f_size,
                                "hash": f_hash,
                            }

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
                                "file_size_bytes": f_size,
                                "partial_sha256": f_hash,
                                "action_taken": "UPLOAD_PERMITTED",
                                "pass_id": pass_id
                            })
                        self.logger.info(f'"event": "UPLOAD_PERMITTED", "pass_id": {pass_id}, "file": "{file_path}"')
                        return None  # PERMIT THE UPLOAD!

        _, ext = os.path.splitext(norm_path_lower)

        # 4. Universal Download Protection:
        # Ignore active incoming download streams & temporary download files anywhere on PC
        # (Telegram Desktop uses .tdesktop temporary streaming files during download)
        if ".tdesktop" in norm_path_lower:
            td_idx = norm_path_lower.find(".tdesktop")
            if td_idx > 0:
                with self._recent_downloads_lock:
                    self._recent_downloads[norm_path_lower[:td_idx]] = time.time() + 15.0
            return None
        if ext in ('.part', '.tdesktop', '.crdownload', '.download', '.tmp'):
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

        # 4b. Ignore Windows Shell / OS runtime metadata (desktop.ini, thumbs.db, .lnk, .dll, fonts, etc.)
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

        # 6. Magic Header check (catches known 3D/archive headers disguised as .jpg/.txt/.pdf)
        matched_sig = check_magic_signature(file_path, self.magic_signatures)
        if matched_sig:
            # Allow genuine Office Open XML documents (.docx/.xlsx/.pptx) which use PK\x03\x04
            if ext in OFFICE_OPENXML_FOLDERS and "zip" in matched_sig.lower():
                return verify_allowed_file_content(file_path, ext, self.blocked_extensions)
            return f"Detected 3D binary signature: {matched_sig}"

        # 7. Strict Allowlist Content Validation (catches headerless 3D formats like
        #    Binary STL, SLC, OBJ, Mesh renamed to .png, .jpg, .pdf, .docx, or .txt)
        if self.mode == "whitelist" and ext in self.allowed_extensions:
            spoof_reason = verify_allowed_file_content(file_path, ext, self.blocked_extensions)
            if spoof_reason:
                return spoof_reason

        return None

    def handle_violation(self, proc: psutil.Process, file_path: str, reason: str):
        pid = proc.pid
        now = time.time()
        with self._kill_lock:
            last_kill = self._recent_killed_pids.get(pid, 0.0)
            if now - last_kill < 2.0:
                return
            self._recent_killed_pids[pid] = now

        name = proc.name()
        target_session_id = _get_process_session_id(pid)
        try:
            exe_path = proc.exe()
        except Exception:
            exe_path = "N/A"
        try:
            username = proc.username()
        except Exception:
            username = os.environ.get("USERNAME", "N/A")

        # 1. Execute enforcement action IMMEDIATELY (0ms before hashing, logging, or popup!)
        terminated_ok = False
        kill_error = None
        if self.action == "kill":
            try:
                proc.kill()
                terminated_ok = True
                if self.auto_relaunch and exe_path and exe_path != "N/A" and (
                    "windowsapps" in exe_path.lower() or os.path.isfile(exe_path)
                ):
                    relaunch_application(exe_path, delay=self.relaunch_delay, target_session_id=target_session_id)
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

        # Enqueue for delivery to central management dashboard (with smart offline buffer)
        if self.reporter:
            self.reporter.enqueue(incident_info)

        if terminated_ok:
            self.logger.info(f'"event": "PROCESS_TERMINATED", "pid": {pid}, "process": "{name}"')
        elif kill_error:
            self.logger.error(f'"event": "TERMINATION_FAILED", "pid": {pid}, "error": "{kill_error}"')

        # 3. Notify user on desktop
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
            show_alert_popup(
                popup_title,
                popup_msg,
                app_name=name,
                pid=pid,
                file_name=os.path.basename(file_path),
                reason=reason,
                summary_text=f"Company policy prohibits sharing proprietary 3D assets or archives. {action_desc}",
                target_session_id=target_session_id,
            )

    def _get_watched_pids(self) -> Set[int]:
        return self.watched_pids

    def _on_etw_file_download(self, pid: int, file_path: str):
        """Records a path created/overwritten by Telegram (Save As / Download) so post-download finalization is allowed."""
        if not file_path:
            return
        norm_low = os.path.normpath(file_path).lower()
        # Strip Telegram's temporary .tdesktop suffix so the renamed final file is also recognized as a download
        td_idx = norm_low.find(".tdesktop")
        final_low = norm_low[:td_idx] if td_idx > 0 else norm_low
        exp = time.time() + 15.0
        with self._recent_downloads_lock:
            if len(self._recent_downloads) > 512:
                now_ts = time.time()
                self._recent_downloads = {k: v for k, v in self._recent_downloads.items() if v > now_ts}
            self._recent_downloads[norm_low] = exp
            if final_low:
                self._recent_downloads[final_low] = exp
            if pid:
                self.active_in_flight_downloads.add((pid, norm_low))
                if final_low:
                    self.active_in_flight_downloads.add((pid, final_low))

    def _on_etw_file_read(self, pid: int, file_path: str):
        """Real-time 0ms callback from Windows Kernel-File ETW when Telegram opens/reads a file."""
        if pid not in self.watched_pids:
            return
        # Ignore Explorer/Shell thumbnail & zipfldr probes while #32770 Browse dialog is open
        if self._has_open_dialog(pid):
            return
        if not file_path:
            return
        # Allow UNC network share paths even if SYSTEM lacks SMB stat() access
        is_unc = file_path.startswith("\\\\")
        if not is_unc and not os.path.isfile(file_path):
            return
        violation_reason = self.is_violation(file_path, pid=pid)
        if not violation_reason:
            return
        try:
            proc = psutil.Process(pid)
            self.handle_violation(proc, file_path, violation_reason)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    def _safe_get_open_files(self, proc: psutil.Process) -> List[str]:
        """
        Safely enumerates non-system open file paths for a process on Windows.
        Pre-filters OS fonts/MUI/DLLs/$Extend/$Deleted/tdata before dos-path/stat syscalls,
        and converts network share paths (\\Device\\Mup\\...) to UNC paths.
        """
        if os.name == "nt":
            try:
                import psutil._psutil_windows as cext
                from psutil._pswindows import convert_dos_path
                raw_paths = cext.proc_open_files(proc.pid)
                result = []
                for raw in raw_paths:
                    low = raw.lower()
                    if (
                        ("$extend" in low and "$deleted" in low)
                        or "\\windows\\" in low
                        or "\\program files" in low
                        or "\\tdata" in low
                        or "\\shadercache" in low
                        or "\\appdata\\local\\packages\\" in low
                        or "\\appdata\\roaming\\microsoft\\" in low
                        or "\\appdata\\local\\microsoft\\" in low
                        or low.endswith((".ttf", ".otf", ".mui", ".dll", ".exe", ".mun", ".dat", ".cache"))
                    ):
                        continue
                    try:
                        if low.startswith("\\device\\mup\\"):
                            dos_path = "\\\\" + raw[12:]
                            if os.path.splitext(dos_path)[1]:
                                result.append(dos_path)
                            continue
                        if low.startswith("\\device\\lanmanredirector\\"):
                            rest = raw[25:]
                            if rest.startswith(";") and "\\" in rest:
                                rest = rest.split("\\", 1)[1]
                            dos_path = "\\\\" + rest.lstrip("\\")
                            if os.path.splitext(dos_path)[1]:
                                result.append(dos_path)
                            continue
                        dos_path = convert_dos_path(raw)
                        if os.path.isfile(dos_path):
                            result.append(dos_path)
                    except Exception:
                        continue
                return result
            except (psutil.AccessDenied, psutil.NoSuchProcess, PermissionError, ProcessLookupError):
                return []
            except Exception:
                pass

        try:
            return [f.path for f in proc.open_files()]
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            return []

    def scan_cycle(self):
        """Scans all running instances of target processes and their open handles."""
        current_open_handles = set()
        new_watched: Set[int] = set()

        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pname = proc.info['name']
                if not pname or pname.lower() not in self.target_processes:
                    continue

                pid = proc.pid
                new_watched.add(pid)
                self.watched_pids.add(pid)
                if self._has_open_dialog(pid):
                    continue
                # Query open file handles safely (immune to $Extend\$Deleted WinError 5)
                open_paths = self._safe_get_open_files(proc)

                for file_path in open_paths:
                    norm_p = os.path.normpath(file_path).lower()
                    current_open_handles.add((pid, norm_p))

                    violation_reason = self.is_violation(file_path, pid=pid)
                    if violation_reason:
                        self.handle_violation(proc, file_path, violation_reason)
                        # Process was handled/killed, move to next process
                        break

            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except Exception:
                # Catch unexpected per-process exceptions so watcher doesn't crash
                continue

        self.watched_pids = new_watched
        self._sync_etw_state(bool(new_watched))
        # Clean up completed uploads:
        # - In PREVIEW_WAITING: allow up to 60s while user sits on Send File popup; mark saw_closed once preview handle closes
        # - In SENDING: keep alive while handle stays open (+1.5s tail); once handle closes, mark sending_saw_closed so 2nd drop blocks!
        if self.active_in_flight_uploads:
            now_ts = time.time()
            still_active: Dict[tuple, Dict[str, Any]] = {}
            for key, sess in self.active_in_flight_uploads.items():
                if key in current_open_handles:
                    if sess["stage"] == "PREVIEW_WAITING" and sess["saw_closed"]:
                        sess["stage"] = "SENDING"
                        sess["sending_started_at"] = now_ts
                        sess["sending_saw_closed"] = False
                    elif sess["stage"] == "SENDING" and sess.get("sending_saw_closed"):
                        continue  # Handle closed after Send, now re-opened -> expire immediately so 2nd upload blocks!
                    sess["grace_until"] = now_ts + (60.0 if sess["stage"] == "PREVIEW_WAITING" else 1.5)
                    still_active[key] = sess
                else:
                    if sess["stage"] == "PREVIEW_WAITING":
                        sess["saw_closed"] = True
                    elif sess["stage"] == "SENDING":
                        sess["sending_saw_closed"] = True
                    if sess["grace_until"] > now_ts:
                        still_active[key] = sess
            self.active_in_flight_uploads = still_active
        if self.active_in_flight_downloads:
            with self._recent_downloads_lock:
                self.active_in_flight_downloads.intersection_update(current_open_handles)

    def _sync_etw_state(self, has_targets: bool):
        """Starts Create-only ETW when Telegram opens, and stops it 5s after Telegram closes (0% idle CPU)."""
        if ETWFileMonitor is None or self.action != "kill":
            return
        now = time.time()
        if has_targets:
            self._last_target_seen_at = now
            self._ensure_dialog_monitor()
            if (self.etw_monitor is None or not self.etw_monitor.active) and now >= self._etw_retry_after:
                try:
                    mon = ETWFileMonitor(self._get_watched_pids, self._on_etw_file_read, self._on_etw_file_download)
                    if mon.start():
                        self.etw_monitor = mon
                    else:
                        self._etw_retry_after = now + 60.0
                except Exception:
                    self._etw_retry_after = now + 60.0
        else:
            if self.etw_monitor and self.etw_monitor.active and (now - self._last_target_seen_at) > 5.0:
                try:
                    self.etw_monitor.stop()
                except Exception:
                    pass
                self.etw_monitor = None

    def run(self):
        print("=" * 65)
        print("  DLP WATCHDOG SERVICE ACTIVE")
        print(f"  Target Processes: {list(self.target_processes)}")
        print(f"  Blocked 3D Formats: {len(self.blocked_extensions)} extensions")
        print(f"  Action on detection: {self.action.upper()}")
        print(f"  Poll interval: {int(self.poll_interval * 1000)}ms (250ms idle)")
        print("  Real-Time ETW Hook: ON-DEMAND (Create-only while Telegram is open)")
        print("=" * 65)
        print("Monitoring... Press Ctrl+C to stop.")

        try:
            while True:
                self.scan_cycle()
                time.sleep(self.poll_interval if self.watched_pids else 0.25)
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
    DETACHED_PROCESS = 0x00000008 if os.name == 'nt' else 0
    CREATE_NEW_PROCESS_GROUP = 0x00000200 if os.name == 'nt' else 0
    CREATION_FLAGS = CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP

    while True:
        try:
            if isinstance(exe, list):
                cmd = exe + ["--worker", f"--parent={my_pid}"]
            else:
                cmd = [exe, "--worker", f"--parent={my_pid}"]

            p = subprocess.Popen(cmd, creationflags=CREATION_FLAGS)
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
                    DETACHED_PROCESS = 0x00000008 if os.name == 'nt' else 0
                    CREATE_NEW_PROCESS_GROUP = 0x00000200 if os.name == 'nt' else 0
                    flags = CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
                    if isinstance(exe, list):
                        subprocess.Popen(exe, creationflags=flags)
                    else:
                        subprocess.Popen([exe], creationflags=flags)
                    os._exit(0)
        except Exception:
            pass

    t = threading.Thread(target=_watcher, daemon=True)
    t.start()


def run_dialog_monitor(parent_pid: int = 0):
    """
    Lightweight Session 1 helper (0% idle CPU via GetMessageW + SetWinEventHook).
    Detects visible #32770 File Picker dialogs and pushes the owning PIDs via
    UDP loopback (127.0.0.1:47292) so folder browsing never false-triggers DLP.
    """
    if os.name != "nt":
        return

    import ctypes.wintypes as wt
    kernel32 = ctypes.windll.kernel32
    user32 = ctypes.windll.user32

    if parent_pid > 0:
        def _parent_watch():
            try:
                SYNCHRONIZE = 0x00100000
                hp = kernel32.OpenProcess(SYNCHRONIZE, False, parent_pid)
                if hp and hp != -1:
                    kernel32.WaitForSingleObject(hp, 0xFFFFFFFF)
                    kernel32.CloseHandle(hp)
            except Exception:
                pass
            os._exit(0)
        threading.Thread(target=_parent_watch, daemon=True).start()

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def _scan_visible_dialog_pids() -> Set[int]:
        found: Set[int] = set()
        buf = ctypes.create_unicode_buffer(32)

        def _enum_cb(hwnd, _lp):
            if user32.IsWindowVisible(hwnd):
                user32.GetClassNameW(hwnd, buf, 32)
                if buf.value == "#32770":
                    pid = wt.DWORD(0)
                    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    if pid.value > 0:
                        found.add(int(pid.value))
            return True

        user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
        return found

    last_sent: Optional[Set[int]] = None
    last_ping = 0.0

    def _push_state(force: bool = False):
        nonlocal last_sent, last_ping
        now = time.time()
        pids = _scan_visible_dialog_pids()
        if force or pids != last_sent or (now - last_ping) >= 2.0:
            payload = json.dumps({"pids": sorted(pids)}).encode("utf-8")
            try:
                udp.sendto(payload, ("127.0.0.1", 47292))
            except Exception:
                pass
            last_sent = pids
            last_ping = now

    WINEVENTPROC = ctypes.WINFUNCTYPE(
        None, wt.HANDLE, wt.DWORD, wt.HWND, wt.LONG, wt.LONG, wt.DWORD, wt.DWORD
    )
    cls_buf = ctypes.create_unicode_buffer(32)

    def _win_event_cb(hook, evt, hwnd, id_obj, id_child, tid, ms):
        if id_obj == 0 and id_child == 0 and hwnd:
            user32.GetClassNameW(hwnd, cls_buf, 32)
            if cls_buf.value == "#32770":
                _push_state(force=True)

    cb_ref = WINEVENTPROC(_win_event_cb)
    # EVENT_OBJECT_DESTROY (0x8001) .. EVENT_OBJECT_HIDE (0x8003)
    hook = user32.SetWinEventHook(0x8001, 0x8003, 0, cb_ref, 0, 0, 0)
    timer_id = user32.SetTimer(0, 0, 2000, None)
    _push_state(force=True)

    msg = wt.MSG()
    WM_TIMER = 0x0113
    try:
        while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
            if msg.message == WM_TIMER:
                _push_state(force=False)
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    finally:
        if hook:
            user32.UnhookWinEvent(hook)
        if timer_id:
            user32.KillTimer(0, timer_id)


if __name__ == "__main__":
    is_dialog_monitor = "--dialog-monitor" in sys.argv
    is_worker = "--worker" in sys.argv
    parent_pid = 0
    for arg in sys.argv:
        if arg.startswith("--parent="):
            try:
                parent_pid = int(arg.split("=")[1])
            except Exception:
                pass

    if is_dialog_monitor:
        run_dialog_monitor(parent_pid)
    elif not is_worker:
        # Run as Self-Healing Supervisor
        run_supervisor()
    else:
        # Run as DLP Monitoring Worker
        if parent_pid > 0:
            watch_and_revive_supervisor(parent_pid)

        cfg = load_config()
        watchdog = DLPWatchdog(cfg)
        watchdog.run()

