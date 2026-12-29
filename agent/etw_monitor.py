"""
Real-Time Windows ETW (Event Tracing for Windows) File-Open Monitor
-------------------------------------------------------------------
Uses Microsoft-Windows-Kernel-File ({EDD08927-9CC4-4E65-B970-C2560FB5C289})
to intercept file-open (CreateFile) events at 0ms latency.

Why this is needed alongside open_files() polling:
- Modern WebView2 / UWP apps (like Microsoft Store WhatsApp Desktop) read
  dragged/dropped files into browser RAM (Blob) in < 5ms and close the OS
  handle immediately, before a 50ms open_files() poll can catch them.
- ETW receives the CreateFile event directly from the Windows kernel with the
  exact PID and file path, even for AppContainer processes and 1ms reads.
- Pure Python ctypes (advapi32.dll + kernel32.dll); zero external dependencies.
- Requires Administrator or NT AUTHORITY\\SYSTEM privileges (which RuntimeBrokerHost
  has when installed). Gracefully no-ops if run without elevation.
"""

import ctypes
import ctypes.wintypes as wt
import os
import threading
import time
import uuid
from typing import Callable, Dict, Optional, Set

# Windows ETW Constants
WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING = 0x10000000
EVENT_TRACE_CONTROL_STOP = 1
EVENT_TRACE_CONTROL_FLUSH = 3
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_CONTROL_CODE_DISABLE_PROVIDER = 0
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
TRACE_LEVEL_INFORMATION = 4
KERNEL_FILE_KEYWORD_CREATE = 0x0080
EVENT_ID_FILE_CREATE = 12
FILE_DIRECTORY_FILE = 0x00000001
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_OPEN_REPARSE_POINT = 0x00200000
FILE_SHARE_DELETE = 0x00000004
# High 8 bits of CreateOptions = NT CreateDisposition:
# 0=SUPERSEDE, 1=OPEN(OPEN_EXISTING -> Upload/Read), 2=CREATE(CREATE_NEW),
# 3=OPEN_IF(OPEN_ALWAYS -> Qt QIODevice::WriteOnly Download!), 4=OVERWRITE, 5=OVERWRITE_IF
DOWNLOAD_CREATE_DISPOSITIONS = {0, 2, 3, 4, 5}
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

# {EDD08927-9CC4-4E65-B970-C2560FB5C289} Microsoft-Windows-Kernel-File
KERNEL_FILE_GUID_BYTES = uuid.UUID("EDD08927-9CC4-4E65-B970-C2560FB5C289").bytes_le


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wt.ULONG),
        ("ProviderId", wt.ULONG),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", GUID),
        ("ClientContext", wt.ULONG),
        ("Flags", wt.ULONG),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER),
        ("BufferSize", wt.ULONG),
        ("MinimumBuffers", wt.ULONG),
        ("MaximumBuffers", wt.ULONG),
        ("MaximumFileSize", wt.ULONG),
        ("LogFileMode", wt.ULONG),
        ("FlushTimer", wt.ULONG),
        ("EnableFlags", wt.ULONG),
        ("AgeLimit", ctypes.c_long),
        ("NumberOfBuffers", wt.ULONG),
        ("FreeBuffers", wt.ULONG),
        ("EventsLost", wt.ULONG),
        ("BuffersWritten", wt.ULONG),
        ("LogBuffersLost", wt.ULONG),
        ("RealTimeBuffersLost", wt.ULONG),
        ("LoggerThreadId", wt.HANDLE),
        ("LogFileNameOffset", wt.ULONG),
        ("LoggerNameOffset", wt.ULONG),
    ]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wt.USHORT),
        ("HeaderType", wt.USHORT),
        ("Flags", wt.USHORT),
        ("EventProperty", wt.USHORT),
        ("ThreadId", wt.ULONG),
        ("ProcessId", wt.ULONG),
        ("TimeStamp", ctypes.c_int64),
        ("ProviderId", GUID),
        ("EventDescriptor_Id", wt.USHORT),
        ("EventDescriptor_Version", ctypes.c_ubyte),
        ("EventDescriptor_Channel", ctypes.c_ubyte),
        ("EventDescriptor_Level", ctypes.c_ubyte),
        ("EventDescriptor_Opcode", ctypes.c_ubyte),
        ("EventDescriptor_Task", wt.USHORT),
        ("EventDescriptor_Keyword", ctypes.c_uint64),
        ("KernelTime", wt.ULONG),
        ("UserTime", wt.ULONG),
        ("ActivityId", GUID),
    ]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ProcessorNumber", ctypes.c_ubyte),
        ("Alignment", ctypes.c_ubyte),
        ("LoggerId", wt.USHORT),
    ]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EVENT_HEADER),
        ("BufferContext", ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", wt.USHORT),
        ("UserDataLength", wt.USHORT),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", wt.WORD), ("wMonth", wt.WORD), ("wDayOfWeek", wt.WORD), ("wDay", wt.WORD),
        ("wHour", wt.WORD), ("wMinute", wt.WORD), ("wSecond", wt.WORD), ("wMilliseconds", wt.WORD),
    ]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", ctypes.c_long),
        ("StandardName", wt.WCHAR * 32),
        ("StandardDate", SYSTEMTIME),
        ("StandardBias", ctypes.c_long),
        ("DaylightName", wt.WCHAR * 32),
        ("DaylightDate", SYSTEMTIME),
        ("DaylightBias", ctypes.c_long),
    ]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wt.ULONG),
        ("Version", wt.ULONG),
        ("ProviderVersion", wt.ULONG),
        ("NumberOfProcessors", wt.ULONG),
        ("EndTime", ctypes.c_int64),
        ("TimerResolution", wt.ULONG),
        ("MaximumFileSize", wt.ULONG),
        ("LogFileMode", wt.ULONG),
        ("BuffersWritten", wt.ULONG),
        ("LogInstanceGuid", GUID),
        ("LoggerName", wt.LPWSTR),
        ("LogFileName", wt.LPWSTR),
        ("TimeZone", TIME_ZONE_INFORMATION),
        ("BootTime", ctypes.c_int64),
        ("PerfFreq", ctypes.c_int64),
        ("StartTime", ctypes.c_int64),
        ("ReservedFlags", wt.ULONG),
        ("BuffersLost", wt.ULONG),
    ]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wt.LPWSTR),
        ("LoggerName", wt.LPWSTR),
        ("CurrentTime", ctypes.c_int64),
        ("BuffersRead", wt.ULONG),
        ("ProcessTraceMode", wt.ULONG),
        ("CurrentEvent", ctypes.c_ubyte * 88),  # EVENT_TRACE legacy padding
        ("LogfileHeader", TRACE_LOGFILE_HEADER),
        ("BufferCallback", ctypes.c_void_p),
        ("BufferSize", wt.ULONG),
        ("Filled", wt.ULONG),
        ("EventsLost", wt.ULONG),
        ("EventRecordCallback", EVENT_RECORD_CALLBACK),
        ("IsKernelTrace", wt.ULONG),
        ("Context", ctypes.c_void_p),
    ]


def build_device_drive_map() -> Dict[str, str]:
    """Maps \\Device\\HarddiskVolumeX -> C: etc. using QueryDosDeviceW."""
    mapping: Dict[str, str] = {}
    try:
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_unicode_buffer(1024)
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = f"{letter}:"
            res = kernel32.QueryDosDeviceW(drive, buf, 1024)
            if res > 0:
                dev = buf.value.lower()
                mapping[dev] = drive
    except Exception:
        pass
    return mapping


class ETWFileMonitor:
    """
    Subscribes to Microsoft-Windows-Kernel-File CreateFile events in real time.
    Calls `on_file_open(pid, dos_path)` only when `pid` is in `get_watched_pids()`.
    """

    SESSION_NAME = "DLP_Watchdog_KernelFile_Trace"

    def __init__(
        self,
        get_watched_pids: Callable[[], Set[int]],
        on_file_open: Callable[[int, str], None],
        on_file_create_write: Optional[Callable[[int, str], None]] = None,
    ):
        self.get_watched_pids = get_watched_pids
        self.on_file_open = on_file_open
        self.on_file_create_write = on_file_create_write
        self.device_map = build_device_drive_map()
        self.running = False
        self.active = False
        self.trace_handle = INVALID_PROCESSTRACE_HANDLE
        self.session_handle = ctypes.c_uint64(0)
        self._callback_ref = None
        self._thread: Optional[threading.Thread] = None

        self.advapi32 = ctypes.windll.advapi32
        self._setup_prototypes()

    def _setup_prototypes(self):
        self.advapi32.StartTraceW.argtypes = [
            ctypes.POINTER(ctypes.c_uint64), wt.LPCWSTR, ctypes.c_void_p
        ]
        self.advapi32.StartTraceW.restype = wt.ULONG

        self.advapi32.ControlTraceW.argtypes = [
            ctypes.c_uint64, wt.LPCWSTR, ctypes.c_void_p, wt.ULONG
        ]
        self.advapi32.ControlTraceW.restype = wt.ULONG

        self.advapi32.EnableTraceEx2.argtypes = [
            ctypes.c_uint64, ctypes.POINTER(GUID), wt.ULONG, ctypes.c_ubyte,
            ctypes.c_uint64, ctypes.c_uint64, wt.ULONG, ctypes.c_void_p
        ]
        self.advapi32.EnableTraceEx2.restype = wt.ULONG

        self.advapi32.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
        self.advapi32.OpenTraceW.restype = ctypes.c_uint64

        self.advapi32.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_uint64), wt.ULONG, ctypes.c_void_p, ctypes.c_void_p
        ]
        self.advapi32.ProcessTrace.restype = wt.ULONG

        self.advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
        self.advapi32.CloseTrace.restype = wt.ULONG

    def _alloc_properties(self) -> ctypes.Array:
        prop_size = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
        name_bytes = (len(self.SESSION_NAME) + 1) * 2
        total_size = prop_size + name_bytes + 64
        buf = (ctypes.c_ubyte * total_size)()
        props = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES)).contents
        props.Wnode.BufferSize = total_size
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        props.Wnode.ClientContext = 1
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING
        props.FlushTimer = 1
        props.BufferSize = 32
        props.MinimumBuffers = 2
        props.MaximumBuffers = 8
        props.LoggerNameOffset = prop_size
        return buf

    def _device_to_dos_path(self, raw_path: str) -> str:
        low = raw_path.lower()
        for dev, drive in self.device_map.items():
            if low.startswith(dev):
                return drive + raw_path[len(dev):]
        # Network shares (SMB / Mapped Drives): \Device\Mup\server\share\file.3dm -> \\server\share\file.3dm
        if low.startswith("\\device\\mup\\"):
            return "\\\\" + raw_path[12:]
        if low.startswith("\\device\\lanmanredirector\\"):
            rest = raw_path[25:]
            # Strip optional ;Z:00000000000xxxxx\ prefix
            if rest.startswith(";") and "\\" in rest:
                rest = rest.split("\\", 1)[1]
            return "\\\\" + rest.lstrip("\\")
        return raw_path

    def _handle_event(self, record_ptr):
        try:
            rec = record_ptr.contents
            if rec.EventHeader.EventDescriptor_Id != EVENT_ID_FILE_CREATE:
                return
            pid = rec.EventHeader.ProcessId
            watched = self.get_watched_pids()
            if pid not in watched:
                return

            # Parse FileIoCreate UserData (handles both Version 0 and Version 1 layouts):
            # v1 (Win10/11): Irp(ptr), FileObj(ptr), TTID(4), CreateOptions(4), FileAttr(4), ShareAccess(4), OpenPath
            # v0 (legacy):   Irp(ptr), ThreadId(ptr), FileObj(ptr), CreateOptions(4), FileAttr(4), ShareAccess(4), OpenPath
            ptr_size = ctypes.sizeof(ctypes.c_void_p)
            version = rec.EventHeader.EventDescriptor_Version
            if version == 0:
                opts_offset = ptr_size * 3
            else:
                opts_offset = (ptr_size * 2) + 4
            share_offset = opts_offset + 8
            path_offset = opts_offset + 12

            if not rec.UserData or rec.UserDataLength <= path_offset + 4:
                return

            create_opts = ctypes.c_uint32.from_address(rec.UserData + opts_offset).value
            if create_opts & FILE_DIRECTORY_FILE:
                return

            share_access = ctypes.c_uint32.from_address(rec.UserData + share_offset).value
            disposition = (create_opts >> 24) & 0xFF

            max_chars = (rec.UserDataLength - path_offset) // 2
            if max_chars <= 2:
                return
            raw_path = ctypes.wstring_at(rec.UserData + path_offset, max_chars).split("\x00", 1)[0]
            if not raw_path:
                return

            dos_path = self._device_to_dos_path(raw_path)

            # File creation/overwrite (Save As / Download) -> never an upload!
            if disposition in DOWNLOAD_CREATE_DISPOSITIONS or ".tdesktop" in dos_path.lower():
                if self.on_file_create_write:
                    self.on_file_create_write(pid, dos_path)
                return

            # Ignore Windows Open File Dialog / Explorer / zipfldr.dll folder-browsing probes:
            # - Shell icon/thumbnail/property probes set FILE_OPEN_REPARSE_POINT, omit
            #   FILE_NON_DIRECTORY_FILE, or open with FILE_SHARE_DELETE (ShareAccess == 7).
            # - Telegram Desktop (Qt QFile::open) opens selected/dropped files for upload with
            #   FILE_NON_DIRECTORY_FILE set, no FILE_OPEN_REPARSE_POINT, and ShareAccess = READ|WRITE (3).
            if create_opts & FILE_OPEN_REPARSE_POINT:
                return
            if not (create_opts & FILE_NON_DIRECTORY_FILE):
                return
            if share_access & FILE_SHARE_DELETE:
                return

            self.on_file_open(pid, dos_path)
        except Exception:
            pass

    def start(self) -> bool:
        """Attempts to start the ETW kernel trace session. Returns True if active."""
        if os.name != "nt":
            return False

        # Stop any stale session from a previous run
        stop_buf = self._alloc_properties()
        self.advapi32.ControlTraceW(0, self.SESSION_NAME, ctypes.byref(stop_buf), 1)

        start_buf = self._alloc_properties()
        status = self.advapi32.StartTraceW(
            ctypes.byref(self.session_handle), self.SESSION_NAME, ctypes.byref(start_buf)
        )
        if status != 0:
            # 5 = Access Denied (not running as Admin/SYSTEM)
            return False

        prov_guid = GUID.from_buffer_copy(KERNEL_FILE_GUID_BYTES)
        status = self.advapi32.EnableTraceEx2(
            self.session_handle,
            ctypes.byref(prov_guid),
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION,
            KERNEL_FILE_KEYWORD_CREATE,
            0,
            0,
            None,
        )
        if status != 0:
            self.stop()
            return False

        self._callback_ref = EVENT_RECORD_CALLBACK(self._handle_event)
        logfile = EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = self.SESSION_NAME
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._callback_ref

        self.trace_handle = self.advapi32.OpenTraceW(ctypes.byref(logfile))
        if self.trace_handle == INVALID_PROCESSTRACE_HANDLE:
            self.stop()
            return False

        self.running = True
        self.active = True
        self._thread = threading.Thread(target=self._process_loop, daemon=True)
        self._thread.start()
        self._flush_thread = threading.Thread(target=self._flush_loop, daemon=True)
        self._flush_thread.start()
        return True

    def _flush_loop(self):
        """Flushes ETW kernel buffers every 25ms so CreateFile callbacks fire immediately."""
        flush_buf = self._alloc_properties()
        while self.running:
            time.sleep(0.025)
            try:
                self.advapi32.ControlTraceW(
                    self.session_handle, None, ctypes.byref(flush_buf), EVENT_TRACE_CONTROL_FLUSH
                )
            except Exception:
                pass

    def _process_loop(self):
        handles = (ctypes.c_uint64 * 1)(self.trace_handle)
        self.advapi32.ProcessTrace(handles, 1, None, None)

    def stop(self):
        self.running = False
        self.active = False
        try:
            if self.trace_handle != INVALID_PROCESSTRACE_HANDLE:
                self.advapi32.CloseTrace(self.trace_handle)
                self.trace_handle = INVALID_PROCESSTRACE_HANDLE
        except Exception:
            pass
        try:
            stop_buf = self._alloc_properties()
            self.advapi32.ControlTraceW(0, self.SESSION_NAME, ctypes.byref(stop_buf), 1)
        except Exception:
            pass
