import os
import subprocess
import sys

import pytest


def test_windows_masked_input_preserves_alt_characters_and_restores_console_after_cancel() -> None:
    if sys.platform != "win32":
        pytest.skip("Requires a native Windows console")

    program = r"""
import ctypes
import io
import sys
import threading
from ctypes import wintypes

from action1_mcp.windows_terminal import masked_input

console = ctypes.WinDLL("kernel32", use_last_error=True)
console.GetStdHandle.argtypes = [wintypes.DWORD]
console.GetStdHandle.restype = wintypes.HANDLE
console.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
console.WriteConsoleInputW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                     ctypes.POINTER(wintypes.DWORD)]

class Key(ctypes.Structure):
    _fields_ = [("down", wintypes.BOOL), ("repeat", wintypes.WORD), ("virtual_key", wintypes.WORD),
                ("scan", wintypes.WORD), ("character", wintypes.WCHAR), ("control", wintypes.DWORD)]

class Event(ctypes.Union):
    _fields_ = [("key", Key), ("padding", ctypes.c_byte * 16)]

class Input(ctypes.Structure):
    _fields_ = [("kind", wintypes.WORD), ("event", Event)]

sys.stdin = sys.__stdin__ = open("CONIN$", encoding="utf-8")
import msvcrt
handle = msvcrt.get_osfhandle(sys.stdin.fileno())
before = wintypes.DWORD()
assert console.GetConsoleMode(handle, ctypes.byref(before))

def run(characters):
    ready = threading.Event()
    failures = []
    class Output(io.StringIO):
        def flush(self):
            ready.set()
    output = Output()
    def write():
        try:
            assert ready.wait(5)
            events = []
            for character, down, virtual_key, control in characters:
                event = Input()
                event.kind = 1
                event.event.key = Key(down, 1, virtual_key, 0, character, control)
                events.append(event)
            records = (Input * len(events))(*events)
            written = wintypes.DWORD()
            assert console.WriteConsoleInputW(handle, records, len(records), ctypes.byref(written))
            assert written.value == len(records)
        except BaseException as error:
            failures.append(error)
    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    try:
        return masked_input("Credential: ", stream=output, echo_char="*"), output.getvalue()
    finally:
        writer.join(5)
        assert not writer.is_alive() and not failures
        after = wintypes.DWORD()
        assert console.GetConsoleMode(handle, ctypes.byref(after))
        assert after.value == before.value

typed = lambda text: [(character, True, 0, 0) for character in text]
alt_at = [("\0", True, 18, 2), ("\0", True, 102, 2), ("\0", False, 102, 2),
          ("\0", True, 100, 2), ("\0", False, 100, 2), ("@", False, 18, 0)]
expected = "api-key-test@action1.com"
value, output = run(typed("api-key-test") + alt_at + typed("action1.coX\bm\r"))
assert value == expected
assert expected not in output and "\b \b" in output
assert output.count("*") == len(expected) + 1
value, output = run(typed(expected + "\r"))
assert value == expected and expected not in output
try:
    run(typed("partial\x03"))
except KeyboardInterrupt:
    pass
else:
    raise AssertionError("Ctrl+C must cancel masked input")
"""
    startup = subprocess.STARTUPINFO()
    startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    result = subprocess.run(
        [sys.executable, "-c", program],
        env=os.environ,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        creationflags=subprocess.CREATE_NEW_CONSOLE,
        startupinfo=startup,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout == b""
