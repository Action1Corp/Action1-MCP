"""Masked Unicode console input, including characters entered with Alt+numpad."""

import ctypes
import sys
from ctypes import wintypes
from getpass import GetPassWarning
from typing import TextIO

ENABLE_PROCESSED_INPUT = 0x0001
ENABLE_LINE_INPUT = 0x0002
ENABLE_ECHO_INPUT = 0x0004
ENABLE_VIRTUAL_TERMINAL_INPUT = 0x0200


def masked_input(prompt: str, *, stream: TextIO, echo_char: str) -> str:
    if sys.platform != "win32":
        raise GetPassWarning("Windows console input is unavailable")

    import msvcrt

    console = ctypes.WinDLL("kernel32", use_last_error=True)
    console.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    console.GetConsoleMode.restype = wintypes.BOOL
    console.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    console.SetConsoleMode.restype = wintypes.BOOL
    console.ReadConsoleW.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    console.ReadConsoleW.restype = wintypes.BOOL
    handle = msvcrt.get_osfhandle(sys.stdin.fileno())
    mode = wintypes.DWORD()
    if not console.GetConsoleMode(handle, ctypes.byref(mode)):
        raise GetPassWarning("Secure console input is unavailable")
    disabled = (
        ENABLE_PROCESSED_INPUT
        | ENABLE_LINE_INPUT
        | ENABLE_ECHO_INPUT
        | ENABLE_VIRTUAL_TERMINAL_INPUT
    )
    if not console.SetConsoleMode(handle, mode.value & ~disabled):
        raise GetPassWarning("Secure console input is unavailable")

    def read_character() -> str:
        character = ctypes.create_unicode_buffer(1)
        count = wintypes.DWORD()
        if not console.ReadConsoleW(handle, character, 1, ctypes.byref(count), None):
            raise GetPassWarning("Secure console input failed")
        if count.value == 0:
            raise EOFError
        return character[0]

    try:
        stream.write(prompt)
        stream.flush()
        characters: list[str] = []
        while True:
            character = read_character()
            if "\ud800" <= character <= "\udbff":
                character = (
                    (character + read_character())
                    .encode("utf-16-le", errors="surrogatepass")
                    .decode("utf-16-le")
                )
            match character:
                case "\r" | "\n":
                    stream.write("\n")
                    stream.flush()
                    return "".join(characters)
                case "\x03":
                    raise KeyboardInterrupt
                case "\x04" | "\x1a":
                    raise EOFError
                case "\b" | "\x7f":
                    if characters:
                        characters.pop()
                        stream.write("\b \b")
                case _:
                    characters.append(character)
                    stream.write(echo_char)
            stream.flush()
    except OSError, UnicodeError:
        raise GetPassWarning("Secure console input failed") from None
    finally:
        if not console.SetConsoleMode(handle, mode.value):
            raise GetPassWarning("Console input mode could not be restored")
