"""Prepare the source environment and guide local configuration and client setup."""

import argparse
import os
import shlex
import subprocess
import sys
import sysconfig
from contextlib import nullcontext
from pathlib import Path
from typing import Literal

WINDOWS = sys.platform == "win32"


class Options(argparse.Namespace):
    uv: bool
    no_configure: bool


def environment_program(root: Path, name: Literal["python", "action1-mcp"]) -> Path:
    directory = "Scripts" if WINDOWS else "bin"
    filename = f"{name}.exe" if WINDOWS else name
    return root / ".venv" / directory / filename


def prepare_environment(root: Path, use_uv: bool) -> None:
    if WINDOWS and sysconfig.get_platform() != "win-amd64":
        raise ValueError("Use x64 Python on Windows.")

    environment = root / ".venv"
    python = str(environment_program(root, "python"))
    if use_uv:
        commands = [["uv", "sync", "--locked", "--no-dev", "--python", sys.executable]]
    else:
        commands = [
            [sys.executable, "-m", "venv", str(environment)],
            [python, "-m", "pip", "install", "--require-hashes", "-r", "requirements.lock"],
            [python, "-m", "pip", "install", "--no-deps", "--editable", "."],
        ]
    for command in commands:
        subprocess.run(
            command,
            cwd=root,
            check=True,
            env=os.environ | {"UV_PROJECT_ENVIRONMENT": str(environment)},
        )


def configure(launcher: Path, enabled: bool) -> bool:
    if not enabled:
        return False
    terminal = nullcontext()
    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        if WINDOWS:
            return False
        try:
            terminal = open("/dev/tty", "r+b", buffering=0)
        except OSError:
            return False
    try:
        with terminal as stream:
            configured = (
                subprocess.run(
                    [str(launcher), "configure"],
                    stdin=stream,
                    stdout=stream,
                    stderr=stream,
                    check=False,
                ).returncode
                == 0
            )
    except KeyboardInterrupt, OSError:
        configured = False
    if not configured:
        print("Installation complete; configuration was not saved.", file=sys.stderr)
    return configured


def print_next_steps(root: Path, launcher: Path, configured: bool) -> None:
    quoted = "'" + str(launcher).replace("'", "''") + "'" if WINDOWS else shlex.quote(str(launcher))
    print(f"Source environment ready. Keep this source directory at: {root}")
    if not configured:
        prefix = "& " if WINDOWS else ""
        print(f"Configure in your own terminal:\n  {prefix}{quoted} configure")
    print(f"Connect one client:\n  codex mcp add action1 -- {quoted}")
    print(f"  claude mcp add --transport stdio --scope user action1 -- {quoted}")
    print(
        "Restart your client. Ask: List my allowed organizations, then show up to five endpoints."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uv", action="store_true")
    parser.add_argument("--no-configure", action="store_true")
    options = parser.parse_args(namespace=Options())
    root = Path(__file__).resolve().parents[1]
    launcher = environment_program(root, "action1-mcp")
    try:
        prepare_environment(root, options.uv)
        if not launcher.is_file():
            raise ValueError("Source environment has no Action1 MCP entry point.")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Action1 MCP installation failed: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    configured = configure(launcher, not options.no_configure)
    print_next_steps(root, launcher, configured)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
