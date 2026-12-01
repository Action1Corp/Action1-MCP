import base64
import json
import os
import runpy
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_exported_dependencies_match_the_authoritative_lock() -> None:
    result = subprocess.run(
        [
            "uv",
            "export",
            "--locked",
            "--offline",
            "--no-dev",
            "--no-emit-project",
            "--no-header",
            "--no-annotate",
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert (ROOT / "requirements.lock").read_text(encoding="utf-8") == result.stdout


@pytest.fixture
def source(tmp_path: Path) -> Path:
    root = tmp_path / "source space's ü"
    for name in ("install.sh", "install.ps1", ".python-version", "scripts/install.py"):
        destination = root / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    return root


@pytest.fixture
def installation(source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    if os.name == "nt":
        pytest.skip("Shell fixture runs on Unix")
    tools = tmp_path / "tools"
    tools.mkdir()
    launcher = tools / "action1-mcp"
    launcher.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALL_LOG"\nexit "${CONFIGURE_EXIT:-0}"\n'
    )
    launcher.chmod(0o755)
    uv = tools / "uv"
    uv.write_text(
        "#!/bin/sh\nset -eu\n"
        '[ "${FAIL_SYNC:-no}" != yes ] || exit 9\n'
        'mkdir -p "$UV_PROJECT_ENVIRONMENT/bin"\n'
        'cp "$TEST_LAUNCHER" "$UV_PROJECT_ENVIRONMENT/bin/action1-mcp"\n',
        encoding="utf-8",
    )
    uv.chmod(0o755)
    for name, value in {
        "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
        "CALL_LOG": str(tmp_path / "calls"),
        "TEST_LAUNCHER": str(launcher),
    }.items():
        monkeypatch.setenv(name, value)
    return source


def invoke_installer(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *arguments: str,
    terminal: bool = False,
) -> tuple[int, str]:
    script = str(root / "scripts/install.py")
    monkeypatch.setattr(sys, "argv", [script, "--uv", *arguments])
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        monkeypatch.setattr(stream, "isatty", lambda: terminal)
    with pytest.raises(SystemExit) as stopped:
        runpy.run_path(script, run_name="__main__")
    assert isinstance(stopped.value.code, int)
    output = capsys.readouterr()
    return stopped.value.code, output.out + output.err


def test_source_installer_prints_usable_quoted_commands(
    installation: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = invoke_installer(installation, monkeypatch, capsys, "--no-configure")
    assert code == 0, output
    calls = Path(os.environ["CALL_LOG"])
    assert not calls.exists()
    configure = next(line.strip() for line in output.splitlines() if line.endswith(" configure"))
    subprocess.run(["sh", "-c", configure], check=True)
    assert calls.read_text() == "configure\n"
    assert "codex mcp add action1 -- " in output
    assert "claude mcp add --transport stdio --scope user action1 -- " in output


def test_source_installer_stops_before_setup_when_sync_fails(
    installation: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("FAIL_SYNC", "yes")
    code, output = invoke_installer(installation, monkeypatch, capsys)
    assert code != 0
    assert not (installation / ".venv").exists()
    assert not Path(os.environ["CALL_LOG"]).exists()
    assert "Connect one client" not in output


def test_terminal_source_installation_respects_skip_and_retains_environment_after_cancel(
    installation: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def install(*arguments: str) -> str:
        code, output = invoke_installer(
            installation, monkeypatch, capsys, *arguments, terminal=True
        )
        assert code == 0, output
        return output

    calls = Path(os.environ["CALL_LOG"])
    launcher = installation / ".venv/bin/action1-mcp"
    assert "Configure in your own terminal" in install("--no-configure")
    assert not calls.exists()
    assert "Configure in your own terminal" not in install()
    assert calls.read_text() == "configure\n"
    assert "Configure in your own terminal" not in install()
    assert calls.read_text() == "configure\nconfigure\n"
    monkeypatch.setenv("CONFIGURE_EXIT", "130")
    cancelled = install()
    assert launcher.is_file()
    assert "configuration was not saved" in cancelled
    assert "Configure in your own terminal" in cancelled


@pytest.mark.parametrize("session", ["terminal", "headless", "skip"])
def test_piped_installer_uses_the_controlling_terminal_when_configuration_is_enabled(
    installation: Path, session: str
) -> None:
    Path(os.environ["TEST_LAUNCHER"]).write_text(
        "#!/bin/sh\nset -eu\n[ -t 0 ] && [ -t 1 ] && [ -t 2 ]\n"
        'read -r value\nprintf "%s\\n" "$value" >> "$CALL_LOG"\n'
    )
    command = [sys.executable, str(installation / "scripts/install.py"), "--uv"]
    if session == "skip":
        command.append("--no-configure")
    if session == "headless":
        result = subprocess.run(
            command, input=b"", capture_output=True, start_new_session=True, timeout=15
        )
        assert result.returncode == 0, result.stderr
        assert b"Configure in your own terminal" in result.stdout
    else:
        program = """
import os, pty, sys
status = pty.spawn(["sh", "-c", 'printf "" | "$@"', "installer", *sys.argv[1:]])
sys.exit(os.waitstatus_to_exitcode(status))
"""
        result = subprocess.run(
            [sys.executable, "-c", program, *command],
            input=b"configuration input\n",
            capture_output=True,
            timeout=15,
        )
        assert result.returncode == 0, result.stderr
    calls = Path(os.environ["CALL_LOG"])
    if session == "terminal":
        assert calls.read_text() == "configuration input\n"
    else:
        assert not calls.exists()


@pytest.mark.parametrize("failure", ["interpreter", "dependencies"])
def test_python_installation_stops_before_configuration_on_failure(
    source: Path, failure: str
) -> None:
    windows = sys.platform == "win32"
    if windows and sysconfig.get_platform() != "win-amd64" and failure == "dependencies":
        pytest.skip("Windows installation requires x64 Python")
    root = source
    installer = "install.ps1" if windows else "install.sh"
    interpreter = sys.executable
    if failure == "interpreter":
        interpreter = str(root / "missing-python")
    else:
        (root / "requirements.lock").write_text("unavailable-action1-test-dependency==1\n")
    if windows:
        command = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(root / installer),
            "-Python",
            interpreter,
            "-NoConfigure",
        ]
    else:
        command = ["sh", str(root / installer), "--python", interpreter, "--no-configure"]
    result = subprocess.run(
        command,
        env=os.environ | {"PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"},
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode != 0
    assert b"Connect one client" not in result.stdout
    environment_python = root / ".venv" / ("Scripts/python.exe" if windows else "bin/python")
    if failure == "interpreter":
        assert not environment_python.exists()
    else:
        assert environment_python.exists()
        launcher = root / ".venv" / ("Scripts/action1-mcp.exe" if windows else "bin/action1-mcp")
        assert not launcher.exists()


@pytest.fixture
def download_source(tmp_path: Path) -> Path:
    tree = tmp_path / "Action1-MCP-main"
    (tree / "scripts").mkdir(parents=True)
    shutil.copyfile(ROOT / ".python-version", tree / ".python-version")
    (tree / "scripts/install.py").write_text(
        "import json, sys\nfrom pathlib import Path\n"
        'print(json.dumps({"root": str(Path(__file__).resolve().parents[1]), '
        '"uv": "--uv" in sys.argv, "skip": "--no-configure" in sys.argv}))\n'
    )
    return tree


def streamed_install(
    source: Path,
    download_source: Path,
    destination: Path,
    *,
    python: bool,
    fail_download: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    bundle = shutil.make_archive(
        str(download_source.parent / "download"),
        "zip" if os.name == "nt" else "gztar",
        root_dir=download_source.parent,
        base_dir=download_source.name,
    )
    environment = os.environ | {
        "TEST_PYTHON": sys.executable,
        "SOURCE_ARCHIVE": bundle,
        "FAIL_DOWNLOAD": "yes" if fail_download else "no",
        "HOME": str(download_source.parent),
        "LOCALAPPDATA": str(download_source.parent),
        "INSTALL_SCRIPT": str(source / "install.ps1"),
        "INSTALL_DESTINATION": str(destination),
        "INSTALL_METHOD": "python" if python else "uv",
    }
    if os.name == "nt":
        script = r"""
$ErrorActionPreference = 'Stop'
function Invoke-WebRequest {
    param($Uri, $OutFile, [switch]$UseBasicParsing)
    if ($env:FAIL_DOWNLOAD -eq 'yes') { throw 'Download failed' }
    Copy-Item -LiteralPath $env:SOURCE_ARCHIVE -Destination $OutFile
}
function uv {
    $index = [array]::IndexOf($args, 'python')
    & $env:TEST_PYTHON @($args[($index + 1)..($args.Length - 1)])
    $global:LASTEXITCODE = $LASTEXITCODE
}
$code = Get-Content -Raw -LiteralPath $env:INSTALL_SCRIPT
if ($env:INSTALL_METHOD -eq 'python') {
    & ([scriptblock]::Create($code)) -Directory $env:INSTALL_DESTINATION `
        -Python $env:TEST_PYTHON -NoConfigure
} else {
    $code | iex
}
Write-Output 'RETURNED'
"""
        encoded = base64.b64encode(script.encode("utf-16le")).decode()
        command = ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
        content = None
    else:
        tools = source.parent / "download-tools"
        tools.mkdir()
        for name, text in {
            "curl": '[ "$FAIL_DOWNLOAD" != yes ] || exit 22\n'
            'while [ "$1" != -o ]; do shift; done\ncp "$SOURCE_ARCHIVE" "$2"\n',
            "uv": 'while [ "$1" != python ]; do shift; done\nshift\nexec "$TEST_PYTHON" "$@"\n',
        }.items():
            executable = tools / name
            executable.write_text("#!/bin/sh\nset -eu\n" + text)
            executable.chmod(0o755)
        environment["PATH"] = str(tools) + os.pathsep + environment.get("PATH", "")
        command = ["sh"]
        if python:
            command += [
                "-s",
                "--",
                "--directory",
                str(destination),
                "--python",
                sys.executable,
                "--no-configure",
            ]
        content = (source / "install.sh").read_bytes()
    return subprocess.run(
        command, input=content, env=environment, capture_output=True, check=False, timeout=30
    )


@pytest.mark.parametrize("python", [False, True], ids=["uv", "python"])
def test_streamed_installer_downloads_source_and_delegates_setup(
    source: Path, download_source: Path, tmp_path: Path, python: bool
) -> None:
    destination = tmp_path / "installed source's ü"
    if not python:
        destination = tmp_path / (
            "Action1MCPSource" if os.name == "nt" else ".local/share/action1-mcp-source"
        )
    result = streamed_install(source, download_source, destination, python=python)
    assert result.returncode == 0, result.stderr
    lines = result.stdout.decode("utf-8-sig").splitlines()
    report = json.loads(next(line for line in lines if line.startswith("{")))
    assert report == {
        "root": str(destination.resolve()),
        "uv": not python,
        "skip": python or os.name == "nt",
    }
    assert (destination / "scripts/install.py").is_file()
    if os.name == "nt":
        assert "RETURNED" in lines


@pytest.mark.parametrize("failure", ["existing-directory", "download", "missing-installer"])
def test_streamed_installer_preserves_destination_on_acquisition_failure(
    source: Path, download_source: Path, tmp_path: Path, failure: str
) -> None:
    destination = tmp_path / "installation"
    if failure == "existing-directory":
        destination.mkdir()
        (destination / "keep.txt").write_text("untouched")
    elif failure == "missing-installer":
        (download_source / "scripts/install.py").unlink()
    result = streamed_install(
        source, download_source, destination, python=True, fail_download=failure == "download"
    )
    assert result.returncode != 0
    assert not result.stdout.startswith(b'{"root"')
    if failure == "existing-directory":
        assert (destination / "keep.txt").read_text() == "untouched"
        assert list(destination.iterdir()) == [destination / "keep.txt"]
    else:
        assert not destination.exists()
