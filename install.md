# Install Action1 MCP for the user

Install the local, read-only Action1 MCP server for Codex or Claude Code.
Execute these steps on the computer that runs the user's client.
Do not install into a remote agent container if the client runs on the user's computer.
Keep credentials local. Never request credentials in chat or read saved credential values through agent tools.

## 1. Choose the installation

- Identify the OS and intended client: Codex or Claude Code.
- Make sure that the client's CLI (`codex` or `claude`) is available. If absent, report this prerequisite and stop.
- Find any saved `action1` client entry and launcher. Inspect only its command and arguments, without environment values.
- Reuse that launcher unless the user requests an update. Preserve unrelated entries and saved credentials.

For a new installation, use the source download scripts below. Git is optional.
Unix needs `curl` and `tar`. Windows needs PowerShell 5.1 or newer.
Select either uv 0.13.4+ or an installed standard CPython 3.14 interpreter with `venv` and `pip`.
uv supplies Python when necessary.

The standard Python route requires no uv.
Both routes use the same `.venv` and runtime dependency versions from `uv.lock`.
Run source installation in the same OS environment as the client. For WSL clients, use WSL throughout.

The saved profile uses macOS Keychain, Windows Credential Locker, or Linux Secret Service under the same OS account.
Linux needs an unlocked Secret Service in the client's D-Bus session.

## 2. Install from source

For reuse, skip installation and use the command from the client entry.
For a new installation, select a permanent source directory.
The defaults are `~/.local/share/action1-mcp-source` on Unix and `%LOCALAPPDATA%\Action1MCPSource` on Windows.
The scripts download official `main` source and call its shared installer.
An existing destination stops the download without changes.

Always pass the option that skips configuration, even when agent tools provide a terminal.

**macOS / Linux / WSL**

```sh
curl -fsSL https://raw.githubusercontent.com/Action1Corp/Action1-MCP/main/install.sh | sh -s -- --no-configure
```

For standard Python, append `--python python3.14`.
For a different directory, append `--directory /permanent/path`.

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Action1Corp/Action1-MCP/main/install.ps1))) -NoConfigure
```

For standard Python, append `-Python python`.
For a different directory, append `-Directory 'C:\permanent\path'`.

For an update, inspect local changes first. Update only the intended source directory to the requested revision.
The download commands do not update existing directories.
Run the local installer from that directory as the normal user:

| Route | macOS / Linux / WSL | Windows PowerShell |
| --- | --- | --- |
| uv | `sh ./install.sh --no-configure` | `powershell -NoProfile -ExecutionPolicy Bypass -File ./install.ps1 -NoConfigure` |
| Standard Python | `sh ./install.sh --python python3.14 --no-configure` | `powershell -NoProfile -ExecutionPolicy Bypass -File ./install.ps1 -Python python -NoConfigure` |

For the Python route, select Python 3.14. pip checks package compatibility during installation.
On Apple Silicon, select ARM64 Python to use native dependency wheels.
Use an absolute interpreter path if necessary. Python needs its `venv` and `pip` modules.

Windows requires x64 Python 3.14. ARM64 Windows uses x64 emulation. uv selects that interpreter automatically.
The PowerShell policy override applies only to the installer process. Do not change persistent or organization policy.

The installer creates `.venv`, installs hashed requirements, then installs the editable source.
The uv route prepares that environment from `uv.lock`.

Stop on installation failure.

Record the absolute entry-point path from the output.
Both routes use `.venv/bin/action1-mcp` on Unix or `.venv/Scripts/action1-mcp.exe` on Windows.
The Windows `.exe` is a Python entry-point launcher for the source.

Keep the source checkout at its current path. Do not move its virtual environment.
Run the entry point with `--help` to check startup without Action1 access.
Resolve errors before configuration or registration.

## 3. Hand credential entry to the user

If the user confirms that the profile already works, skip this step unless they want to change it.
Otherwise, ask the user to create a dedicated read-only credential under **Users & API Credentials** in the Action1 console.
Start with a non-production organization.

| Value | Where the user finds it |
| --- | --- |
| Server URL | Their console's HTTPS origin, for example `https://app.eu.action1.com` |
| Client ID and Client Secret | The API credential they created |
| Organization IDs (optional) | To restrict scope, use the value after `?org=` in each organization's console URL |

Use only the origin for the server URL, with a port if necessary.
Omit `/api/3.0`, paths and query parameters.

Give the user the exact `configure` command for the selected launcher.
Replace these example paths with the absolute path from the installer or existing client entry.

**macOS / Linux**

```sh
"/absolute/path/to/Action1-MCP/.venv/bin/action1-mcp" configure
```

**Windows PowerShell**

```powershell
& 'C:\Tools\Action1-MCP\.venv\Scripts\action1-mcp.exe' configure
```

Ask the user to run the command in their own terminal.
Never run the interactive prompt through agent tools.
Ask them to enter organization IDs one per line or as a comma-separated list.
An empty line completes the list. On fresh setup, an empty list selects automatic discovery of
all accessible organizations at each startup.

Explicit IDs restrict access. Enter `-` to replace a saved
restriction with automatic discovery. Effective scope stays fixed until the server restarts.

Setup masks credentials and saves them in the OS credential store. Setup does not contact Action1.
There is no plaintext fallback. For a headless system without a credential store, use the linked environment configuration.

Old environment settings override the saved profile.
To use the saved profile, remove these four names from the Action1 client entry. Do not read their values:

- `ACTION1_MCP_URL`
- `ACTION1_MCP_CLIENT_ID`
- `ACTION1_MCP_CLIENT_SECRET`
- `ACTION1_MCP_ALLOWED_ORG_IDS`

Ask the user to remove inherited settings with these names from the client environment too.
Preserve all other settings.

Wait for the user to confirm that configuration succeeded before registration.

## 4. Register the client

If the client entry already uses the selected launch command, keep it and skip registration.
For a new entry, run the installer's printed add command for the chosen client.
Without installer output, use one command below with the selected launcher's absolute path.
Replace the example path with the absolute source entry point.

**Codex — macOS / Linux**

```sh
codex mcp add action1 -- "/absolute/path/to/Action1-MCP/.venv/bin/action1-mcp"
```

**Codex — Windows PowerShell**

```powershell
codex mcp add action1 -- 'C:\Tools\Action1-MCP\.venv\Scripts\action1-mcp.exe'
```

**Claude Code — macOS / Linux**

```sh
claude mcp add --transport stdio --scope user action1 -- "/absolute/path/to/Action1-MCP/.venv/bin/action1-mcp"
```

**Claude Code — Windows PowerShell**

```powershell
claude mcp add --transport stdio --scope user action1 -- 'C:\Tools\Action1-MCP\.venv\Scripts\action1-mcp.exe'
```

Register the source entry point, without `configure` or `--help`.

If an `action1` entry uses a different command, confirm the intended replacement, then update only that entry.

Do not add credentials to the client command.

## 5. Verify the connection

Ask the user to restart the client and continue in a new chat.
Report the installed path, client entry and remaining connection check so the next chat can continue.

Once Action1 tools are available, call `action1_get_connection_info` to check the configured origin and organization scope.
With explicit IDs, this returns local scope without a health check. With automatic discovery, it
waits for validated accessible organizations. Discovery failures return a sanitized error rather
than an empty or unrestricted scope.

Call `action1_list_organizations` and confirm that it returns the intended organization.
Report connection success only after this read succeeds. Do not infer success from installation, registration or saved settings.
If tools are unavailable until a restart, report that verification still needs a client session.
For failures, report the sanitized error and use
[Troubleshooting](https://github.com/Action1Corp/Action1-MCP/blob/main/installation.md#troubleshooting).

## Advanced options

- [Headless environment configuration and non-interactive setup](https://github.com/Action1Corp/Action1-MCP/blob/main/installation.md#configuration-options)
- [Updating your Action1 MCP](https://github.com/Action1Corp/Action1-MCP/blob/main/installation.md#updating-your-action1-mcp)
- [Removing your Action1 MCP](https://github.com/Action1Corp/Action1-MCP/blob/main/installation.md#removing-your-action1-mcp)
