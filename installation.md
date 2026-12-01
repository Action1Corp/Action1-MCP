# Manual installation and advanced configuration

Use this guide to install Action1 MCP yourself, change settings, update or remove an installation, or troubleshoot setup.
For agent-assisted installation, use the [quick start](README.md#quick-start).

## Before you begin

This guide is for Action1 administrators and IT specialists who already use Codex or Claude Code. You should:

- Know your Action1 organizations and have permission to create a read-only Action1 API credential.
- Be comfortable with commands in a terminal.
- Start with a non-production organization. 

## Installation prerequisites

Make sure the following prerequisites are met:
- Your AI client is installed on the same target computer where you plan to install Action1 MCP server. Client registration uses its command-line tool: `codex` or `claude`.
- For installation, you will need to use the same OS account as your AI client.
- For Unix, `curl` and `tar` utilities are required. 
- For Windows, PowerShell 5.1 or newer is required.
- Git is optional.

- Make sure the required Python software is installed. Depending on your preferred installation method:

    - **uv:** Install [uv](https://docs.astral.sh/uv/getting-started/installation/) 0.13.4 or newer. It supplies Python and dependencies.
    - **Standard Python:** Install CPython 3.14 with `venv` and `pip`. This route does not require uv.

- For WSL, perform all installation steps inside WSL, running the client’s command-line tool.

The Action1 MCP source files will be donwloaded by the installer.

## 1. Prepare Action1 access

1. In the Action1 console, under **Users & API Credentials** create a dedicated read-only credential.

2. Collect the following values. You will enter them in your terminal when the installer starts configuration in Step 2.


| Value | Where to find it | Details|
| --- | --- |---|
| Server URL | Your console's HTTPS origin, for example `https://app.eu.action1.com` | Omit API paths and query parameters.
| Client ID and Client Secret|The API credential you created in Action1 console| |
| Organization IDs (optional) | The value after `?org=` in each organization's console URL |To limit access to a specific organization, collect its organization ID. If you leave the organization IDs list empty during initial configuration, Action1 MCP selects all organizations your credential can access each time it starts.


The server detects the supported API automatically and prefers 4.0. Restart the MCP connection after an account migration.


## 2. Install from source

**Tip:** You can download and inspect the setup script for your operating system before running it. The setup scripts do not change your AI client’s settings.

1. Using the same operating-system account as your AI client, run the corresponding command for your operating system and preferred installation method: 

**macOS / Linux / WSL — uv**

```sh
curl -fsSL https://raw.githubusercontent.com/Action1Corp/Action1-MCP/main/install.sh | sh
```

**macOS / Linux / WSL — existing Python installation**

```sh
curl -fsSL https://raw.githubusercontent.com/Action1Corp/Action1-MCP/main/install.sh | sh -s -- --python python3.14
```

**Windows PowerShell — uv**

```powershell
irm https://raw.githubusercontent.com/Action1Corp/Action1-MCP/main/install.ps1 | iex
```

**Windows PowerShell — existing Python installation**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Action1Corp/Action1-MCP/main/install.ps1))) -Python python

```

For PowerShell options, use the scriptblock command above with `-Directory 'C:\permanent\path'`.

**Important!** The download requires a new directory. An attempt to install to existing destination stops installation without applying any changes.

3. To perform a local checkout or to extract source archive, run its installer directly:

| Route | macOS / Linux / WSL | Windows PowerShell |
| --- | --- | --- |
| uv | `sh ./install.sh` | `powershell -NoProfile -ExecutionPolicy Bypass -File ./install.ps1` |
| Installed Python 3.14 | `sh ./install.sh --python python3.14` | `powershell -NoProfile -ExecutionPolicy Bypass -File ./install.ps1 -Python python` |

- Use a Python 3.14 executable. Package metadata defines the required version range.
- On Apple Silicon, select ARM64 Python to use native dependency wheels. Use its absolute executable path if the command on PATH selects another version.
- On Windows, use x64 Python, including on ARM64 Windows through x64 emulation. The uv installer selects x64 automatically because the locked dependencies provide Windows x64 wheels.

**NOTE:** The local PowerShell commands override script policy only for that process. They do not change persistent execution policy. Organization policy still takes precedence.

Consider the following:

- Both installation methods create `.venv` in the source directory and display the the path to the Action1 MCP executable:
    - uv uses `uv.lock`. 
    - The Python route uses `venv` and `pip`, with hashed dependencies from `requirements.lock`. That requirements file derives from `uv.lock`.

- Both installation methods install the source in editable mode. Installation runs code from the source directory, which must remain in place for configuration and client use.

- On Windows, Python installation creates an `action1-mcp.exe` launcher inside `.venv`. This launcher starts the Python source.

4. The setup scripts start local configuration when a terminal is available, including the Unix pipe command. (Unix configuration uses the controlling terminal when stdin belongs to the script pipe.)

5. Enter the values you prepared on Step 1. 
- An empty organization list selects all accessible organizations at each startup.
- Explicit IDs allow access to these organizations only. 

6. Setup masks the access credentials and saves the profile in your OS credential store, without connecting to Action1. You will verify access after connecting your client.

**TIP:** If setup fails or you cancel it, you can use the printed `configure` command to resume.


<details>
<summary>Manual installation</summary>

Run the commands for one route from the source directory.

**uv**

```sh
uv sync --locked --no-dev
```

**Standard Python — macOS / Linux / WSL**

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -m pip install --no-deps --editable .
```

**Standard Python — Windows PowerShell**

Use the x64 Python 3.14 executable, or its absolute path:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps --editable .
```

Then use the environment entry point below. No environment activation is necessary.

</details>

## 3. Connect your client

Register Action1 MCP with Codex or Claude Code so the application can use its tools.
**NOTE:** If Action1 MCP is already registered, run `codex mcp list` or `claude mcp list` to inspect its configuration. Check the executable path before replacing the registration. Preserve settings for other MCP servers.

1. Make sure Action1 access is configured.
2. Select the corresponding command from the examples below for your AI client and operating system.
3. Replace the example executable path `Action1-MCP` with the absolute path displayed by the installer. Keep the quotation marks around the path. 
4. Run the command in your terminal using the same OS account you used for installation. 

**NOTE:** If you previously configured Action1 MCP using environment variables, those settings take precedence over the profile saved during configuration. To use the saved profile, follow the instructions under [Configuration options](#configuration-options).

### Example commands

**Codex — macOS / Linux / WSL**

```sh
codex mcp add action1 -- "/absolute/path/to/Action1-MCP/.venv/bin/action1-mcp"
```

**Codex — Windows PowerShell**

```powershell
codex mcp add action1 -- 'C:\Tools\Action1-MCP\.venv\Scripts\action1-mcp.exe'
```

**Claude Code — macOS / Linux / WSL**

```sh
claude mcp add --transport stdio --scope user action1 -- "/absolute/path/to/Action1-MCP/.venv/bin/action1-mcp"
```

**Claude Code — Windows PowerShell**

```powershell
claude mcp add --transport stdio --scope user action1 -- 'C:\Tools\Action1-MCP\.venv\Scripts\action1-mcp.exe'
```
5. Registration does not check Action1 access. So, after the registration completes, proceed to Step 4 below to restart your client and verify the connection.


## 4. Check the connection

1. Restart Codex or Claude Code.
2. Open a new chat and enter:

> Use Action1 to list my allowed organizations.

Verify the output:

   - If you specified organization IDs during configuration, check that the returned list contains only those organizations.
   - If you left the organization IDs list empty, expect all organizations accessible to your Action1 credential.

If Action1 MCP returns the expected organization list, the connection to Action1 is working.

**NOTE:** Startup validation rejects a profile whose configured credential and organization settings provide access to no organizations.

## Updating your Action1 MCP

1. Close Codex or Claude Code.
2. Update the source using the method that matches your installation:
- Git installation: Update your existing source directory to the version you want to use.
- Downloaded source: Replace the source with the version you want to use, keeping the source directory at the same absolute path. Recreate its .venv environment.
3. Restart Codex or Claude Code.
4. Repeat [Step 4](#4-check-the-connection) to verify Action1 access.

The commands that download and run the installer create new installations. They cannot update an existing installation directory.

Do not copy a .venv environment between directories or computers.

## Changing configuration settings

To change your saved settings or replace the Client Secret:

1. Follow the instructions under [Configure manually or resume setup](#configuration-options) to start configuration.
2. At each prompt, enter a new value or press Enter to keep the saved value.

   For organization IDs:
   - Enter replacement IDs to specify which organizations Action1 MCP can access.
   - Press Enter at the initial prompt to keep the saved organization selection.
   - Enter `-` to select all organizations your credential can access each time Action1 MCP starts.

3. After configuration finishes successfully, restart Codex or Claude Code.
4. Follow [Check the connection](#4-check-the-connection) to verify access and the organization selection.

When you run configuration again, your saved values appear as defaults. Press Enter to keep a saved value.

## Removing your Action1 MCP


1. Close Codex or Claude Code.
2. If you want to delete the locally saved Action1 MCP configuration and credentials, run the Action1 MCP executable with the `forget` command before deleting the installation.   Replace the example path below with your installed executable's absolute path.

   **macOS / Linux / WSL**

   ```   "/absolute/path/to/Action1-MCP/.venv/bin/action1-mcp" forget```


   **Windows PowerShell**

`& 'C:\Tools\Action1-MCP\.venv\Scripts\action1-mcp.exe' forget`


3. Remove the Action1 MCP registration from your client:
- Codex: `codex mcp remove action1`
- Claude Code: `claude mcp remove --scope user action1`

4. Preserve any personal files or local changes you need, then delete the Action1 MCP source directory, including its `.venv` directory.

5. In the Action1 console, revoke the API credential if no other integration uses it.


## Troubleshooting


### Installation and configuration
| Problem | Action |
| --- | --- |

|The terminal cannot find `uv`, `python`, `codex`, or `claude` |Install the required tool or use its absolute executable path. See [Installation prerequisites](#installation-prerequisites).|
The Python command runs a version other than 3.14|Use the absolute path to a Python 3.14 executable. Check the platform-specific Python requirements before retrying installation.
|Installation stops because the destination directory already exists|For a new installation, choose a new directory. To update an existing installation, follow [Updating your Action1 MCP](#updating-your-action1-mcp).
Installation fails while creating the Python environment or installing dependencies| Read the installer’s error message. Check the Python version and architecture, availability of `venv` and `pip` when using an existing Python installation, and network access.|
The operating system’s credential store is unavailable| Unlock the credential store. On headless Linux, follow the environment-configuration instructions under [Configuration options](#configuration-options).


### Client connection and Action1 access

| Problem | Action |
| --- | --- |
| Action1 tools do not appear in Codex or Claude Code | Inspect the action1 registration. Confirm that its executable path matches the installed Action1 MCP executable, then restart the application. |
| Action1 rejects the credentials | Check the server URL, Client ID, and Client Secret. The URL must contain only the HTTPS origin and an optional port, without paths or query parameters. |
| An organization is inaccessible or an operation is denied | Check the configured organization IDs and the API credential’s read permissions. |


### Updates, migration, and removal

| Problem | Suggested action |
|---|---|
| The source directory was moved and Action1 MCP no longer starts | Recreate `.venv` at the new location using the local installer, then update the client registration with the new executable path. |
| The client still launches the earlier binary installation | Update the executable path in the `action1` registration to use the new installation. |
| The source installation cannot use the earlier saved configuration | Follow [Configuration options](#configuration-options) to configure access again. Check that installation and client execution use the same operating-system account. |
| Action1 MCP remains registered after removal | Inspect the registration. For Claude Code, check whether it was registered with a scope different from the documented `user` scope. |

### How to skip interactive configuration?

For scripted or agent-assisted installations, add `--no-configure` on macOS, Linux, or WSL, or `-NoConfigure` in PowerShell. This installs Action1 MCP without starting interactive configuration.

For example:

```sh
sh ./install.sh --python python3.14 --no-configure
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ./install.ps1 -Python python -NoConfigure
```
Before connecting your client, configure Action1 access using the manual configuration instructions or environment variables as explained in [Configuration options](#configuration-options).


## Configuration options

Choose the configuration method that fits your environment:

| Method | When to use it |
| --- | --- |
| [Interactive configuration](#interactive-configuration) | Enter or change settings in your terminal and save them in your operating system's credential store. |
| [Environment variables](#environment-variables) | Supply settings through the client configuration or environment, including on headless systems without an available credential store. |
| [Non-interactive configuration](#non-interactive-configuration) | Save a complete configuration in your operating system's credential store without answering interactive prompts. |

Interactive and non-interactive configuration save a profile in macOS Keychain, Windows Credential Locker, or Linux Secret Service under your operating-system account. These methods do not fall back to storing the profile in a plaintext file if the credential store is unavailable.

If any of the four Action1 MCP configuration variables listed under [Environment variables](#environment-variables) is present in the environment, Action1 MCP uses environment settings instead of the saved profile. It does not combine the two methods.

### Interactive configuration

To enter settings, change saved values, or resume an interrupted configuration:

1. In your own terminal, run the command for your operating system. Use the same operating-system account as your AI client. Replace the example executable path with the absolute path displayed by the installer.

   **macOS / Linux / WSL**

   ```sh
   "/absolute/path/to/Action1-MCP/.venv/bin/action1-mcp" configure
   ```

   **Windows PowerShell**

   ```powershell
   & 'C:\Tools\Action1-MCP\.venv\Scripts\action1-mcp.exe' configure
   ```

2. Enter the values collected in [Prepare Action1 access](#1-prepare-action1-access). When changing an existing configuration, press Enter at a prompt to keep its saved value.
3. Specify which organizations Action1 MCP can access:

   - Enter organization IDs one per line or as a comma-separated list. Press Enter on a blank line to finish entering IDs.
   - During initial configuration, leave the organization IDs list empty to select all organizations your credential can access.
   - When changing an existing configuration, press Enter at the initial organization-ID prompt to keep the saved selection. Enter replacement IDs to change the selection, or enter `-` to select all accessible organizations.

4. After configuration finishes successfully, restart Codex or Claude Code if Action1 MCP is already registered. Follow [Check the connection](#4-check-the-connection) to verify access and the organization selection. For a new installation, first follow [Connect your client](#3-connect-your-client).

When automatic discovery is selected, Action1 MCP determines the accessible organizations each time it starts. That selection remains unchanged until Action1 MCP restarts. The discovered IDs are not saved in the profile. If you specify organization IDs, access remains limited to those IDs within the credential's permissions.

Configuration saves your settings without connecting to Action1. Verify access after connecting your client.

On Linux, this method requires an unlocked Secret Service in the same D-Bus session. For a headless system without an available credential store, use [Environment variables](#environment-variables).

### Environment variables

Environment-based configuration does not use the saved profile in your operating system's credential store.

Set the following variables in your MCP client registration's `env` map:

| Environment variable | Value |
| --- | --- |
| `ACTION1_MCP_URL` | Required. Your console's HTTPS origin, for example `https://app.eu.action1.com`, without paths or query parameters. Include a port if necessary. |
| `ACTION1_MCP_CLIENT_ID` | Required. The API credential's Client ID. |
| `ACTION1_MCP_CLIENT_SECRET` | Required. The API credential's Client Secret. |
| `ACTION1_MCP_ALLOWED_ORG_IDS` | Optional. Organization IDs that specify which organizations Action1 MCP can access, separated by commas or supplied as a JSON array. |

If any of these four variables is present, Action1 MCP reads configuration only from environment variables. You must provide the server URL, Client ID, and Client Secret; missing values are not taken from the saved profile.

To select all organizations accessible to the credential at startup, omit `ACTION1_MCP_ALLOWED_ORG_IDS` or set it to `[]`. Do not include blank organization IDs or use `all` as a value.

See the [Codex](https://developers.openai.com/codex/mcp/) or [Claude Code](https://code.claude.com/docs/en/mcp) configuration reference for the `env` format. Keep files containing credentials private to your account: use `chmod 600` on Unix or **Properties > Security** on Windows. Do not paste credentials into chat.

To change settings or replace the Client Secret, update the relevant environment values and restart Codex or Claude Code. Follow [Check the connection](#4-check-the-connection) to verify access.

To switch to the saved profile:

1. Remove all four Action1 MCP configuration variables from the client registration and from any environment that supplies them to the client. This includes variables inherited from the terminal or process that starts the client. Preserve unrelated settings.
2. If you have not saved a profile, follow [Interactive configuration](#interactive-configuration) or [Non-interactive configuration](#non-interactive-configuration).
3. Restart Codex or Claude Code and follow [Check the connection](#4-check-the-connection).

### Non-interactive configuration

Use this method to save configuration in your operating system's credential store without answering interactive prompts. Run the Action1 MCP executable under the same operating-system account as your AI client.

Non-interactive configuration replaces the complete saved profile. It does not reuse saved values or environment settings as defaults.

1. Run the Action1 MCP executable with `configure --help` to view the available options.
2. Prepare a `configure` command with all required options:

   | Option | Value |
   | --- | --- |
   | `--url` | Your console's HTTPS origin. |
   | `--client-id` | The API credential's Client ID. |
   | `--client-secret-stdin` | Reads the Client Secret from standard input. Supply one secret line through a pipe. |

3. Include `--org-id` for each organization you want to allow. Repeat the option for multiple organizations. If you omit `--org-id`, the saved profile selects automatic discovery of all accessible organizations at each startup; it does not save a snapshot of the current IDs.
4. Run the command, supplying the Client Secret through standard input as described above.
5. After configuration finishes successfully, restart Codex or Claude Code if Action1 MCP is already registered, then follow [Check the connection](#4-check-the-connection). For a new installation, first follow [Connect your client](#3-connect-your-client).

Invalid input leaves the existing saved profile unchanged.

The alternative `--client-secret` option exposes the secret in process arguments and shell history. Use `--client-secret-stdin` to avoid placing the secret in command arguments.

Environment variables still take precedence when Action1 MCP starts. To use this saved profile, remove the four Action1 MCP configuration variables as described under [Environment variables](#environment-variables).
