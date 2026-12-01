# Action1 MCP

Connect Codex or Claude Code to Action1 to investigate endpoint, patching, and security questions using natural language.
Action1 MCP runs locally and gives your assistant read-only access to Action1 data.
It cannot deploy software or change Action1 data.

## Before you begin

This guide is for Action1 administrators and IT specialists who already use Codex or Claude Code. You should:

- Know your Action1 organizations and have permission to create a read-only Action1 API credential.
- Be comfortable with commands in a terminal.
- Start with a non-production organization.

## Quick start

### 1. Ask your agent to install Action1 MCP

Give your agent this prompt:

> Install Action1 MCP using https://raw.githubusercontent.com/Action1Corp/Action1-MCP/main/install.md

The agent checks prerequisites, installs the server, and gives you a command to configure access in your own terminal.

### 2. Configure Action1 access

1. In the Action1 console, create a dedicated read-only credential under **Users & API Credentials**.
2. In your own terminal, run the configuration command supplied by the agent. You will need to provide:

- Your console's HTTPS origin, for example `https://app.eu.action1.com`, without paths or query parameters.
- The credential's Client ID and Client Secret.
- Organization IDs allowed to access. To get the ID, in Action1 console, copy the value after `?org=` in the organization's URL.

NOTE: If you leave the organization IDs list empty during the initial setup, then each time the MCP server starts, it will select all organizations your credential can access.

3. When Action1 access is configured successfully, notify your agent so it can register the Action1 MCP server with your client.

### 3. Check the connection

1. After your agent confirms registration, restart Codex or Claude Code.
2. Open a new chat. Enter:

> Use Action1 to list the organizations I can access.

3. Verify the output.

- If you specified organization IDs during setup, check that the returned list contains only those organizations. 

- If you left the list empty, expect all organizations accessible to your Action1 credential.

If the Action1 tools are unavailable or the request fails, see [Troubleshooting](installation.md#troubleshooting).

For manual installation, advanced configuration, updates, removal, or troubleshooting, see the
[installation guide](installation.md).
