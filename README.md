# ssh-mcp

A Model Context Protocol (MCP) server written in Go that exposes SSH, SFTP and
`ssh-copy-id` functionality to MCP-compatible clients (Claude Desktop, VS Code,
etc).

The server owns a dedicated SSH key pair (generated on first run) and uses it
to authenticate against remote hosts. The private key never leaves the server
process.

## Features

- `ssh_exec` — run a command on a remote host and capture stdout / stderr / exit code.
- `ssh_copy_id` — append the server's public key to the remote `~/.ssh/authorized_keys`
  (one-time password authentication is used for this call only).
- `sftp_list` — list a remote directory.
- `sftp_stat` — stat a remote file.
- `sftp_read` — read a remote text file.
- `sftp_write` — write content to a remote file.
- `sftp_upload` — upload a local file to the remote host.
- `sftp_download` — download a remote file to the local filesystem.
- `sftp_mkdir` — create a remote directory (with parents).
- `sftp_remove` — remove a remote file or directory.
- `sftp_rename` — rename / move a remote path.
- `key_show_public` — print the server's public key (paste into another host's
  `authorized_keys` if you don't want to use `ssh_copy_id`).
- `key_regenerate` — regenerate the server's key pair (destructive).

## Key storage

By default keys live in:

- Linux / macOS: `~/.ssh-mcp/id_ed25519` (+ `.pub`)
- Windows: `%USERPROFILE%\.ssh-mcp\id_ed25519`

Override the directory with the `SSH_MCP_KEY_DIR` environment variable.

A 256-bit Ed25519 key is generated automatically on first launch.

## Codex plugin

This repository is a Codex plugin package. Its manifest lives at
`.codex-plugin/plugin.json`, and `.mcp.json` starts the bundled MCP server over
stdio.

The plugin requires Go 1.23 or newer on the machine running Codex. Codex starts
the server from the installed plugin directory with:

```bash
go run ./cmd/ssh-mcp serve
```

When launched as a plugin, the managed SSH key is stored under the plugin's
writable data directory (`${PLUGIN_DATA}/keys`) instead of the source or plugin
cache directory.

To test it through a local marketplace, place this repository at
`<marketplace-root>/plugins/ssh-mcp`, add the entry below to
`<marketplace-root>/.agents/plugins/marketplace.json`, then install the
marketplace and plugin with the Codex CLI.

```json
{
  "name": "ssh-mcp-dev",
  "interface": {
    "displayName": "SSH MCP Development"
  },
  "plugins": [
    {
      "name": "ssh-mcp",
      "source": {
        "source": "local",
        "path": "./plugins/ssh-mcp"
      },
      "policy": {
        "installation": "AVAILABLE",
        "authentication": "ON_INSTALL"
      },
      "category": "Engineering"
    }
  ]
}
```

```bash
codex plugin marketplace add <marketplace-root>
codex plugin add ssh-mcp@ssh-mcp-dev
```

Start a new Codex task after installing so the MCP tools are loaded.

## Build

```bash
go build -o ssh-mcp ./cmd/ssh-mcp
```

## Command-line usage

The same binary doubles as a small CLI, so you can install the server's key on a
host without going through an MCP client:

```bash
# Run the MCP server over stdio (default — this is what your MCP client calls).
ssh-mcp
ssh-mcp serve

# Install the managed public key on a remote host (like ssh-copy-id).
# You are prompted for the remote password (no echo).
ssh-mcp copy-id alice@server.example.com
ssh-mcp copy-id -p 2222 alice@server.example.com
ssh-mcp copy-id -u alice -H server.example.com -p 2222

# Print the managed public key (paste it into authorized_keys yourself).
ssh-mcp show-key

ssh-mcp version
ssh-mcp help
```

`copy-id` reads the remote password from (in order): the `SSH_MCP_PASSWORD`
environment variable, standard input when `--password-stdin` is given or stdin
is not a terminal, or an interactive no-echo prompt. The password is used only
for that single connection and is never stored. If no user is given (neither
`user@host` nor `-u`), the local `$USER` is assumed.

The CLI shares ssh-mcp's managed key pair and key storage, so a key installed
via `ssh-mcp copy-id` works immediately with the `ssh_exec` and `sftp_*` tools.

## MCP client config

Add to your MCP client config (example for Claude Desktop):

```json
{
  "mcpServers": {
    "ssh": {
      "command": "C:/path/to/ssh-mcp.exe"
    }
  }
}
```

## Security notes

- The `ssh_copy_id` tool accepts a password parameter. Treat it as a secret —
  call it manually and avoid logging the call arguments.
- Host keys are verified using the user's `~/.ssh/known_hosts` file when
  present; unknown hosts are added on first connect (TOFU). Set
  `SSH_MCP_STRICT_HOST_KEY=1` to refuse unknown hosts instead.
