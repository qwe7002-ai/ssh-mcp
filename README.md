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

## Build

```bash
go build -o ssh-mcp ./cmd/ssh-mcp
```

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
