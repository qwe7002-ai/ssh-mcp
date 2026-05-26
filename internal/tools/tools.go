// Package tools wires SSH/SFTP operations into MCP tool handlers.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"golang.org/x/crypto/ssh"

	"github.com/qwe7002/ssh-mcp/internal/keys"
	"github.com/qwe7002/ssh-mcp/internal/sshclient"
)

// Register attaches every ssh-mcp tool to the given MCP server.
func Register(s *server.MCPServer, km *keys.Manager, dialer *sshclient.Dialer) {
	h := &handlers{km: km, dialer: dialer}

	s.AddTool(mcp.NewTool("ssh_exec",
		mcp.WithDescription("Run a shell command on a remote host over SSH using ssh-mcp's managed key."),
		mcp.WithString("host", mcp.Required(), mcp.Description("Remote hostname or IP.")),
		mcp.WithString("user", mcp.Required(), mcp.Description("SSH user.")),
		mcp.WithNumber("port", mcp.Description("SSH port. Default 22.")),
		mcp.WithString("command", mcp.Required(), mcp.Description("Command to execute.")),
		mcp.WithNumber("timeout_seconds", mcp.Description("Hard timeout for the command. Default 60.")),
	), h.sshExec)

	s.AddTool(mcp.NewTool("ssh_copy_id",
		mcp.WithDescription("Install ssh-mcp's public key into the remote user's ~/.ssh/authorized_keys. Requires a one-time password."),
		mcp.WithString("host", mcp.Required(), mcp.Description("Remote hostname or IP.")),
		mcp.WithString("user", mcp.Required(), mcp.Description("SSH user.")),
		mcp.WithNumber("port", mcp.Description("SSH port. Default 22.")),
		mcp.WithString("password", mcp.Required(), mcp.Description("Password for the remote user. Used only for this call; never stored.")),
	), h.sshCopyID)

	s.AddTool(mcp.NewTool("sftp_list",
		mcp.WithDescription("List entries in a remote directory."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("path", mcp.Required(), mcp.Description("Remote directory path.")),
	), h.sftpList)

	s.AddTool(mcp.NewTool("sftp_stat",
		mcp.WithDescription("Stat a remote file or directory."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("path", mcp.Required()),
	), h.sftpStat)

	s.AddTool(mcp.NewTool("sftp_read",
		mcp.WithDescription("Read a remote text file and return its contents."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("path", mcp.Required()),
		mcp.WithNumber("max_bytes", mcp.Description("Cap on bytes read. Default 1048576 (1 MiB).")),
	), h.sftpRead)

	s.AddTool(mcp.NewTool("sftp_write",
		mcp.WithDescription("Write content to a remote file (overwrites)."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("path", mcp.Required()),
		mcp.WithString("content", mcp.Required(), mcp.Description("Content to write.")),
		mcp.WithNumber("mode", mcp.Description("Unix mode bits, e.g. 420 for 0644. Default 420.")),
	), h.sftpWrite)

	s.AddTool(mcp.NewTool("sftp_upload",
		mcp.WithDescription("Upload a local file to the remote host."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("local_path", mcp.Required()),
		mcp.WithString("remote_path", mcp.Required()),
	), h.sftpUpload)

	s.AddTool(mcp.NewTool("sftp_download",
		mcp.WithDescription("Download a remote file to the local filesystem."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("remote_path", mcp.Required()),
		mcp.WithString("local_path", mcp.Required()),
	), h.sftpDownload)

	s.AddTool(mcp.NewTool("sftp_mkdir",
		mcp.WithDescription("Create a remote directory (mkdir -p)."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("path", mcp.Required()),
	), h.sftpMkdir)

	s.AddTool(mcp.NewTool("sftp_remove",
		mcp.WithDescription("Remove a remote file or (empty or recursive) directory."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("path", mcp.Required()),
		mcp.WithBoolean("recursive", mcp.Description("Recursively delete a directory. Default false.")),
	), h.sftpRemove)

	s.AddTool(mcp.NewTool("sftp_rename",
		mcp.WithDescription("Rename or move a remote path."),
		mcp.WithString("host", mcp.Required()),
		mcp.WithString("user", mcp.Required()),
		mcp.WithNumber("port"),
		mcp.WithString("from", mcp.Required()),
		mcp.WithString("to", mcp.Required()),
	), h.sftpRename)

	s.AddTool(mcp.NewTool("key_show_public",
		mcp.WithDescription("Print ssh-mcp's managed public key in authorized_keys format."),
	), h.keyShowPublic)

	s.AddTool(mcp.NewTool("key_regenerate",
		mcp.WithDescription("Regenerate ssh-mcp's key pair. DESTRUCTIVE: existing remote installs of the old key will stop working."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to proceed.")),
	), h.keyRegenerate)
}

type handlers struct {
	km     *keys.Manager
	dialer *sshclient.Dialer
}

// --- argument helpers -------------------------------------------------------

func argMap(req mcp.CallToolRequest) map[string]any {
	if req.Params.Arguments == nil {
		return map[string]any{}
	}
	if m, ok := req.Params.Arguments.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func argString(args map[string]any, k string) (string, bool) {
	v, ok := args[k]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func argInt(args map[string]any, k string, def int) int {
	v, ok := args[k]
	if !ok {
		return def
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		var i int
		fmt.Sscanf(n, "%d", &i)
		if i == 0 {
			return def
		}
		return i
	}
	return def
}

func argBool(args map[string]any, k string, def bool) bool {
	v, ok := args[k]
	if !ok {
		return def
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

func target(args map[string]any) (sshclient.Target, error) {
	host, ok := argString(args, "host")
	if !ok || host == "" {
		return sshclient.Target{}, errors.New("missing 'host'")
	}
	user, ok := argString(args, "user")
	if !ok || user == "" {
		return sshclient.Target{}, errors.New("missing 'user'")
	}
	return sshclient.Target{Host: host, User: user, Port: argInt(args, "port", 22)}, nil
}

func errorResult(format string, a ...any) *mcp.CallToolResult {
	return mcp.NewToolResultError(fmt.Sprintf(format, a...))
}

func jsonResult(v any) *mcp.CallToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errorResult("encode result: %v", err)
	}
	return mcp.NewToolResultText(string(b))
}

// --- handlers ---------------------------------------------------------------

func (h *handlers) sshExec(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	t, err := target(args)
	if err != nil {
		return errorResult("%v", err), nil
	}
	cmd, ok := argString(args, "command")
	if !ok || cmd == "" {
		return errorResult("missing 'command'"), nil
	}
	timeout := time.Duration(argInt(args, "timeout_seconds", 60)) * time.Second

	client, err := h.dialer.DialKey(t)
	if err != nil {
		return errorResult("ssh dial: %v", err), nil
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return errorResult("ssh session: %v", err), nil
	}
	defer session.Close()

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	done := make(chan error, 1)
	go func() { done <- session.Run(cmd) }()

	exitCode := 0
	var runErr error
	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return errorResult("cancelled: %v", ctx.Err()), nil
	case <-time.After(timeout):
		_ = session.Signal(ssh.SIGKILL)
		return errorResult("timeout after %s\nstdout:\n%s\nstderr:\n%s", timeout, stdout.String(), stderr.String()), nil
	case runErr = <-done:
	}
	if runErr != nil {
		var ee *ssh.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitStatus()
		} else {
			return errorResult("ssh exec: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout.String(), stderr.String()), nil
		}
	}

	return jsonResult(map[string]any{
		"exit_code": exitCode,
		"stdout":    stdout.String(),
		"stderr":    stderr.String(),
	}), nil
}

func (h *handlers) sshCopyID(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	t, err := target(args)
	if err != nil {
		return errorResult("%v", err), nil
	}
	password, ok := argString(args, "password")
	if !ok || password == "" {
		return errorResult("missing 'password'"), nil
	}
	pub, err := h.km.PublicKeyAuthorizedLine()
	if err != nil {
		return errorResult("load public key: %v", err), nil
	}
	pub = strings.TrimRight(pub, "\n") + "\n"

	client, err := h.dialer.DialPassword(t, password)
	if err != nil {
		return errorResult("ssh dial (password): %v", err), nil
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return errorResult("ssh session: %v", err), nil
	}
	defer session.Close()

	// Mirror real ssh-copy-id: ensure ~/.ssh exists with correct perms,
	// then append the key only if it isn't already present.
	script := `set -e
umask 077
mkdir -p ~/.ssh
touch ~/.ssh/authorized_keys
chmod 700 ~/.ssh
chmod 600 ~/.ssh/authorized_keys
KEY=$(cat)
if grep -qxF "$KEY" ~/.ssh/authorized_keys; then
  echo "already-present"
else
  echo "$KEY" >> ~/.ssh/authorized_keys
  echo "added"
fi`
	session.Stdin = strings.NewReader(pub)
	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if err := session.Run("sh -c " + shellQuote(script)); err != nil {
		return errorResult("install key: %v\nstderr: %s", err, stderr.String()), nil
	}

	return jsonResult(map[string]any{
		"status": strings.TrimSpace(stdout.String()),
		"host":   t.Address(),
		"user":   t.User,
	}), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (h *handlers) withSFTP(args map[string]any, fn func(sc *sshclient.SFTP) (*mcp.CallToolResult, error)) (*mcp.CallToolResult, error) {
	t, err := target(args)
	if err != nil {
		return errorResult("%v", err), nil
	}
	sc, err := h.dialer.OpenSFTP(t)
	if err != nil {
		return errorResult("open sftp: %v", err), nil
	}
	defer sc.Close()
	return fn(sc)
}

func (h *handlers) sftpList(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	p, ok := argString(args, "path")
	if !ok || p == "" {
		return errorResult("missing 'path'"), nil
	}
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		entries, err := sc.Sftp.ReadDir(p)
		if err != nil {
			return errorResult("readdir: %v", err), nil
		}
		out := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			out = append(out, map[string]any{
				"name":    e.Name(),
				"size":    e.Size(),
				"mode":    e.Mode().String(),
				"modtime": e.ModTime().Format(time.RFC3339),
				"is_dir":  e.IsDir(),
			})
		}
		return jsonResult(map[string]any{"path": p, "entries": out}), nil
	})
}

func (h *handlers) sftpStat(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	p, ok := argString(args, "path")
	if !ok || p == "" {
		return errorResult("missing 'path'"), nil
	}
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		st, err := sc.Sftp.Stat(p)
		if err != nil {
			return errorResult("stat: %v", err), nil
		}
		return jsonResult(map[string]any{
			"path":    p,
			"size":    st.Size(),
			"mode":    st.Mode().String(),
			"modtime": st.ModTime().Format(time.RFC3339),
			"is_dir":  st.IsDir(),
		}), nil
	})
}

func (h *handlers) sftpRead(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	p, ok := argString(args, "path")
	if !ok || p == "" {
		return errorResult("missing 'path'"), nil
	}
	maxBytes := int64(argInt(args, "max_bytes", 1<<20))
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		f, err := sc.Sftp.Open(p)
		if err != nil {
			return errorResult("open: %v", err), nil
		}
		defer f.Close()
		buf := &bytes.Buffer{}
		_, err = io.Copy(buf, io.LimitReader(f, maxBytes+1))
		if err != nil {
			return errorResult("read: %v", err), nil
		}
		truncated := false
		if int64(buf.Len()) > maxBytes {
			buf.Truncate(int(maxBytes))
			truncated = true
		}
		return jsonResult(map[string]any{
			"path":      p,
			"content":   buf.String(),
			"truncated": truncated,
		}), nil
	})
}

func (h *handlers) sftpWrite(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	p, ok := argString(args, "path")
	if !ok || p == "" {
		return errorResult("missing 'path'"), nil
	}
	content, ok := argString(args, "content")
	if !ok {
		return errorResult("missing 'content'"), nil
	}
	mode := os.FileMode(argInt(args, "mode", 0o644))
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		if dir := path.Dir(p); dir != "." && dir != "/" {
			_ = sc.Sftp.MkdirAll(dir)
		}
		f, err := sc.Sftp.Create(p)
		if err != nil {
			return errorResult("create: %v", err), nil
		}
		defer f.Close()
		n, err := f.Write([]byte(content))
		if err != nil {
			return errorResult("write: %v", err), nil
		}
		_ = sc.Sftp.Chmod(p, mode)
		return jsonResult(map[string]any{"path": p, "bytes_written": n}), nil
	})
}

func (h *handlers) sftpUpload(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	local, ok := argString(args, "local_path")
	if !ok || local == "" {
		return errorResult("missing 'local_path'"), nil
	}
	remote, ok := argString(args, "remote_path")
	if !ok || remote == "" {
		return errorResult("missing 'remote_path'"), nil
	}
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		src, err := os.Open(local)
		if err != nil {
			return errorResult("open local: %v", err), nil
		}
		defer src.Close()
		if dir := path.Dir(remote); dir != "." && dir != "/" {
			_ = sc.Sftp.MkdirAll(dir)
		}
		dst, err := sc.Sftp.Create(remote)
		if err != nil {
			return errorResult("create remote: %v", err), nil
		}
		defer dst.Close()
		n, err := io.Copy(dst, src)
		if err != nil {
			return errorResult("copy: %v", err), nil
		}
		return jsonResult(map[string]any{
			"local_path":    local,
			"remote_path":   remote,
			"bytes_written": n,
		}), nil
	})
}

func (h *handlers) sftpDownload(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	remote, ok := argString(args, "remote_path")
	if !ok || remote == "" {
		return errorResult("missing 'remote_path'"), nil
	}
	local, ok := argString(args, "local_path")
	if !ok || local == "" {
		return errorResult("missing 'local_path'"), nil
	}
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		src, err := sc.Sftp.Open(remote)
		if err != nil {
			return errorResult("open remote: %v", err), nil
		}
		defer src.Close()
		dst, err := os.Create(local)
		if err != nil {
			return errorResult("create local: %v", err), nil
		}
		defer dst.Close()
		n, err := io.Copy(dst, src)
		if err != nil {
			return errorResult("copy: %v", err), nil
		}
		return jsonResult(map[string]any{
			"remote_path":   remote,
			"local_path":    local,
			"bytes_written": n,
		}), nil
	})
}

func (h *handlers) sftpMkdir(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	p, ok := argString(args, "path")
	if !ok || p == "" {
		return errorResult("missing 'path'"), nil
	}
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		if err := sc.Sftp.MkdirAll(p); err != nil {
			return errorResult("mkdir: %v", err), nil
		}
		return jsonResult(map[string]any{"path": p, "created": true}), nil
	})
}

func (h *handlers) sftpRemove(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	p, ok := argString(args, "path")
	if !ok || p == "" {
		return errorResult("missing 'path'"), nil
	}
	recursive := argBool(args, "recursive", false)
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		st, err := sc.Sftp.Stat(p)
		if err != nil {
			return errorResult("stat: %v", err), nil
		}
		if st.IsDir() {
			if recursive {
				if err := sc.Sftp.RemoveAll(p); err != nil {
					return errorResult("remove-all: %v", err), nil
				}
			} else {
				if err := sc.Sftp.RemoveDirectory(p); err != nil {
					return errorResult("rmdir: %v", err), nil
				}
			}
		} else {
			if err := sc.Sftp.Remove(p); err != nil {
				return errorResult("remove: %v", err), nil
			}
		}
		return jsonResult(map[string]any{"path": p, "removed": true}), nil
	})
}

func (h *handlers) sftpRename(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	from, ok := argString(args, "from")
	if !ok || from == "" {
		return errorResult("missing 'from'"), nil
	}
	to, ok := argString(args, "to")
	if !ok || to == "" {
		return errorResult("missing 'to'"), nil
	}
	return h.withSFTP(args, func(sc *sshclient.SFTP) (*mcp.CallToolResult, error) {
		if err := sc.Sftp.Rename(from, to); err != nil {
			return errorResult("rename: %v", err), nil
		}
		return jsonResult(map[string]any{"from": from, "to": to}), nil
	})
}

func (h *handlers) keyShowPublic(_ context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	pub, err := h.km.PublicKeyAuthorizedLine()
	if err != nil {
		return errorResult("load public key: %v", err), nil
	}
	return jsonResult(map[string]any{
		"path":       h.km.PublicKeyPath(),
		"public_key": strings.TrimRight(pub, "\n"),
	}), nil
}

func (h *handlers) keyRegenerate(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argMap(req)
	if !argBool(args, "confirm", false) {
		return errorResult("'confirm' must be true to regenerate"), nil
	}
	if err := h.km.Generate(); err != nil {
		return errorResult("generate: %v", err), nil
	}
	pub, err := h.km.PublicKeyAuthorizedLine()
	if err != nil {
		return errorResult("load new public key: %v", err), nil
	}
	return jsonResult(map[string]any{
		"path":       h.km.PublicKeyPath(),
		"public_key": strings.TrimRight(pub, "\n"),
	}), nil
}
