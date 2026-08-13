package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/mark3labs/mcp-go/server"

	"github.com/qwe7002-ai/ssh-mcp/internal/cli"
	"github.com/qwe7002-ai/ssh-mcp/internal/keys"
	"github.com/qwe7002-ai/ssh-mcp/internal/sshclient"
	"github.com/qwe7002-ai/ssh-mcp/internal/tools"
)

const version = "0.2.1"

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ssh-mcp: %v\n", err)
		os.Exit(1)
	}
}

// dispatch routes to a sub-command. With no sub-command (or `serve`) it runs
// the MCP server over stdio, preserving the original behaviour.
func dispatch(args []string) error {
	var cmd string
	if len(args) > 0 {
		// Accept top-level -h/--help/-v/--version flags as commands too.
		if isFlag(args[0]) {
			switch args[0] {
			case "-h", "--help", "-v", "--version":
				cmd, args = strings.TrimLeft(args[0], "-"), args[1:]
			}
		} else {
			cmd, args = args[0], args[1:]
		}
	}

	switch cmd {
	case "", "serve":
		return serve()
	case "copy-id":
		return cli.CopyID(args)
	case "show-key":
		return cli.ShowKey(args)
	case "version", "v":
		fmt.Println(version)
		return nil
	case "help", "h":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func isFlag(s string) bool { return len(s) > 0 && s[0] == '-' }

func usage() {
	fmt.Fprintf(os.Stderr, `ssh-mcp %s — SSH/SFTP/ssh-copy-id over the Model Context Protocol.

Usage:
  ssh-mcp [serve]              Run the MCP server over stdio (default).
  ssh-mcp copy-id [user@]host  Install the managed public key on a remote host.
  ssh-mcp show-key             Print the managed public key (authorized_keys form).
  ssh-mcp version              Print the version.
  ssh-mcp help                 Show this help.

Run "ssh-mcp copy-id -h" for copy-id flags.
`, version)
}

func serve() error {
	km, err := keys.NewManager("")
	if err != nil {
		return fmt.Errorf("init key manager: %w", err)
	}
	if err := km.EnsureKey(); err != nil {
		return fmt.Errorf("ensure key: %w", err)
	}
	signer, err := km.Signer()
	if err != nil {
		return fmt.Errorf("load signer: %w", err)
	}
	dialer := sshclient.NewDialer(signer)

	srv := server.NewMCPServer(
		"ssh-mcp",
		version,
		server.WithToolCapabilities(true),
		server.WithRecovery(),
	)
	tools.Register(srv, km, dialer)

	log.SetOutput(os.Stderr)
	log.Printf("ssh-mcp %s starting (key dir: %s)", version, km.Dir())
	if err := server.ServeStdio(srv); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
