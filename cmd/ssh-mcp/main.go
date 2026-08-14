package main

import (
	"fmt"
	"log"
	"os"

	"github.com/mark3labs/mcp-go/server"

	"github.com/qwe7002-ai/ssh-mcp/internal/cli"
	"github.com/qwe7002-ai/ssh-mcp/internal/keys"
	"github.com/qwe7002-ai/ssh-mcp/internal/sshclient"
	"github.com/qwe7002-ai/ssh-mcp/internal/tools"
)

const version = "0.2.1"

func main() {
	root := cli.NewRootCmd(version, serve)
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "ssh-mcp: %v\n", err)
		os.Exit(1)
	}
}

// serve runs the MCP server over stdio.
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
