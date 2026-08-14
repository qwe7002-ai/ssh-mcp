// Package cli implements the ssh-mcp command tree using cobra. The root
// command runs the MCP server over stdio (preserving the original behaviour);
// sub-commands such as `copy-id` provide command-line conveniences like a
// built-in ssh-copy-id.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/qwe7002-ai/ssh-mcp/internal/keys"
	"github.com/qwe7002-ai/ssh-mcp/internal/sshclient"
)

// ServeFunc runs the MCP server. It is injected by main so the cli package does
// not need to depend on the MCP server wiring.
type ServeFunc func() error

// NewRootCmd builds the ssh-mcp command tree. version is shown by
// `ssh-mcp version` / `--version`; serve runs the MCP server (used when the
// binary is invoked with no sub-command).
func NewRootCmd(version string, serve ServeFunc) *cobra.Command {
	root := &cobra.Command{
		Use:   "ssh-mcp",
		Short: "SSH/SFTP/ssh-copy-id over the Model Context Protocol",
		Long: "ssh-mcp exposes SSH, SFTP and ssh-copy-id functionality to MCP clients.\n\n" +
			"With no sub-command it runs the MCP server over stdio. The copy-id and\n" +
			"show-key sub-commands let you manage the server's key from the shell.",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
		// Default action (no sub-command): run the MCP server.
		RunE: func(_ *cobra.Command, _ []string) error {
			return serve()
		},
	}
	// Keep the historical `serve` sub-command as an explicit alias.
	root.AddCommand(&cobra.Command{
		Use:   "serve",
		Short: "Run the MCP server over stdio (default)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return serve()
		},
	})
	root.AddCommand(newCopyIDCmd())
	root.AddCommand(newShowKeyCmd())
	return root
}

func newCopyIDCmd() *cobra.Command {
	var (
		port          int
		user          string
		host          string
		passwordStdin bool
	)
	cmd := &cobra.Command{
		Use:   "copy-id [user@]host",
		Short: "Install the managed public key on a remote host (like ssh-copy-id)",
		Long: "Install ssh-mcp's managed public key into the remote user's\n" +
			"~/.ssh/authorized_keys, mirroring ssh-copy-id.\n\n" +
			"The password is read from the SSH_MCP_PASSWORD environment variable, from\n" +
			"stdin when --password-stdin is set or stdin is not a terminal, or via an\n" +
			"interactive no-echo prompt. It is used only for this connection and is\n" +
			"never stored.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			u, h := user, host
			// A positional [user@]host takes precedence / fills in the blanks.
			if len(args) > 0 {
				pu, ph := parseUserHost(args[0])
				if pu != "" {
					u = pu
				}
				if ph != "" {
					h = ph
				}
			}
			if h == "" {
				return errors.New("missing host: pass [user@]host or --host")
			}
			if u == "" {
				if envUser := os.Getenv("USER"); envUser != "" {
					u = envUser
				} else {
					return errors.New("missing user: pass user@host or --user")
				}
			}

			pub, signer, err := loadManagedKey()
			if err != nil {
				return err
			}

			target := sshclient.Target{Host: h, User: u, Port: port}
			password, err := readPassword(target, passwordStdin)
			if err != nil {
				return err
			}
			if password == "" {
				return errors.New("empty password")
			}

			status, err := sshclient.NewDialer(signer).InstallAuthorizedKey(target, password, pub)
			if err != nil {
				return err
			}

			switch status {
			case "added":
				fmt.Printf("Key installed on %s@%s.\n", target.User, target.Address())
			case "already-present":
				fmt.Printf("Key already present on %s@%s; nothing to do.\n", target.User, target.Address())
			default:
				fmt.Printf("Done (%s) on %s@%s.\n", status, target.User, target.Address())
			}
			fmt.Println("You can now connect with ssh-mcp's key (e.g. the ssh_exec tool).")
			return nil
		},
	}
	f := cmd.Flags()
	f.IntVarP(&port, "port", "p", 22, "SSH port")
	f.StringVarP(&user, "user", "u", "", "SSH user (alternative to user@host)")
	f.StringVarP(&host, "host", "H", "", "Remote host (alternative to user@host)")
	f.BoolVar(&passwordStdin, "password-stdin", false, "Read the password from stdin instead of prompting")
	return cmd
}

func newShowKeyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show-key",
		Short: "Print the managed public key in authorized_keys format",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			pub, _, err := loadManagedKey()
			if err != nil {
				return err
			}
			fmt.Println(strings.TrimRight(pub, "\n"))
			return nil
		},
	}
}

// loadManagedKey initialises the key manager, makes sure the key pair exists,
// and returns the public key (authorized_keys line) and a signer.
func loadManagedKey() (pub string, signer ssh.Signer, err error) {
	km, err := keys.NewManager("")
	if err != nil {
		return "", nil, fmt.Errorf("init key manager: %w", err)
	}
	if err := km.EnsureKey(); err != nil {
		return "", nil, fmt.Errorf("ensure key: %w", err)
	}
	pub, err = km.PublicKeyAuthorizedLine()
	if err != nil {
		return "", nil, fmt.Errorf("load public key: %w", err)
	}
	signer, err = km.Signer()
	if err != nil {
		return "", nil, fmt.Errorf("load signer: %w", err)
	}
	return pub, signer, nil
}

// readPassword obtains the remote password: from SSH_MCP_PASSWORD, from stdin
// (when --password-stdin is set or stdin is not a terminal), or via an
// interactive no-echo prompt.
func readPassword(t sshclient.Target, fromStdin bool) (string, error) {
	if p, ok := os.LookupEnv("SSH_MCP_PASSWORD"); ok {
		return p, nil
	}
	stdinIsTerminal := term.IsTerminal(int(os.Stdin.Fd()))
	if fromStdin || !stdinIsTerminal {
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprintf(os.Stderr, "%s@%s's password: ", t.User, t.Address())
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(pw), nil
}

// parseUserHost splits a "[user@]host" token into its parts. Either part may be
// empty if not present.
func parseUserHost(s string) (user, host string) {
	if i := strings.LastIndex(s, "@"); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "", s
}
