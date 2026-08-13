// Package cli implements the command-line sub-commands of ssh-mcp, most
// notably `copy-id`, a convenience wrapper around ssh-copy-id that installs the
// server's managed public key on a remote host without going through an MCP
// client.
package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/qwe7002-ai/ssh-mcp/internal/keys"
	"github.com/qwe7002-ai/ssh-mcp/internal/sshclient"
)

// newFlagSet returns a flag set that reports errors instead of calling
// os.Exit, so callers can handle them and return a clean error.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

// CopyID runs the `copy-id` sub-command. It installs ssh-mcp's managed public
// key into the remote user's ~/.ssh/authorized_keys, mirroring ssh-copy-id.
//
// Usage:
//
//	ssh-mcp copy-id [-p port] [--password-stdin] [user@]host
//	ssh-mcp copy-id -u user -H host -p 2222
//
// The password is read interactively (no echo) unless --password-stdin is set
// or the SSH_MCP_PASSWORD environment variable is present.
func CopyID(args []string) error {
	fs := newFlagSet("copy-id")
	var (
		port          = fs.Int("p", 22, "SSH port")
		user          = fs.String("u", "", "SSH user (alternative to user@host)")
		host          = fs.String("H", "", "Remote host (alternative to user@host)")
		passwordStdin = fs.Bool("password-stdin", false, "Read the password from stdin instead of prompting")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: ssh-mcp copy-id [flags] [user@]host\n\n"+
			"Install ssh-mcp's managed public key on a remote host.\n\n"+
			"Flags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	u, h := *user, *host
	// A positional [user@]host takes precedence / fills in the blanks.
	if rest := fs.Args(); len(rest) > 0 {
		pu, ph := parseUserHost(rest[0])
		if pu != "" {
			u = pu
		}
		if ph != "" {
			h = ph
		}
	}
	if h == "" {
		fs.Usage()
		return errors.New("missing host: pass [user@]host or -H")
	}
	if u == "" {
		if envUser := os.Getenv("USER"); envUser != "" {
			u = envUser
		} else {
			return errors.New("missing user: pass user@host or -u")
		}
	}

	km, err := keys.NewManager("")
	if err != nil {
		return fmt.Errorf("init key manager: %w", err)
	}
	if err := km.EnsureKey(); err != nil {
		return fmt.Errorf("ensure key: %w", err)
	}
	pub, err := km.PublicKeyAuthorizedLine()
	if err != nil {
		return fmt.Errorf("load public key: %w", err)
	}
	signer, err := km.Signer()
	if err != nil {
		return fmt.Errorf("load signer: %w", err)
	}

	target := sshclient.Target{Host: h, User: u, Port: *port}

	password, err := readPassword(target, *passwordStdin)
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("empty password")
	}

	dialer := sshclient.NewDialer(signer)
	status, err := dialer.InstallAuthorizedKey(target, password, pub)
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
}

// ShowKey runs the `show-key` sub-command, printing the managed public key in
// authorized_keys format so it can be pasted onto a host manually.
func ShowKey(args []string) error {
	fs := newFlagSet("show-key")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	km, err := keys.NewManager("")
	if err != nil {
		return fmt.Errorf("init key manager: %w", err)
	}
	if err := km.EnsureKey(); err != nil {
		return fmt.Errorf("ensure key: %w", err)
	}
	pub, err := km.PublicKeyAuthorizedLine()
	if err != nil {
		return fmt.Errorf("load public key: %w", err)
	}
	fmt.Println(strings.TrimRight(pub, "\n"))
	return nil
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
