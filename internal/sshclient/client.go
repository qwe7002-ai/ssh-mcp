// Package sshclient builds SSH / SFTP client connections that authenticate
// using either ssh-mcp's managed key or a one-time password.
package sshclient

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Target describes a remote SSH endpoint.
type Target struct {
	Host string
	Port int
	User string
}

// Address returns host:port (default port 22).
func (t Target) Address() string {
	p := t.Port
	if p == 0 {
		p = 22
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(p))
}

// Dialer constructs SSH connections.
type Dialer struct {
	signer  ssh.Signer
	timeout time.Duration

	mu          sync.Mutex
	hostKeyCb   ssh.HostKeyCallback
	strictHosts bool
}

// NewDialer returns a Dialer using the given signer for public-key auth.
// Host-key verification uses ~/.ssh/known_hosts with TOFU semantics, unless
// SSH_MCP_STRICT_HOST_KEY=1, in which case unknown hosts are refused.
func NewDialer(signer ssh.Signer) *Dialer {
	return &Dialer{
		signer:      signer,
		timeout:     15 * time.Second,
		strictHosts: os.Getenv("SSH_MCP_STRICT_HOST_KEY") == "1",
	}
}

func (d *Dialer) knownHostsPath() (string, error) {
	if p := os.Getenv("SSH_MCP_KNOWN_HOSTS"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}

func (d *Dialer) hostKeyCallback() (ssh.HostKeyCallback, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.hostKeyCb != nil {
		return d.hostKeyCb, nil
	}
	path, err := d.knownHostsPath()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		_ = f.Close()
	}
	base, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts: %w", err)
	}
	cb := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := base(hostname, remote, key)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) && len(keyErr.Want) == 0 {
			// Unknown host.
			if d.strictHosts {
				return fmt.Errorf("unknown host %s (strict mode)", hostname)
			}
			return appendKnownHost(path, hostname, remote, key)
		}
		return err
	}
	d.hostKeyCb = cb
	return cb, nil
}

func appendKnownHost(path, hostname string, remote net.Addr, key ssh.PublicKey) error {
	line := knownhosts.Line([]string{knownhosts.Normalize(hostname), knownhosts.Normalize(remote.String())}, key)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		return err
	}
	return nil
}

// DialKey opens an SSH connection authenticating with ssh-mcp's private key.
func (d *Dialer) DialKey(t Target) (*ssh.Client, error) {
	hkcb, err := d.hostKeyCallback()
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            t.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(d.signer)},
		HostKeyCallback: hkcb,
		Timeout:         d.timeout,
	}
	return ssh.Dial("tcp", t.Address(), cfg)
}

// DialPassword opens an SSH connection using a one-time password. Used
// exclusively by ssh-copy-id.
func (d *Dialer) DialPassword(t Target, password string) (*ssh.Client, error) {
	hkcb, err := d.hostKeyCallback()
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User: t.User,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = password
				}
				return ans, nil
			}),
		},
		HostKeyCallback: hkcb,
		Timeout:         d.timeout,
	}
	return ssh.Dial("tcp", t.Address(), cfg)
}

// installKeyScript mirrors the real ssh-copy-id: it makes sure ~/.ssh exists
// with the correct permissions and appends the key only if it is not already
// present. It reads the key from stdin and prints "added" or "already-present".
const installKeyScript = `set -e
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

// InstallAuthorizedKey connects to the target using a one-time password and
// appends pubKey to the remote user's ~/.ssh/authorized_keys. It returns the
// resulting status ("added" or "already-present"). This is the shared core of
// both the ssh_copy_id MCP tool and the copy-id CLI command.
func (d *Dialer) InstallAuthorizedKey(t Target, password, pubKey string) (string, error) {
	pubKey = strings.TrimRight(pubKey, "\n") + "\n"

	client, err := d.DialPassword(t, password)
	if err != nil {
		return "", fmt.Errorf("ssh dial (password): %w", err)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("ssh session: %w", err)
	}
	defer session.Close()

	session.Stdin = strings.NewReader(pubKey)
	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if err := session.Run("sh -c " + shellQuote(installKeyScript)); err != nil {
		return "", fmt.Errorf("install key: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// SFTP wraps an SSH client and an SFTP client so they can be closed together.
type SFTP struct {
	SSH  *ssh.Client
	Sftp *sftp.Client
}

// Close closes the SFTP client and the underlying SSH connection.
func (s *SFTP) Close() error {
	var err error
	if s.Sftp != nil {
		if e := s.Sftp.Close(); e != nil {
			err = e
		}
	}
	if s.SSH != nil {
		if e := s.SSH.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// OpenSFTP opens an SFTP session over a new SSH connection.
func (d *Dialer) OpenSFTP(t Target) (*SFTP, error) {
	client, err := d.DialKey(t)
	if err != nil {
		return nil, err
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("open sftp: %w", err)
	}
	return &SFTP{SSH: client, Sftp: sc}, nil
}
