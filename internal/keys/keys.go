// Package keys manages the SSH key pair that ssh-mcp uses to authenticate
// against remote hosts.
package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

const (
	privKeyName = "id_ed25519"
	pubKeyName  = "id_ed25519.pub"
)

// Manager loads or creates the server's SSH key pair.
type Manager struct {
	dir string
}

// NewManager returns a Manager backed by dir. If dir is empty, a default
// location under the user's home directory is used (overridable via
// SSH_MCP_KEY_DIR).
func NewManager(dir string) (*Manager, error) {
	if dir == "" {
		if env := os.Getenv("SSH_MCP_KEY_DIR"); env != "" {
			dir = env
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("locate home dir: %w", err)
			}
			dir = filepath.Join(home, ".ssh-mcp")
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}
	return &Manager{dir: dir}, nil
}

// Dir returns the directory where keys are stored.
func (m *Manager) Dir() string { return m.dir }

// PrivateKeyPath returns the absolute path of the private key.
func (m *Manager) PrivateKeyPath() string { return filepath.Join(m.dir, privKeyName) }

// PublicKeyPath returns the absolute path of the public key.
func (m *Manager) PublicKeyPath() string { return filepath.Join(m.dir, pubKeyName) }

// EnsureKey makes sure a key pair exists, generating one if needed.
func (m *Manager) EnsureKey() error {
	if _, err := os.Stat(m.PrivateKeyPath()); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return m.Generate()
}

// Generate creates a fresh Ed25519 key pair, overwriting any existing files.
func (m *Manager) Generate() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 key: %w", err)
	}

	pemBlock, err := ssh.MarshalPrivateKey(priv, "ssh-mcp")
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(pemBlock)
	if err := os.WriteFile(m.PrivateKeyPath(), privPEM, 0o600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return fmt.Errorf("wrap public key: %w", err)
	}
	authLine := append(ssh.MarshalAuthorizedKey(sshPub)[:0:0], ssh.MarshalAuthorizedKey(sshPub)...)
	// MarshalAuthorizedKey already appends a newline.
	if err := os.WriteFile(m.PublicKeyPath(), authLine, 0o644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	return nil
}

// Signer loads the private key as an ssh.Signer.
func (m *Manager) Signer() (ssh.Signer, error) {
	data, err := os.ReadFile(m.PrivateKeyPath())
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	return signer, nil
}

// PublicKeyAuthorizedLine returns the public key as a single
// authorized_keys-style line (with trailing newline).
func (m *Manager) PublicKeyAuthorizedLine() (string, error) {
	data, err := os.ReadFile(m.PublicKeyPath())
	if err != nil {
		return "", fmt.Errorf("read public key: %w", err)
	}
	return string(data), nil
}
