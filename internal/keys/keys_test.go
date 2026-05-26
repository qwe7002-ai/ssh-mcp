package keys

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestEnsureKeyGeneratesPair(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if err := m.EnsureKey(); err != nil {
		t.Fatalf("EnsureKey: %v", err)
	}

	priv, err := os.ReadFile(m.PrivateKeyPath())
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if len(priv) == 0 {
		t.Fatal("private key is empty")
	}
	info, err := os.Stat(m.PrivateKeyPath())
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	// On Windows permission bits are not meaningful; only check on Unix.
	if os.PathSeparator == '/' && info.Mode().Perm() != 0o600 {
		t.Errorf("private key perm = %v, want 0600", info.Mode().Perm())
	}

	signer, err := m.Signer()
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("key type = %s, want %s", signer.PublicKey().Type(), ssh.KeyAlgoED25519)
	}

	line, err := m.PublicKeyAuthorizedLine()
	if err != nil {
		t.Fatalf("PublicKeyAuthorizedLine: %v", err)
	}
	if !strings.HasPrefix(line, "ssh-ed25519 ") {
		t.Errorf("public key line %q does not start with ssh-ed25519", line)
	}
}

func TestEnsureKeyReusesExisting(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.EnsureKey(); err != nil {
		t.Fatalf("EnsureKey: %v", err)
	}
	first, err := os.ReadFile(m.PrivateKeyPath())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := m.EnsureKey(); err != nil {
		t.Fatalf("EnsureKey 2: %v", err)
	}
	second, err := os.ReadFile(m.PrivateKeyPath())
	if err != nil {
		t.Fatalf("read 2: %v", err)
	}
	if string(first) != string(second) {
		t.Error("EnsureKey overwrote an existing private key")
	}
}

func TestGenerateOverwrites(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.Generate(); err != nil {
		t.Fatalf("Generate 1: %v", err)
	}
	first, _ := os.ReadFile(m.PrivateKeyPath())
	if err := m.Generate(); err != nil {
		t.Fatalf("Generate 2: %v", err)
	}
	second, _ := os.ReadFile(m.PrivateKeyPath())
	if string(first) == string(second) {
		t.Error("Generate did not produce a new key")
	}
}
