// Package keygen generates SSH identity keypairs and inspects an existing public key to
// recover the generating algorithm.
package keygen

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/fsops"
	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
)

// KeyExists reports whether a private key file exists at the specified path.
func KeyExists(privateKeyPath string) bool {
	if privateKeyPath == "" {
		return false
	}
	_, err := os.Stat(privateKeyPath)
	return err == nil
}

// GenerateKey creates a new keypair of the given algorithm ("ed25519" or "rsa", defaulting
// to "ed25519" when empty) at home/.ssh/<keyName>. A failure writing the public half also
// removes the private half. No private key can recover its own public half.
func GenerateKey(home, keyName, algorithm string, overwrite bool, out logging.Logger) (privateKeyPath string, err error) {
	if err := fsops.ValidateHome(home); err != nil {
		return "", err
	}
	if err := fsops.ValidateName("key name", keyName); err != nil {
		return "", err
	}

	privateKeyPath = filepath.Join(home, ".ssh", keyName)
	publicKeyPath := privateKeyPath + ".pub"

	unlock := fsops.LockForPath(privateKeyPath)
	defer unlock()

	if _, statErr := os.Stat(privateKeyPath); statErr == nil && !overwrite {
		return "", fmt.Errorf("sshops: %s already exists; pass overwrite to replace it", privateKeyPath)
	}

	out.Print(logging.Task, "Generating "+algorithm+" key at '"+privateKeyPath+"'...")

	pub, priv, err := generateKeyPair(algorithm)
	if err != nil {
		return "", err
	}

	block, err := ssh.MarshalPrivateKey(priv, keyName)
	if err != nil {
		return "", fmt.Errorf("sshops: marshal OpenSSH private key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("sshops: derive public key: %w", err)
	}
	authorizedKeyLine := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(sshPub)), "\n") + " " + keyName + "\n"

	if err := fsops.AtomicWriteFile(home, privateKeyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", fmt.Errorf("sshops: write %s: %w", privateKeyPath, err)
	}
	if err := fsops.AtomicWriteFile(home, publicKeyPath, []byte(authorizedKeyLine), 0o644); err != nil {
		_ = os.Remove(privateKeyPath)
		return "", fmt.Errorf("sshops: write %s: %w", publicKeyPath, err)
	}

	out.Print(logging.OK, "Key generated successfully.")
	return privateKeyPath, nil
}

// IdentityKeyAlgorithm inspects the OpenSSH public key at home/.ssh/<name>.pub and returns the
// encoded algorithm. ImportState uses the returned algorithm to recover the algorithm attribute
// from the key material, because a practitioner-supplied guess could trigger RequiresReplace.
func IdentityKeyAlgorithm(home, name string) (algorithm, privateKeyPath, publicKeyPath string, err error) {
	if err := fsops.ValidateHome(home); err != nil {
		return "", "", "", err
	}
	if err := fsops.ValidateName("key name", name); err != nil {
		return "", "", "", err
	}

	privateKeyPath = filepath.Join(home, ".ssh", name)
	publicKeyPath = privateKeyPath + ".pub"

	if _, err := os.Stat(privateKeyPath); err != nil {
		return "", "", "", fmt.Errorf("sshops: stat %s: %w", privateKeyPath, err)
	}
	pubData, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return "", "", "", fmt.Errorf("sshops: read %s: %w", publicKeyPath, err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		return "", "", "", fmt.Errorf("sshops: parse %s: %w", publicKeyPath, err)
	}

	switch pubKey.Type() {
	case "ssh-ed25519":
		algorithm = "ed25519"
	case "ssh-rsa":
		algorithm = "rsa"
	default:
		return "", "", "", fmt.Errorf("sshops: public key at %s has unsupported type %q", publicKeyPath, pubKey.Type())
	}
	return algorithm, privateKeyPath, publicKeyPath, nil
}

// generateKeyPair dispatches to the key generator for the requested algorithm. An empty algorithm
// string is treated as "ed25519".
func generateKeyPair(algorithm string) (crypto.PublicKey, crypto.PrivateKey, error) {
	switch algorithm {
	case "", "ed25519":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("sshops: generate ed25519 key: %w", err)
		}
		return pub, priv, nil
	case "rsa":
		priv, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, fmt.Errorf("sshops: generate rsa key: %w", err)
		}
		return priv.Public(), priv, nil
	default:
		return nil, nil, fmt.Errorf("sshops: algorithm %q must be \"ed25519\" or \"rsa\"", algorithm)
	}
}
