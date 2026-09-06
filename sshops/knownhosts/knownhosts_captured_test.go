package knownhosts

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A handshake failure unrelated to errHostKeyCaptured MUST NOT be treated as a successful
// capture, even when the callback already recorded a key.
func TestAcceptCapturedHostKeyRequiresErrHostKeyCaptured(t *testing.T) {
	key := newEd25519Signer(t).PublicKey()

	cases := []struct {
		name     string
		captured ssh.PublicKey
		err      error
		want     bool
	}{
		{"captured with wrapped errHostKeyCaptured", key, fmt.Errorf("ssh: handshake failed: %w", errHostKeyCaptured), true},
		{"captured with bare errHostKeyCaptured", key, errHostKeyCaptured, true},
		{"captured with unrelated error", key, io.EOF, false},
		{"captured with nil error", key, nil, false},
		{"not captured with errHostKeyCaptured", nil, errHostKeyCaptured, false},
		{"not captured with nil error", nil, nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := acceptCapturedHostKey(tc.captured, tc.err)
			if got != tc.want {
				t.Errorf("acceptCapturedHostKey returned %v; %v MUST be returned", got, tc.want)
			}
		})
	}
}

// errors.Is on a nil error MUST resolve to false, the precondition on which the "captured with
// nil error" case above depends.
func TestErrorsIsNilNeverMatchesErrHostKeyCaptured(t *testing.T) {
	if errors.Is(nil, errHostKeyCaptured) {
		t.Fatal("errors.Is(nil, errHostKeyCaptured) returned true; false MUST be returned")
	}
}
