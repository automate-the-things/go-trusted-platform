package transport_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport/transporttest"
)

// fipsOnlyChildEnv marks the child test binary inFIPSOnlyMode starts.
const fipsOnlyChildEnv = "GTP_SWITCH_FIPS_ONLY_CHILD"

// inFIPSOnlyMode reports whether the calling top-level test should run its body
// in this process. Go reads GODEBUG=fips140 once, at program start, so outside
// FIPS-only mode the test runs again in a child test binary; the parent fails
// when the child fails, and gets false.
func inFIPSOnlyMode(t *testing.T) bool {
	t.Helper()
	if fips140.Enforced() {
		return true
	}
	if os.Getenv(fipsOnlyChildEnv) == "1" {
		t.Fatal("the child is not in FIPS-only mode")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), fipsOnlyChildEnv+"=1", "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s in FIPS-only mode: %v\n%s", t.Name(), err, out)
	}
	if bytes.Contains(out, []byte("no tests to run")) || !bytes.Contains(out, []byte("PASS")) {
		t.Fatalf("%s in FIPS-only mode ran nothing:\n%s", t.Name(), out)
	}
	return false
}

// TestSSH_FIPSOnly shows which switches the transport reaches in FIPS-only
// mode. The client leaves out plain X25519 and ChaCha20-Poly1305 there. It
// still prefers ML-KEM with X25519 and AES-GCM, which then fail, so a switch
// that offers one of these is refused even when it also offers what works.
func TestSSH_FIPSOnly(t *testing.T) {
	if !inFIPSOnlyMode(t) {
		return
	}
	const command = "show version"
	const curve, x25519, mlkem = ssh.KeyExchangeECDHP256, ssh.KeyExchangeCurve25519, ssh.KeyExchangeMLKEM768X25519
	const ctr, gcm, chacha = ssh.CipherAES128CTR, ssh.CipherAES128GCM, ssh.CipherChaCha20Poly1305
	tests := []struct {
		name         string
		keyExchanges []string
		ciphers      []string
		reached      bool
	}{
		{name: "a NIST curve and AES-CTR", keyExchanges: []string{curve}, ciphers: []string{ctr}, reached: true},
		{name: "X25519 beside a NIST curve", keyExchanges: []string{x25519, curve}, ciphers: []string{ctr}, reached: true},
		{name: "ChaCha20 beside AES-CTR", keyExchanges: []string{curve}, ciphers: []string{chacha, ctr}, reached: true},
		{name: "X25519 only", keyExchanges: []string{x25519}, ciphers: []string{ctr}},
		{name: "ML-KEM with X25519 beside a NIST curve", keyExchanges: []string{curve, mlkem}, ciphers: []string{ctr}},
		{name: "ChaCha20 only", keyExchanges: []string{curve}, ciphers: []string{chacha}},
		{name: "AES-GCM beside AES-CTR", keyExchanges: []string{curve}, ciphers: []string{ctr, gcm}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sw := transporttest.NewSSHSwitchOffering(t, nil, ssh.Config{
				KeyExchanges: tt.keyExchanges,
				Ciphers:      tt.ciphers,
			})
			watch := transport.NewSSHWatch()
			sess, err := watch.Open(context.Background(), sw.Target())
			if err == nil {
				_, err = sess.Execute(context.Background(), []string{command})
				if closeErr := sess.Close(); closeErr != nil {
					t.Errorf("Close() error = %v", closeErr)
				}
			}
			seen := sw.Observe()
			if tt.reached {
				if err != nil || len(seen.Commands) != 1 || seen.Commands[0] != command {
					t.Fatalf("error = %v, the switch got %q, want %q", err, seen.Commands, command)
				}
				return
			}
			var refused transport.ErrConnectionFailed
			if !errors.As(err, &refused) {
				t.Fatalf("Open() error = %T %v, want ErrConnectionFailed", err, err)
			}
			if seen.Connections != 1 || seen.Credentials != 0 || len(seen.Commands) != 0 {
				t.Fatalf("the switch saw %d connections, %d credentials and commands %q, want one connection only",
					seen.Connections, seen.Credentials, seen.Commands)
			}
			wantKeysDestroyed(t, watch)
		})
	}
}
