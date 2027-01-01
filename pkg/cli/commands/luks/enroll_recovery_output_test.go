package luks

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// captureStdout runs fn with os.Stdout redirected and returns what it wrote.
func captureStdout(t *testing.T, fn func() error) ([]byte, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	orig := os.Stdout
	os.Stdout = w
	done := make(chan []byte, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.Bytes()
	}()
	runErr := fn()
	os.Stdout = orig
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out, runErr
}

// TestEnrollRecovery_OutputJSONIsTheFormatFlag drives "luks enroll-recovery"
// under a root that carries the persistent --output/-o format flag, as
// platformctl does. "--output json" must select the JSON format (stdout
// decodes as JSON) and must not be taken as the recovery-key file path.
func TestEnrollRecovery_OutputJSONIsTheFormatFlag(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "recovery.key")
	t.Chdir(dir)

	cf, _ := embeddedLUKS(t, &fakeLUKSServer{recoveryKey: "abcd-efgh-ijkl"})
	var format string
	root := &cobra.Command{Use: "platformctl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().StringVarP(&format, "output", "o", "table", "output format")
	root.AddCommand(NewCommand(func() *cli.CommonFlags {
		cf.OutputFormat = cli.OutputFormat(format)
		return cf
	}))
	root.SetArgs([]string{"luks", "enroll-recovery", "--output", "json",
		"--device", "/dev/vda2", "--existing-passphrase", "old",
		"--key-file", keyPath})

	out, err := captureStdout(t, root.Execute)
	if err != nil {
		t.Fatalf("enroll-recovery: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("stdout is not JSON: %v\nstdout: %q", err, out)
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read recovery key: %v", err)
	}
	if string(data) != "abcd-efgh-ijkl" {
		t.Errorf("recovery key file = %q; want abcd-efgh-ijkl", data)
	}
	if _, err := os.Stat(filepath.Join(dir, "json")); err == nil {
		t.Errorf("--output json wrote the recovery key to a file named json")
	}
}

// The recovery key the service returns is written to --output, readable by
// the owner only.
func TestRunEnrollRecovery_WritesTheRecoveryKey(t *testing.T) {
	out := filepath.Join(t.TempDir(), "recovery.key")
	cf, _ := embeddedLUKS(t, &fakeLUKSServer{recoveryKey: "abcd-efgh-ijkl"})

	err := runEnrollRecovery(cf, &enrollRecoveryFlags{device: "/dev/vda2", existingPassphrase: "old", output: out})
	if err != nil {
		t.Fatalf("runEnrollRecovery() error = %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read recovery key: %v", err)
	}
	if string(data) != "abcd-efgh-ijkl" {
		t.Errorf("recovery key file = %q; want abcd-efgh-ijkl", data)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat recovery key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("recovery key mode = %o; want 600", perm)
	}
}

// A key the command cannot write is reported with its path and cause.
func TestRunEnrollRecovery_UnwritableOutputIsTyped(t *testing.T) {
	out := filepath.Join(t.TempDir(), "missing-dir", "recovery.key")
	cf, _ := embeddedLUKS(t, &fakeLUKSServer{recoveryKey: "abcd-efgh-ijkl"})

	err := runEnrollRecovery(cf, &enrollRecoveryFlags{device: "/dev/vda2", existingPassphrase: "old", output: out})
	var writeErr ErrRecoveryKeyWrite
	if !errors.As(err, &writeErr) {
		t.Fatalf("runEnrollRecovery() error = %T %v; want ErrRecoveryKeyWrite", err, err)
	}
	if writeErr.Path != out {
		t.Errorf("ErrRecoveryKeyWrite.Path = %q; want %q", writeErr.Path, out)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ErrRecoveryKeyWrite does not unwrap to os.ErrNotExist: %v", err)
	}
}
