package tpm

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestLDevIDCreate_ReportsSuccessAfterTheFilesAreWritten checks that a create
// whose output files cannot be written prints no success message.
func TestLDevIDCreate_ReportsSuccessAfterTheFilesAreWritten(t *testing.T) {
	b := newCov964Base(newCov964GRPC(), cli.OutputFormatTable)
	out := filepath.Join(t.TempDir(), "missing-dir", "ldevid.pem")

	var target ErrCreateLDevIDFailed
	if err := runLDevIDCreateWithClient(b, &ldevidCreateFlags{out: out}); !errors.As(err, &target) {
		t.Fatalf("err = %v, want ErrCreateLDevIDFailed", err)
	}
	if got := b.out.String(); strings.Contains(got, "issued successfully") {
		t.Fatalf("success is printed although no file is written: %q", got)
	}
}
