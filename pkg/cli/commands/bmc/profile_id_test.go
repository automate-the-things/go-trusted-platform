package bmc

import (
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestMACCommand_ProfileIDIsANumber(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"macs":["00:25:90:aa:bb:01"]}`)
	}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	block := &pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}
	if err := os.WriteFile(ca, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(id string) error {
		cmd := newMACCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
		cmd.SetArgs([]string{"--server-url", server.URL, "--ca-cert", ca, "--profile-id", id})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		return cmd.ExecuteContext(t.Context())
	}

	for _, id := range []string{"42/power", "../42", "42?x=1", "42#x", "0", "-1", "abc", "18446744073709551616"} {
		var invalid ErrInvalidProfileID
		if err := run(id); !errors.As(err, &invalid) || invalid.ID != id {
			t.Errorf("profile %q: error = %v, want ErrInvalidProfileID", id, err)
		}
	}
	if len(paths) != 0 {
		t.Errorf("requests = %v, want none", paths)
	}

	// The same server answers an ID that is a number, in its decimal form.
	if err := run("0042"); err != nil {
		t.Fatalf("profile 0042: %v", err)
	}
	if len(paths) != 1 || !slices.ContainsFunc(paths, func(p string) bool { return strings.HasSuffix(p, "/42/macs") }) {
		t.Errorf("requests = %v, want one that ends in /42/macs", paths)
	}
}
