// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build integration

package iso

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDownloader is an ISOCommands whose Download fails on the calls named
// in fail (0-based) and otherwise writes a stand-in ISO at
// alpineISOPath(opts.WorkDir). Every other method panics through the nil
// embedded interface.
type fakeDownloader struct {
	ISOCommands
	fail  map[int]bool
	calls []DownloadOptions
}

func (f *fakeDownloader) Download(_ context.Context, opts DownloadOptions) (*DownloadResult, error) {
	n := len(f.calls)
	f.calls = append(f.calls, opts)
	if f.fail[n] {
		return nil, fmt.Errorf("fake download %d from %s failed", n, opts.Mirror)
	}
	p := alpineISOPath(opts.WorkDir)
	if err := os.WriteFile(p, []byte("iso"), 0o600); err != nil {
		return nil, err
	}
	return &DownloadResult{Success: true, ISOPath: p, Verified: true}, nil
}

// fatalTB records a Fatalf and ends the calling goroutine, as testing.T does.
type fatalTB struct {
	testing.TB
	fatal string
}

func (f *fatalTB) Fatalf(format string, args ...any) {
	f.fatal = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func newSharedISO(t *testing.T) *sharedISO {
	s := &sharedISO{}
	t.Cleanup(func() {
		if s.dir != "" {
			_ = os.RemoveAll(s.dir)
		}
	})
	return s
}

func assertDefaultDownload(t *testing.T, opts DownloadOptions, mirror string) {
	t.Helper()
	assert.Equal(t, mirror, opts.Mirror)
	assert.True(t, opts.Verify, "the checksum is verified on %s", mirror)
	assert.Equal(t, DefaultAlpineVersion, opts.Version)
	assert.Equal(t, DefaultArch, opts.Arch)
}

func TestSharedISO_FallbackMirrorServesWhenPrimaryFails(t *testing.T) {
	s := newSharedISO(t)
	fake := &fakeDownloader{fail: map[int]bool{0: true}}

	iso := s.get(t, context.Background(), fake)

	require.Len(t, fake.calls, 2)
	assertDefaultDownload(t, fake.calls[0], DefaultMirror)
	assertDefaultDownload(t, fake.calls[1], FallbackMirror)
	assert.Equal(t, alpineISOPath(s.dir), iso)
	assert.True(t, FileExists(iso), "the fallback download created %s", iso)

	t.Run("second get reuses the fixture", func(t *testing.T) {
		again := s.get(t, context.Background(), fake)
		assert.Equal(t, iso, again)
		assert.Len(t, fake.calls, 2, "no further download")
	})
}

func TestSharedISO_BothMirrorsFail(t *testing.T) {
	s := newSharedISO(t)
	fake := &fakeDownloader{fail: map[int]bool{0: true, 1: true}}
	tb := &fatalTB{TB: t}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.get(tb, context.Background(), fake)
	}()
	<-done

	require.Len(t, fake.calls, 2)
	assert.Contains(t, tb.fatal, "missing prerequisite")
	assert.Contains(t, tb.fatal, DefaultMirror+": fake download 0 from "+DefaultMirror+" failed")
	assert.Contains(t, tb.fatal, FallbackMirror+": fake download 1 from "+FallbackMirror+" failed")
	assert.Equal(t, 2, countWrapped(s.err), "both mirrors' errors are wrapped")
}

func TestSharedISO_PrimaryServes(t *testing.T) {
	s := newSharedISO(t)
	fake := &fakeDownloader{}

	iso := s.get(t, context.Background(), fake)

	require.Len(t, fake.calls, 1)
	assertDefaultDownload(t, fake.calls[0], DefaultMirror)
	assert.True(t, FileExists(iso))
}

// countWrapped returns how many errors err wraps directly.
func countWrapped(err error) int {
	var multi interface{ Unwrap() []error }
	if errors.As(err, &multi) {
		return len(multi.Unwrap())
	}
	return 0
}

const (
	// envCleanupChildMode makes TestSubtestCleanup run one subtest that ends
	// as the mode says, in a child process: a failing subtest would fail this
	// suite.
	envCleanupChildMode = "ISO_TEST_CLEANUP_CHILD_MODE"
	cleanupChildPass    = "pass"
	cleanupChildFail    = "fail"

	cleanupOwnDir       = "own"
	cleanupCreatedImage = "trusted-alpine-dev-x86_64.iso"
	cleanupEarlierImage = "trusted-alpine-earlier-x86_64.iso"
	cleanupSharedISO    = "shared.iso"
	cleanupReport       = "after-subtest"
)

// TestSubtestCleanup runs a subtest with SubtestWorkDir and
// RemoveCreatedImages in a child process and reads what the child saw right
// after the subtest ended, before its suite did.
func TestSubtestCleanup(t *testing.T) {
	if mode := os.Getenv(envCleanupChildMode); mode != "" {
		runCleanupChild(t, mode)
		return
	}

	for _, tc := range []struct {
		name, mode, skip string
		kept             bool
	}{
		{"passing subtest", cleanupChildPass, "", false},
		{"failing subtest", cleanupChildFail, "", false},
		{"passing subtest, cleanup off", cleanupChildPass, "1", true},
		{"failing subtest, cleanup off", cleanupChildFail, "1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{cleanupSharedISO, cleanupEarlierImage} {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600))
			}
			self, err := os.Executable()
			require.NoError(t, err)
			child := exec.CommandContext(t.Context(), self, "-test.run=^TestSubtestCleanup$")
			child.Dir = dir
			child.Env = append(os.Environ(), envCleanupChildMode+"="+tc.mode, EnvISOTestSkipCleanup+"="+tc.skip)

			out, err := child.CombinedOutput()

			if tc.mode == cleanupChildFail {
				require.Error(t, err, "the child's subtest fails: %s", out)
				assert.Contains(t, string(out), "planned failure")
			} else {
				require.NoError(t, err, "%s", out)
			}
			report, err := os.ReadFile(filepath.Join(dir, cleanupReport))
			require.NoError(t, err, "%s", out)
			assert.Equal(t, cleanupState(tc.kept, tc.kept), string(report))
			for _, name := range []string{cleanupSharedISO, cleanupEarlierImage} {
				content, err := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err, "%s is not the subtest's own", name)
				assert.Equal(t, name, string(content))
			}
		})
	}
}

// runCleanupChild runs the subtest in the current directory, then writes to
// cleanupReport whether the subtest's directory and image are still there.
func runCleanupChild(t *testing.T, mode string) {
	cwd, err := os.Getwd()
	require.NoError(t, err)

	t.Run("subtest", func(t *testing.T) {
		RemoveCreatedImages(t)
		dir := SubtestWorkDir(t, cwd, cleanupOwnDir)
		require.NoError(t, linkOrCopy(filepath.Join(cwd, cleanupSharedISO), alpineISOPath(dir)))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "iso", "boot"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(cwd, cleanupCreatedImage), []byte("image"), 0o600))
		if mode == cleanupChildFail {
			t.Fatal("planned failure")
		}
	})

	state := cleanupState(DirExists(filepath.Join(cwd, cleanupOwnDir)), FileExists(filepath.Join(cwd, cleanupCreatedImage)))
	require.NoError(t, os.WriteFile(filepath.Join(cwd, cleanupReport), []byte(state), 0o600))
}

// cleanupState is the text of a cleanupReport.
func cleanupState(dirKept, imageKept bool) string {
	return fmt.Sprintf("directory kept: %t, image kept: %t", dirKept, imageKept)
}
