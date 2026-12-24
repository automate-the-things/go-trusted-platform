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

package iso

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

var errFIPSBuilder = errors.New("exit status 1")

// recordingContainerRuntime records each runtime invocation as one line and
// fails the first whose subcommand is failOn.
type recordingContainerRuntime struct {
	calls  []string
	failOn string
}

func (r *recordingContainerRuntime) run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if r.failOn != "" && args[0] == r.failOn {
		return nil, errFIPSBuilder
	}
	return nil, nil
}

func TestRunBuilderContainerCopiesOutputWithoutBindMounts(t *testing.T) {
	rec := &recordingContainerRuntime{}
	out := t.TempDir()
	if err := runBuilderContainer(context.Background(), rec.run, "docker", "FIPS kernel", "kernel-img:1", out, "make build"); err != nil {
		t.Fatal(err)
	}

	var verbs []string
	for _, call := range rec.calls {
		verbs = append(verbs, strings.Fields(call)[1])
		// "rm -f -v" removes the anonymous volumes; only create/start could mount.
		if strings.Contains(call, " create ") && strings.Contains(call, " -v ") {
			t.Errorf("host bind mount in %q", call)
		}
	}
	if got := strings.Join(verbs, ","); got != "create,start,cp,rm" {
		t.Fatalf("calls = %s, want create,start,cp,rm", got)
	}
	if !strings.HasSuffix(rec.calls[0], " kernel-img:1") {
		t.Errorf("create = %q", rec.calls[0])
	}
	if !strings.Contains(rec.calls[2], ":/output/. "+out) {
		t.Errorf("cp out = %q", rec.calls[2])
	}
}

func TestRunBuilderContainerReportsTheBuildHint(t *testing.T) {
	rec := &recordingContainerRuntime{failOn: "start"}
	err := runBuilderContainer(context.Background(), rec.run, "docker", "FIPS kernel", "kernel-img:1", t.TempDir(), "make build")

	var cmdErr *CommandOutputError
	if !errors.As(err, &cmdErr) {
		t.Fatalf("error = %T %v, want *CommandOutputError", err, err)
	}
	if !errors.Is(err, errFIPSBuilder) {
		t.Errorf("error %v does not wrap the runtime failure", err)
	}
	if !strings.Contains(cmdErr.Msg, "FIPS kernel using container kernel-img:1") || !strings.Contains(cmdErr.Detail, "make build") {
		t.Errorf("error = %+v", cmdErr)
	}
	if last := rec.calls[len(rec.calls)-1]; !strings.Contains(last, " rm -f -v ") {
		t.Errorf("failed build left its container behind; last call %q", last)
	}
}

// fakeFIPSRuntime is a container runtime whose `cp` writes the builder outputs
// to the host directory, as `cp <container>:/output/. <host directory>` does.
const fakeFIPSRuntime = `#!/bin/sh
set -e
[ "$1" = cp ] || exit 0
case "$3" in
*/openssl-output)
	mkdir -p "$3/usr/bin" "$3/usr/lib/ossl-modules"
	echo new > "$3/usr/bin/openssl"
	echo new > "$3/usr/lib/libssl.so.3"
	echo new > "$3/usr/lib/libcrypto.so.3"
	echo new > "$3/usr/lib/ossl-modules/fips.so"
	;;
*/kernel-output)
	echo new > "$3/vmlinuz-fips"
	echo new > "$3/modules-fips-6.12.1.tar.gz"
	;;
esac
`

// TestCopyFIPSArtifactsIgnoresAnEarlierBuild pins that a second build in the
// same work directory packages the modules of its own kernel: the tarball name
// carries the kernel version, so the earlier one is still there and sorts first.
func TestCopyFIPSArtifactsIgnoresAnEarlierBuild(t *testing.T) {
	dir := t.TempDir()
	runtime := filepath.Join(dir, "runtime")
	if err := os.WriteFile(runtime, []byte(fakeFIPSRuntime), 0o700); err != nil {
		t.Fatal(err)
	}
	config := &PlatformISOConfig{
		Directories: DirectoryConfig{
			Work: filepath.Join(dir, "work"),
			ISO:  filepath.Join(dir, "iso"),
		},
		Security: SecurityConfig{FIPSConfig: FIPSConfig{
			ContainerRuntime: runtime,
			OpenSSLContainer: "openssl-img:1",
			KernelContainer:  "kernel-img:1",
		}},
	}
	stale := []string{
		filepath.Join(config.Directories.Work, "fips-artifacts", "kernel-output", "modules-fips-6.1.9.tar.gz"),
		filepath.Join(config.Directories.Work, "fips-artifacts", "openssl-output", "usr", "lib", "stale.so"),
	}
	for _, path := range stale {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("stale\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := NewCustomizer(config, logging.DefaultLogger()).CopyFIPSArtifacts(context.Background()); err != nil {
		t.Fatal(err)
	}

	artifacts := filepath.Join(config.Directories.ISO, "fips-artifacts")
	for _, name := range []string{"vmlinuz-fips", "modules-fips.tar.gz"} {
		got, err := os.ReadFile(filepath.Join(artifacts, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "new\n" {
			t.Errorf("%s = %q, want this build's output", name, got)
		}
	}
	if _, err := os.Stat(filepath.Join(artifacts, "usr", "lib", "stale.so")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a library of the earlier build is on the ISO (stat error %v)", err)
	}
}
