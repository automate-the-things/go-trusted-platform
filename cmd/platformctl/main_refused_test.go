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

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// runMainEnv makes TestRunMain run platformctl's main in a child process.
const runMainEnv = "PLATFORMCTL_TEST_RUN_MAIN"

// TestRunMain is not a test of its own: runPlatformctl starts it in a child
// process, where it runs main with the arguments after "--".
func TestRunMain(t *testing.T) {
	if os.Getenv(runMainEnv) == "" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{"platformctl"}, os.Args[i+1:]...)
			break
		}
	}
	main()
	os.Exit(0)
}

// runPlatformctl runs main with args in a child process and returns its two
// streams and exit code.
func runPlatformctl(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestRunMain$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("run platformctl: %v", err)
	}
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

// refusingCompute refuses to suspend a VM in its reply and fails to resume one.
type refusingCompute struct {
	platformv1.UnimplementedComputeServiceServer
}

func (refusingCompute) SuspendVM(context.Context, *platformv1.SuspendVMRequest) (*platformv1.SuspendVMResponse, error) {
	return &platformv1.SuspendVMResponse{Status: &platformv1.Status{Message: "busy"}}, nil
}

func (refusingCompute) ResumeVM(context.Context, *platformv1.ResumeVMRequest) (*platformv1.ResumeVMResponse, error) {
	return nil, status.Error(codes.FailedPrecondition, "no hypervisor")
}

// refusingVTPM refuses to start a vTPM that is already running.
type refusingVTPM struct {
	platformv1.UnimplementedVTPMServiceServer
}

func (refusingVTPM) StartVTPM(_ context.Context, r *platformv1.StartVTPMRequest) (*platformv1.StartVTPMResponse, error) {
	return &platformv1.StartVTPMResponse{
		BundleId: r.GetBundleId(),
		Running:  true,
		Status:   &platformv1.Status{Message: "bundle is locked"},
	}, nil
}

// refusingDaemonConfig serves the refusing services on a unix socket and
// returns a platformctl configuration that connects to it.
func refusingDaemonConfig(t *testing.T) string {
	t.Helper()
	// A short directory: a unix socket path is limited to 108 bytes.
	dir, err := os.MkdirTemp("", "pc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "s.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	platformv1.RegisterComputeServiceServer(srv, refusingCompute{})
	platformv1.RegisterVTPMServiceServer(srv, refusingVTPM{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	config := filepath.Join(dir, "config.yaml")
	body := "current_context: test\ncontexts:\n  - name: test\n    type: local\n    local:\n      socket_path: " + sock + "\n"
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return config
}

// A refusal the command printed as its result is on stdout only: stderr stays
// empty, so a caller that merges the streams still reads one document.
func TestMain_RefusedReplyIsReportedOnce(t *testing.T) {
	config := refusingDaemonConfig(t)
	suspend := []string{"compute", "suspend", "vm-1"}
	start := []string{"vtpm", "start", "--bundle-id", "b-1"}
	tests := []struct {
		name   string
		args   []string
		format string
		want   string
	}{
		{"suspend table", suspend, "table", "[ERROR] Failed to suspend VM: busy\n"},
		{"suspend json", suspend, "json", "{\n  \"success\": false,\n  \"message\": \"busy\"\n}\n"},
		{"suspend yaml", suspend, "yaml", "success: false\nmessage: busy\n"},
		{"vtpm start table", start, "table", "[ERROR] Failed to start vTPM for bundle: b-1: bundle is locked\n"},
		{"vtpm start json", start, "json", "{\n  \"bundle_id\": \"b-1\",\n  \"running\": true,\n  \"status\": {\n    \"success\": false,\n    \"message\": \"bundle is locked\"\n  }\n}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"--config", config, "--no-color", "-o", tt.format}, tt.args...)
			stdout, stderr, code := runPlatformctl(t, args...)
			if code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if stdout != tt.want {
				t.Errorf("stdout = %q, want %q", stdout, tt.want)
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want it empty", stderr)
			}
		})
	}
}

// A failure the command did not print is still described on stderr.
func TestMain_FailedCallIsReportedOnStderr(t *testing.T) {
	config := refusingDaemonConfig(t)
	stdout, stderr, code := runPlatformctl(t, "--config", config, "--no-color", "-o", "json", "compute", "resume", "vm-1")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it empty", stdout)
	}
	if !strings.HasPrefix(stderr, "Error: ") || !strings.Contains(stderr, "no hypervisor") {
		t.Errorf("stderr = %q, want the call's failure", stderr)
	}
}
