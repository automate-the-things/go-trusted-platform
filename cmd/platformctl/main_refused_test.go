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

// refusingIAM refuses every operation of the tenant named in the request: "t-busy"
// with a reason, "t-silent" without one and "t-none" with a reply that carries
// no status.
type refusingIAM struct {
	platformv1.UnimplementedPlatformIAMServiceServer
}

func iamRefusal(tenant string) *platformv1.Status {
	switch tenant {
	case "t-busy":
		return &platformv1.Status{Message: "still referenced"}
	case "t-silent":
		return &platformv1.Status{}
	default:
		return nil
	}
}

func (refusingIAM) DeleteUser(_ context.Context, r *platformv1.DeleteIAMUserRequest) (*platformv1.DeleteIAMUserResponse, error) {
	return &platformv1.DeleteIAMUserResponse{Status: iamRefusal(r.GetTenantId())}, nil
}

func (refusingIAM) AssignRole(_ context.Context, r *platformv1.AssignIAMRoleRequest) (*platformv1.AssignIAMRoleResponse, error) {
	return &platformv1.AssignIAMRoleResponse{Status: iamRefusal(r.GetTenantId())}, nil
}

func (refusingIAM) RevokeRole(_ context.Context, r *platformv1.RevokeIAMRoleRequest) (*platformv1.RevokeIAMRoleResponse, error) {
	return &platformv1.RevokeIAMRoleResponse{Status: iamRefusal(r.GetTenantId())}, nil
}

func (refusingIAM) DeleteRole(_ context.Context, r *platformv1.DeleteIAMRoleRequest) (*platformv1.DeleteIAMRoleResponse, error) {
	return &platformv1.DeleteIAMRoleResponse{Status: iamRefusal(r.GetTenantId())}, nil
}

func (refusingIAM) DeleteGroup(_ context.Context, r *platformv1.DeleteIAMGroupRequest) (*platformv1.DeleteIAMGroupResponse, error) {
	return &platformv1.DeleteIAMGroupResponse{Status: iamRefusal(r.GetTenantId())}, nil
}

func (refusingIAM) DeleteTenant(_ context.Context, r *platformv1.DeleteIAMTenantRequest) (*platformv1.DeleteIAMTenantResponse, error) {
	return &platformv1.DeleteIAMTenantResponse{Status: iamRefusal(r.GetTenantId())}, nil
}

func (refusingIAM) DeletePolicy(_ context.Context, r *platformv1.DeleteIAMPolicyRequest) (*platformv1.DeleteIAMPolicyResponse, error) {
	return &platformv1.DeleteIAMPolicyResponse{Status: iamRefusal(r.GetTenantId())}, nil
}

func (refusingIAM) DeleteApp(_ context.Context, r *platformv1.DeleteIAMAppRequest) (*platformv1.DeleteIAMAppResponse, error) {
	return &platformv1.DeleteIAMAppResponse{Status: iamRefusal(r.GetTenantId())}, nil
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
	platformv1.RegisterPlatformIAMServiceServer(srv, refusingIAM{})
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

// In table mode a refused IAM operation prints the server's reason in its
// failure line, and nothing on stderr.
func TestMain_RefusedIAMOperationPrintsTheReasonOnce(t *testing.T) {
	config := refusingDaemonConfig(t)
	const silent = "the server did not report success"
	reasons := map[string]string{"t-busy": "still referenced", "t-silent": silent, "t-none": silent}
	tests := []struct {
		verb []string
		args []string
		want string // the failure line up to the reason; TENANT stands for the tenant
	}{
		{[]string{"user", "delete"}, []string{"u1"}, "[ERROR] Failed to delete user u1"},
		{[]string{"user", "assign-role"}, []string{"u1", "r1"}, "[ERROR] Failed to assign role 'r1' to user u1"},
		{[]string{"user", "revoke-role"}, []string{"u1", "r1"}, "[ERROR] Failed to revoke role 'r1' from user u1"},
		{[]string{"role", "delete"}, []string{"r1"}, "[ERROR] Failed to delete role: r1"},
		{[]string{"group", "delete"}, []string{"g1"}, "[ERROR] Failed to delete group: g1"},
		{[]string{"tenant", "delete"}, nil, "[ERROR] Failed to delete tenant TENANT"},
		{[]string{"policy", "delete"}, []string{"p1"}, "[ERROR] Failed to delete policy p1 from tenant TENANT"},
		{[]string{"app", "delete"}, []string{"c1"}, "[WARNING] Application deletion may not have completed: c1"},
	}
	for _, tt := range tests {
		for tenant, reason := range reasons {
			t.Run(strings.Join(tt.verb, " ")+" "+tenant, func(t *testing.T) {
				args := append([]string{"--config", config, "--no-color", "-o", "table", "iam"}, tt.verb...)
				args = append(append(args, tenant), tt.args...)
				stdout, stderr, code := runPlatformctl(t, args...)
				if code != 1 {
					t.Errorf("exit code = %d, want 1", code)
				}
				want := strings.ReplaceAll(tt.want, "TENANT", tenant) + ": " + reason + "\n"
				if stdout != want {
					t.Errorf("stdout = %q, want %q", stdout, want)
				}
				if stderr != "" {
					t.Errorf("stderr = %q, want it empty", stderr)
				}
			})
		}
	}
}

// A reply without a status says nothing in JSON, so the refusal is on stderr.
func TestMain_IAMReplyWithoutStatusIsReportedOnStderr(t *testing.T) {
	config := refusingDaemonConfig(t)
	_, stderr, code := runPlatformctl(t, "--config", config, "--no-color", "-o", "json", "iam", "user", "delete", "t-none", "u1")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if want := "Error: failed to delete user: the server did not report success\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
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
