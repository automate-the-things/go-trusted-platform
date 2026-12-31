package iam

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	iamsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/iam"
)

// iamRunCase is one CLI run function plus the WrappedError message it
// reports when the IAM service fails.
type iamRunCase struct {
	name     string
	failMsg  string
	run      func(f *cli.CommonFlags) error
	want     iamWant
	rejected *iamWant // the rejected server's outcome; nil when it prints the same as want
}

// iamWant is the outcome one response prints. fields holds top-level
// JSON/YAML fields, compared through fmt.Sprint so both decoders agree;
// table holds substrings of the table rendering.
type iamWant struct {
	fields map[string]string
	table  []string
}

// wantFor returns the outcome expected from the named fake server.
func (tc iamRunCase) wantFor(srvName string) iamWant {
	if srvName == "rejected" && tc.rejected != nil {
		return *tc.rejected
	}
	return tc.want
}

// statusWant is the outcome of a status-bearing command: the Status fields
// and the one table line its success or failure branch prints.
func statusWant(success bool, line string) iamWant {
	return iamWant{
		fields: map[string]string{"success": fmt.Sprint(success), "message": "done"},
		table:  []string{line},
	}
}

// rejectedStatus is the status outcome the rejected server produces.
func rejectedStatus(line string) *iamWant {
	want := statusWant(false, line)
	return &want
}

// iamDecoders decode the structured output formats into top-level fields.
var iamDecoders = map[cli.OutputFormat]func([]byte, any) error{
	cli.OutputFormatJSON: json.Unmarshal,
	cli.OutputFormatYAML: yaml.Unmarshal,
}

// assertIAMOutput checks the printed output against want: substrings for
// the table format, decoded fields for JSON and YAML.
func assertIAMOutput(t *testing.T, format cli.OutputFormat, out string, want iamWant) {
	t.Helper()
	decode, structured := iamDecoders[format]
	if !structured {
		for _, line := range want.table {
			require.Contains(t, out, line)
		}
		return
	}
	var got map[string]any
	require.NoError(t, decode([]byte(out), &got), out)
	for key, value := range want.fields {
		require.Contains(t, got, key, out)
		require.Equal(t, value, fmt.Sprint(got[key]), key)
	}
}

// captureStdout runs fn with os.Stdout redirected and returns what it printed.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdout
	os.Stdout = w

	var buf bytes.Buffer
	copied := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(&buf, r)
		copied <- copyErr
	}()

	runErr := fn()
	os.Stdout = orig
	require.NoError(t, w.Close())
	require.NoError(t, <-copied)
	require.NoError(t, r.Close())
	return buf.String(), runErr
}

func iamRunCases(policyFile string) []iamRunCase {
	user := map[string]string{"id": "u1", "email": "u1@example.com", "mfa_verified": "true"}
	role := map[string]string{"id": "r1", "name": "Reader"}
	group := map[string]string{"id": "g1", "name": "Ops"}
	tenant := map[string]string{"id": "t1", "name": "Acme"}
	policy := map[string]string{"name": "p1", "priority": "10"}
	app := map[string]string{"client_id": "c1", "name": "portal"}
	listed := map[string]string{"total": "1"}

	return []iamRunCase{
		{
			name: "UserCreate", failMsg: "failed to create user",
			run: func(f *cli.CommonFlags) error {
				return runUserCreate(f, "t1", "u1@example.com", "User One", "admin", "ops", "dept=eng")
			},
			want: iamWant{user, []string{"[SUCCESS] User created successfully: u1", "u1@example.com"}},
		},
		{
			name: "UserGet", failMsg: "failed to get user",
			run:  func(f *cli.CommonFlags) error { return runUserGet(f, "t1", "u1") },
			want: iamWant{user, []string{"u1@example.com"}},
		},
		{
			name: "UserList", failMsg: "failed to list users",
			run: func(f *cli.CommonFlags) error {
				return runUserList(f, "t1", 1, 10, iamsvc.UserListFilter{})
			},
			want: iamWant{listed, []string{"u1@example.com"}},
		},
		{
			name: "UserUpdate", failMsg: "failed to update user",
			run: func(f *cli.CommonFlags) error {
				return runUserUpdate(f, "t1", "u1", "new@example.com", "New", "admin", "ops", "dept=ops")
			},
			want: iamWant{user, []string{"[SUCCESS] User updated successfully: u1"}},
		},
		{
			name: "UserDelete", failMsg: "failed to delete user",
			run:      func(f *cli.CommonFlags) error { return runUserDelete(f, "t1", "u1") },
			want:     statusWant(true, "[SUCCESS] User u1 deleted successfully"),
			rejected: rejectedStatus("[ERROR] Failed to delete user u1"),
		},
		{
			name: "UserAssignRole", failMsg: "failed to assign role",
			run:      func(f *cli.CommonFlags) error { return runUserAssignRole(f, "t1", "u1", "r1") },
			want:     statusWant(true, "[SUCCESS] Role 'r1' assigned to user u1"),
			rejected: rejectedStatus("[ERROR] Failed to assign role 'r1' to user u1"),
		},
		{
			name: "UserRevokeRole", failMsg: "failed to revoke role",
			run:      func(f *cli.CommonFlags) error { return runUserRevokeRole(f, "t1", "u1", "r1") },
			want:     statusWant(true, "[SUCCESS] Role 'r1' revoked from user u1"),
			rejected: rejectedStatus("[ERROR] Failed to revoke role 'r1' from user u1"),
		},
		{
			name: "RoleCreate", failMsg: "failed to create role",
			run: func(f *cli.CommonFlags) error {
				return runRoleCreate(f, "t1", "r1", "Reader", "read only", []string{"vm:read"})
			},
			want: iamWant{role, []string{"[SUCCESS] Role created successfully: r1", "Reader"}},
		},
		{
			name: "RoleGet", failMsg: "failed to get role",
			run:  func(f *cli.CommonFlags) error { return runRoleGet(f, "t1", "r1") },
			want: iamWant{role, []string{"Reader", "vm:read"}},
		},
		{
			name: "RoleList", failMsg: "failed to list roles",
			run:  func(f *cli.CommonFlags) error { return runRoleList(f, "t1", 1, 10) },
			want: iamWant{listed, []string{"Reader"}},
		},
		{
			name: "RoleUpdate", failMsg: "failed to update role",
			run: func(f *cli.CommonFlags) error {
				return runRoleUpdate(f, "t1", "r1", "Reader", "read only", []string{"vm:read"})
			},
			want: iamWant{role, []string{"[SUCCESS] Role updated successfully: r1"}},
		},
		{
			name: "RoleDelete", failMsg: "failed to delete role",
			run:      func(f *cli.CommonFlags) error { return runRoleDelete(f, "t1", "r1") },
			want:     statusWant(true, "[SUCCESS] Role deleted successfully: r1"),
			rejected: rejectedStatus("[ERROR] Failed to delete role: r1"),
		},
		{
			name: "GroupCreate", failMsg: "failed to create group",
			run: func(f *cli.CommonFlags) error {
				return runGroupCreate(f, "t1", "g1", "Ops", "operators")
			},
			want: iamWant{group, []string{"[SUCCESS] Group created successfully: g1", "Ops"}},
		},
		{
			name: "GroupGet", failMsg: "failed to get group",
			run:  func(f *cli.CommonFlags) error { return runGroupGet(f, "t1", "g1") },
			want: iamWant{group, []string{"Ops", "operators"}},
		},
		{
			name: "GroupList", failMsg: "failed to list groups",
			run:  func(f *cli.CommonFlags) error { return runGroupList(f, "t1", 1, 10) },
			want: iamWant{listed, []string{"Ops"}},
		},
		{
			name: "GroupUpdate", failMsg: "failed to update group",
			run: func(f *cli.CommonFlags) error {
				return runGroupUpdate(f, "t1", "g1", "Ops", "operators")
			},
			want: iamWant{group, []string{"[SUCCESS] Group updated successfully: g1"}},
		},
		{
			name: "GroupDelete", failMsg: "failed to delete group",
			run:      func(f *cli.CommonFlags) error { return runGroupDelete(f, "t1", "g1") },
			want:     statusWant(true, "[SUCCESS] Group deleted successfully: g1"),
			rejected: rejectedStatus("[ERROR] Failed to delete group: g1"),
		},
		{
			name: "TenantCreate", failMsg: "failed to create tenant",
			run: func(f *cli.CommonFlags) error {
				return runTenantCreate(f, "t1", "Acme", 25, true)
			},
			want: iamWant{tenant, []string{"[SUCCESS] Tenant created successfully: t1", "Acme"}},
		},
		{
			name: "TenantGet", failMsg: "failed to get tenant",
			run:  func(f *cli.CommonFlags) error { return runTenantGet(f, "t1") },
			want: iamWant{tenant, []string{"Acme"}},
		},
		{
			name: "TenantList", failMsg: "failed to list tenants",
			run:  func(f *cli.CommonFlags) error { return runTenantList(f, 1, 10) },
			want: iamWant{map[string]string{"total": "2"}, []string{"Acme"}},
		},
		{
			name: "TenantUpdate", failMsg: "failed to get tenant for update",
			run: func(f *cli.CommonFlags) error {
				return runTenantUpdate(f, "t1", "Acme Corp", 50, true, false, true)
			},
			want: iamWant{tenant, []string{"[SUCCESS] Tenant updated successfully: t1"}},
		},
		{
			name: "TenantDelete", failMsg: "failed to delete tenant",
			run:      func(f *cli.CommonFlags) error { return runTenantDelete(f, "t1") },
			want:     statusWant(true, "[SUCCESS] Tenant t1 deleted successfully"),
			rejected: rejectedStatus("[ERROR] Failed to delete tenant t1"),
		},
		{
			name: "PolicyCreate", failMsg: "failed to create policy",
			run: func(f *cli.CommonFlags) error {
				return runPolicyCreate(f, "t1", "p1", "allow reads", 10, policyFile, "env=dev")
			},
			want: iamWant{policy, []string{"[SUCCESS] Policy created successfully: p1", "allow reads"}},
		},
		{
			name: "PolicyGet", failMsg: "failed to get policy",
			run:  func(f *cli.CommonFlags) error { return runPolicyGet(f, "t1", "p1") },
			want: iamWant{policy, []string{"allow reads", "Policy Spec: \nrules: []"}},
		},
		{
			name: "PolicyList", failMsg: "failed to list policies",
			run:  func(f *cli.CommonFlags) error { return runPolicyList(f, "t1", 1, 10) },
			want: iamWant{listed, []string{"p1", "Total Count: 1"}},
		},
		{
			name: "PolicyUpdate", failMsg: "failed to update policy",
			run: func(f *cli.CommonFlags) error {
				return runPolicyUpdate(f, "t1", "p1", "allow reads", 10, policyFile, "env=dev")
			},
			want: iamWant{policy, []string{"[SUCCESS] Policy updated successfully: p1"}},
		},
		{
			name: "PolicyDelete", failMsg: "failed to delete policy",
			run:      func(f *cli.CommonFlags) error { return runPolicyDelete(f, "t1", "p1") },
			want:     statusWant(true, "[SUCCESS] Policy p1 deleted successfully from tenant t1"),
			rejected: rejectedStatus("[ERROR] Failed to delete policy p1 from tenant t1"),
		},
		{
			name: "PolicyValidate", failMsg: "failed to validate policy",
			run:  func(f *cli.CommonFlags) error { return runPolicyValidate(f, "t1", policyFile) },
			want: iamWant{map[string]string{"valid": "true"}, []string{"[SUCCESS] Policy is valid"}},
			rejected: &iamWant{
				map[string]string{"valid": "false", "errors": "[rules: required]"},
				[]string{"[ERROR] Policy validation failed", "Errors: \n", "  1. rules: required\n"},
			},
		},
		{
			name: "PolicyTest", failMsg: "failed to test policy",
			run: func(f *cli.CommonFlags) error {
				return runPolicyTest(f, "t1", "u1", "admin", "ops", "read", "vm/1", "ip=198.51.100.1")
			},
			want: iamWant{
				map[string]string{
					"allowed": "true", "matched_policy": "p1", "matched_rule": "allow-read", "evaluation_time_ns": "1200",
				},
				[]string{
					"[SUCCESS] Access ALLOWED", "Subject: u1", "Action: read", "Resource: vm/1",
					"Matched Policy: p1", "Matched Rule: allow-read", "Evaluation Time: 1.2µs",
				},
			},
			rejected: &iamWant{
				map[string]string{"allowed": "false", "evaluation_time_ns": "1200"},
				[]string{"[ERROR] Access DENIED", "Subject: u1", "Resource: vm/1", "Evaluation Time: 1.2µs"},
			},
		},
		{
			name: "AppRegister", failMsg: "failed to register application",
			run: func(f *cli.CommonFlags) error {
				return runAppRegister(f, "t1", "portal", "https://portal/cb", "authorization_code", "code", "/portal")
			},
			want: iamWant{app, []string{"[SUCCESS] Application registered successfully: portal", "s3cret"}},
		},
		{
			name: "AppGet", failMsg: "failed to get application",
			run:  func(f *cli.CommonFlags) error { return runAppGet(f, "t1", "c1") },
			want: iamWant{app, []string{"portal", "https://portal/cb"}},
		},
		{
			name: "AppList", failMsg: "failed to list applications",
			run:  func(f *cli.CommonFlags) error { return runAppList(f, "t1", 1, 10) },
			want: iamWant{listed, []string{"portal"}},
		},
		{
			name: "AppUpdate", failMsg: "failed to update application",
			run: func(f *cli.CommonFlags) error {
				return runAppUpdate(f, "t1", "c1", "portal", "https://portal/cb", "authorization_code", "code", "/portal")
			},
			want: iamWant{app, []string{"[SUCCESS] Application updated successfully: portal"}},
		},
		{
			name: "AppDelete", failMsg: "failed to delete application",
			run:      func(f *cli.CommonFlags) error { return runAppDelete(f, "t1", "c1") },
			want:     statusWant(true, "[SUCCESS] Application deleted successfully: c1"),
			rejected: rejectedStatus("[WARNING] Application deletion may not have completed: c1"),
		},
		{
			name: "AppRotateSecret", failMsg: "failed to rotate application secret",
			run: func(f *cli.CommonFlags) error {
				return runAppRotateSecret(f, "t1", "c1")
			},
			want: iamWant{
				map[string]string{"client_id": "c1", "name": "portal", "client_secret": "n3w"},
				[]string{"[SUCCESS] Client secret rotated successfully for: portal", "n3w"},
			},
		},
	}
}

func writePolicyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(path, []byte("rules: []\n"), 0o600))
	return path
}

// TestRunCommands964_Success runs every command against a healthy service in
// every output format, and again with rejected operations: a refused one prints
// the refusal and returns an error.
func TestRunCommands964_Success(t *testing.T) {
	policyFile := writePolicyFile(t)
	servers := map[string]*fakeIAMServer{
		"populated": {},
		"rejected":  {rejected: true},
	}
	formats := []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML}

	for srvName, srv := range servers {
		flags := startFakeIAM(t, srv)
		for _, format := range formats {
			for _, tc := range iamRunCases(policyFile) {
				t.Run(srvName+"/"+string(format)+"/"+tc.name, func(t *testing.T) {
					out, err := captureStdout(t, func() error { return tc.run(flags(format)) })
					want := tc.wantFor(srvName)
					if want.fields["success"] == "false" {
						var wrapped *WrappedError
						require.ErrorAs(t, err, &wrapped)
						require.Equal(t, tc.failMsg, wrapped.Msg)
						var reason *MessageError
						require.ErrorAs(t, err, &reason)
						require.Equal(t, "done", reason.Msg)
					} else {
						require.NoError(t, err)
					}
					assertIAMOutput(t, format, out, want)
				})
			}
		}
	}
}

// TestRunCommands964_EmptyResults covers the "nothing found" table output of
// every list command.
func TestRunCommands964_EmptyResults(t *testing.T) {
	flags := startFakeIAM(t, &fakeIAMServer{empty: true})(cli.OutputFormatTable)

	lists := map[string]func() error{
		"users":    func() error { return runUserList(flags, "t1", 1, 10, iamsvc.UserListFilter{}) },
		"roles":    func() error { return runRoleList(flags, "t1", 1, 10) },
		"groups":   func() error { return runGroupList(flags, "t1", 1, 10) },
		"tenants":  func() error { return runTenantList(flags, 1, 10) },
		"policies": func() error { return runPolicyList(flags, "t1", 1, 10) },
		"apps":     func() error { return runAppList(flags, "t1", 1, 10) },
	}
	for name, run := range lists {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, run())
		})
	}
}

// TestRunCommands964_ServiceError asserts every command wraps a service
// failure in a WrappedError carrying its own message and the cause.
func TestRunCommands964_ServiceError(t *testing.T) {
	flags := startFakeIAM(t, &fakeIAMServer{fail: true})
	for _, tc := range iamRunCases(writePolicyFile(t)) {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run(flags(cli.OutputFormatJSON))
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			require.Equal(t, tc.failMsg, wrapped.Msg)
			require.Equal(t, codes.Internal, status.Code(err))
			require.Contains(t, err.Error(), tc.failMsg)
		})
	}
}

// TestRunCommands964_InvalidOutputFormat asserts every command rejects an
// unknown output format after a successful call.
func TestRunCommands964_InvalidOutputFormat(t *testing.T) {
	flags := startFakeIAM(t, &fakeIAMServer{})
	for _, tc := range iamRunCases(writePolicyFile(t)) {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run(flags(cli.OutputFormat("xml")))
			var invalid cli.ErrInvalidOutputFormat
			require.ErrorAs(t, err, &invalid)
			require.Equal(t, "xml", invalid.Format)
		})
	}
}
