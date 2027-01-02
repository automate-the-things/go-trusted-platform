package commands

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	authsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/auth"
)

// factorService is an in-process auth service that records the factor
// calls the CLI makes.
type factorService struct {
	err      error
	list     *authsvc.ListResult
	enrolled *authsvc.EnrollmentResult

	listUser   string
	addReq     *authsvc.AddFactorRequest
	removedID  string
	removeAll  bool
	rotatedID  string
	relabelID  string
	relabelled string
	closed     bool
}

func (f *factorService) AddFactor(_ context.Context, req *authsvc.AddFactorRequest) (*authsvc.EnrollmentResult, error) {
	f.addReq = req
	return f.enrolled, f.err
}

func (f *factorService) ListFactors(_ context.Context, user string) (*authsvc.ListResult, error) {
	f.listUser = user
	return f.list, f.err
}

func (f *factorService) RemoveFactor(_ context.Context, factorID string, force bool) error {
	f.removedID, f.removeAll = factorID, force
	return f.err
}

func (f *factorService) RotateFactor(_ context.Context, oldID string, req *authsvc.AddFactorRequest) (*authsvc.EnrollmentResult, error) {
	f.rotatedID, f.addReq = oldID, req
	return f.enrolled, f.err
}

func (f *factorService) RelabelFactor(_ context.Context, factorID, label string) error {
	f.relabelID, f.relabelled = factorID, label
	return f.err
}

func (f *factorService) Login(context.Context, *authsvc.LoginRequest) (*authsvc.LoginResult, error) {
	return nil, f.err
}

func (f *factorService) Close() error {
	f.closed = true
	return nil
}

func useFactorService(t *testing.T, svc *factorService) {
	t.Helper()
	t.Cleanup(SetAuthClientFactory(func(context.Context, *cli.CommonFlags) (authsvc.Service, error) {
		return svc, nil
	}))
}

func noFlags() *cli.CommonFlags { return &cli.CommonFlags{} }

func testEnrollment() *authsvc.EnrollmentResult {
	return &authsvc.EnrollmentResult{
		EnrollmentID: "enr-1",
		FactorName:   "fido2",
		UserID:       "alice",
		TenantID:     "acme",
		EnrolledAt:   time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC),
	}
}

func TestAuthFactorList_PrintsEveryEnrollment(t *testing.T) {
	var list authsvc.ListResult
	require.NoError(t, json.Unmarshal([]byte(`{"enrollments":[
		{"enrollment_id":"enr-1","factor_name":"mtls","user_id":"alice","enrolled_at":"2026-10-01T00:00:00Z"},
		{"enrollment_id":"enr-2","factor_name":"piv","user_id":"alice","tenant_id":"acme",
		 "enrolled_at":"2026-10-02T00:00:00Z","revoked_at":"2026-10-03T00:00:00Z"}],"total":2}`), &list))
	svc := &factorService{list: &list}
	useFactorService(t, svc)

	out, err := runCommand(t, newAuthFactorCommand(noFlags), "list", "--user", "alice")

	require.NoError(t, err)
	assert.Equal(t, "alice", svc.listUser)
	assert.True(t, svc.closed)
	assert.Contains(t, out, "enr-1\tmtls\talice\t\t2026-10-01T00:00:00Z\t-")
	assert.Contains(t, out, "enr-2\tpiv\talice\tacme\t2026-10-02T00:00:00Z\t2026-10-03T00:00:00Z")
}

func TestAuthFactorList_SaysWhenNothingIsEnrolled(t *testing.T) {
	useFactorService(t, &factorService{})

	out, err := runCommand(t, newAuthFactorCommand(noFlags), "list")

	require.NoError(t, err)
	assert.Equal(t, "(no enrolled factors)\n", out)
}

func TestAuthFactorList_JSONAndYAML(t *testing.T) {
	const want = `{"enrollments":[{"enrollment_id":"enr-1","factor_name":"mtls","user_id":"alice",
		"tenant_id":"acme","enrolled_at":"2026-10-01T00:00:00Z"}],"total":1}`
	var list authsvc.ListResult
	require.NoError(t, json.Unmarshal([]byte(want), &list))
	useFactorService(t, &factorService{list: &list})
	print := func(format cli.OutputFormat) string {
		out, err := runCommand(t, newAuthFactorCommand(func() *cli.CommonFlags {
			return &cli.CommonFlags{OutputFormat: format}
		}), "list")
		require.NoError(t, err)
		return out
	}

	assert.JSONEq(t, want, print(cli.OutputFormatJSON))
	assert.YAMLEq(t, print(cli.OutputFormatJSON), print(cli.OutputFormatYAML))

	useFactorService(t, &factorService{})
	assert.True(t, json.Valid([]byte(print(cli.OutputFormatJSON))), "no enrollment is still a JSON document")
}

func TestAuthFactorAdd_ForwardsTheFlagsAndPrintsTheEnrollment(t *testing.T) {
	svc := &factorService{enrolled: testEnrollment()}
	useFactorService(t, svc)

	out, err := runCommand(t, newAuthFactorCommand(noFlags), "add",
		"--type", "fido2", "--label", "yubikey", "--user", "alice", "--tenant", "acme", "--device", "dev-0")

	require.NoError(t, err)
	require.NotNil(t, svc.addReq)
	assert.Equal(t, authsvc.AddFactorRequest{
		Type: "fido2", Label: "yubikey", User: "alice", Tenant: "acme", FIDO2Device: "dev-0", PIVSlot: "9a",
	}, *svc.addReq)
	for _, want := range []string{"Enrollment ID: enr-1", "Tenant:        acme", "2026-10-30T12:00:00Z", "Label:         yubikey"} {
		assert.Contains(t, out, want)
	}
}

func TestAuthFactorRotate_RevokesTheOldIDAndPrintsTheNewOne(t *testing.T) {
	svc := &factorService{enrolled: testEnrollment()}
	useFactorService(t, svc)

	out, err := runCommand(t, newAuthFactorCommand(noFlags), "rotate", "enr-0", "--type", "fido2", "--label", "new")

	require.NoError(t, err)
	assert.Equal(t, "enr-0", svc.rotatedID)
	assert.Equal(t, "new", svc.addReq.Label)
	assert.Contains(t, out, "Old factor revoked: enr-0")
	assert.Contains(t, out, "New enrollment ID:  enr-1")
}

func TestAuthFactorAddAndRotate_JSONAndYAML(t *testing.T) {
	useFactorService(t, &factorService{enrolled: testEnrollment()})
	const enrolled = `"enrollment_id":"enr-1","factor_name":"fido2","user_id":"alice","tenant_id":"acme",
		"enrolled_at":"2026-10-30T12:00:00Z","label":"yubikey"`

	for format, equal := range map[cli.OutputFormat]func(assert.TestingT, string, string, ...any) bool{
		cli.OutputFormatJSON: assert.JSONEq,
		cli.OutputFormatYAML: assert.YAMLEq,
	} {
		getFlags := func() *cli.CommonFlags { return &cli.CommonFlags{OutputFormat: format} }

		out, err := runCommand(t, newAuthFactorCommand(getFlags), "add", "--type", "fido2", "--label", "yubikey")
		require.NoError(t, err)
		equal(t, "{"+enrolled+"}", out)

		out, err = runCommand(t, newAuthFactorCommand(getFlags), "rotate", "enr-0", "--type", "fido2", "--label", "yubikey")
		require.NoError(t, err)
		equal(t, "{"+enrolled+`,"revoked_id":"enr-0"}`, out)
	}
}

func TestAuthFactorRemoveAndRelabel_ForwardTheirArguments(t *testing.T) {
	svc := &factorService{}
	useFactorService(t, svc)

	out, err := runCommand(t, newAuthFactorCommand(noFlags), "remove", "enr-3", "--force")
	require.NoError(t, err)
	assert.Equal(t, "OK\n", out)
	assert.Equal(t, "enr-3", svc.removedID)
	assert.True(t, svc.removeAll)

	out, err = runCommand(t, newAuthFactorCommand(noFlags), "relabel", "enr-4", "--label", "backup key")
	require.NoError(t, err)
	assert.Equal(t, "OK\n", out)
	assert.Equal(t, "enr-4", svc.relabelID)
	assert.Equal(t, "backup key", svc.relabelled)
}

func TestAuthFactorCommands_RequireAFactorID(t *testing.T) {
	for _, verb := range []string{"remove", "rotate", "relabel"} {
		t.Run(verb, func(t *testing.T) {
			useFactorService(t, &factorService{})

			_, err := runCommand(t, newAuthFactorCommand(noFlags), verb)

			var missing *authsvc.ErrMissingFactorID
			require.ErrorAs(t, err, &missing)
			assert.Equal(t, "auth factor "+verb, missing.Op)
		})
	}
}

func factorVerbs() map[string][]string {
	return map[string][]string{
		"list":    {"list"},
		"add":     {"add", "--type", "mtls", "--label", "l"},
		"remove":  {"remove", "enr-1"},
		"rotate":  {"rotate", "enr-1"},
		"relabel": {"relabel", "enr-1", "--label", "l"},
	}
}

func TestAuthFactorCommands_ReturnTheServiceFailure(t *testing.T) {
	for name, args := range factorVerbs() {
		t.Run(name, func(t *testing.T) {
			svc := &factorService{err: errDaemonRefused}
			useFactorService(t, svc)

			_, err := runCommand(t, newAuthFactorCommand(noFlags), args...)

			require.ErrorIs(t, err, errDaemonRefused)
			assert.True(t, svc.closed, "the client is closed on failure too")
		})
	}
}

func TestAuthFactorCommands_ReturnTheClientFactoryFailure(t *testing.T) {
	for name, args := range factorVerbs() {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(SetAuthClientFactory(func(context.Context, *cli.CommonFlags) (authsvc.Service, error) {
				return nil, errDaemonRefused
			}))

			_, err := runCommand(t, newAuthFactorCommand(noFlags), args...)

			require.ErrorIs(t, err, errDaemonRefused)
		})
	}
}
