package daemon

import (
	"context"
	"crypto/x509"
	"slices"
	"strconv"
	"strings"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

// The tests in this file answer the Codex review of #2082 (Refs #2016).

// checkCertificateSubject resolves a certificate subject (an email when it
// holds an '@', as the test fixtures' SAN emails do, else a CN username) to
// its stored user's ID, as mtlsPeerAuthenticator does at the handshake, and
// asks CheckPeerPermission with that ID as the peer's Subject.
func checkCertificateSubject(authz *iamTokenAuthorizer, peer *platformtoken.AuthorizedContext, resource, action string) (bool, error) {
	user, ok := lookupCertificateUser(context.Background(), authz.iam, peer.TenantID,
		certificateUserMatcher(peer.Subject, strings.Contains(peer.Subject, "@")))
	if !ok {
		return false, nil
	}
	resolved := *peer
	resolved.Subject = user.ID
	return authz.CheckPeerPermission(context.Background(), &resolved, resource, action)
}

// TestCertificateSubjectIsEmail: a subject is looked up by email only when it
// came from the certificate's SAN email, never because a CN holds an '@'.
func TestCertificateSubjectIsEmail(t *testing.T) {
	t.Parallel()
	assert.True(t, certificateSubjectIsEmail(&auth.Identity{ID: "ops@acme.example", Email: "ops@acme.example"}))
	assert.False(t, certificateSubjectIsEmail(&auth.Identity{ID: "ops@acme.example", Name: "ops@acme.example"}),
		"a CN holding an '@' is a username")
	assert.False(t, certificateSubjectIsEmail(&auth.Identity{ID: "ops", Name: "ops", Email: "ops@acme.example"}))
	assert.False(t, certificateSubjectIsEmail(nil))

	byName := &sdkiam.User{ID: "7101", TenantID: "acme", Username: "ops@acme.example", Lifecycle: "active"}
	byMail := &sdkiam.User{ID: "7102", TenantID: "acme", Username: "ops", Email: "ops@acme.example", Lifecycle: "active"}
	iam := &storedUsersIAM{pageSize: 10, users: []*sdkiam.User{byMail, byName}}

	user, ok := lookupCertificateUser(context.Background(), iam, "acme", certificateUserMatcher("ops@acme.example", false))
	require.True(t, ok)
	assert.Equal(t, "7101", user.ID, "a CN subject matches the username, not the email")

	user, ok = lookupCertificateUser(context.Background(), iam, "acme", certificateUserMatcher("OPS@acme.example", true))
	require.True(t, ok)
	assert.Equal(t, "7102", user.ID, "a SAN email subject matches the email")
}

// TestIAMTokenAuthorizer_CheckPeerPermission_RefusesInactiveUser: a disabled
// IAM user loses certificate access before the PEP is asked.
func TestIAMTokenAuthorizer_CheckPeerPermission_RefusesInactiveUser(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		lifecycle string
		want      bool
	}{
		{"active", true},
		{"disabled", false},
		{"suspended", false},
		{"locked", false},
		{"pending", false},
	} {
		var asked []*sdkiam.CheckRequest
		user := &sdkiam.User{ID: "7501", TenantID: "acme", Username: "ops", Lifecycle: tc.lifecycle, Roles: []string{"kms-operator"}}
		authz := &iamTokenAuthorizer{
			pep: pepGrantingRole("kms-operator", "kms", "delete", &asked),
			iam: &storedUsersIAM{pageSize: 10, users: []*sdkiam.User{user}},
		}
		peer := &platformtoken.AuthorizedContext{Subject: "7501", TenantID: "acme"}
		allowed, err := authz.CheckPeerPermission(context.Background(), peer, "kms", "delete")
		require.NoError(t, err, tc.lifecycle)
		assert.Equal(t, tc.want, allowed, tc.lifecycle)
		if !tc.want {
			assert.Empty(t, asked, "the PEP is not asked for a %s user", tc.lifecycle)
		}
	}
}

// TestIAMTokenAuthorizer_CheckPeerPermission_RefusesUnfinishedPaging: a page
// that says HasMore but names no next page leaves the lookup unfinished, so
// even a first-page match is refused; a duplicate on a later page is
// ambiguous.
func TestIAMTokenAuthorizer_CheckPeerPermission_RefusesUnfinishedPaging(t *testing.T) {
	t.Parallel()
	first := &sdkiam.User{ID: "7601", TenantID: "acme", Username: "ops", Lifecycle: "active", Roles: []string{"kms-operator"}}
	other := &sdkiam.User{ID: "7602", TenantID: "acme", Username: "other", Lifecycle: "active"}

	t.Run("HasMore without a token", func(t *testing.T) {
		var asked []*sdkiam.CheckRequest
		iam := &storedUsersIAM{pageSize: 1, omitToken: true, users: []*sdkiam.User{first, other}}
		authz := &iamTokenAuthorizer{pep: pepGrantingRole("kms-operator", "kms", "delete", &asked), iam: iam}
		allowed, err := authz.CheckPeerPermission(context.Background(),
			&platformtoken.AuthorizedContext{Subject: "7601", TenantID: "acme"}, "kms", "delete")
		require.NoError(t, err)
		assert.False(t, allowed, "a first-page match with more pages unread is refused")
		assert.Empty(t, asked)
	})
	t.Run("TotalCount above the users read", func(t *testing.T) {
		dup := &sdkiam.User{ID: "7604", TenantID: "acme", Username: "ops", Lifecycle: "active"}
		iam := &storedUsersIAM{pageSize: 1, omitToken: true, omitHasMore: true, users: []*sdkiam.User{first, dup}}
		_, ok := lookupCertificateUser(context.Background(), iam, "acme", certificateUserMatcher("ops", false))
		assert.False(t, ok, "a first-page match with a duplicate beyond the page is refused")
	})
	t.Run("a duplicate on a later page", func(t *testing.T) {
		dup := &sdkiam.User{ID: "7603", TenantID: "acme", Username: "ops", Lifecycle: "active"}
		iam := &storedUsersIAM{pageSize: 1, users: []*sdkiam.User{first, other, dup}}
		_, ok := lookupCertificateUser(context.Background(), iam, "acme", certificateUserMatcher("ops", false))
		assert.False(t, ok, "an ambiguous username is refused")
		assert.Equal(t, 3, iam.pagesRead, "every page is read")
	})
	t.Run("every page read finds a later match", func(t *testing.T) {
		iam := &storedUsersIAM{pageSize: 1, users: []*sdkiam.User{other, first}}
		user, ok := lookupCertificateUser(context.Background(), iam, "acme", certificateUserMatcher("ops", false))
		require.True(t, ok)
		assert.Equal(t, "7601", user.ID)
	})
}

func newIAMMTLSPeerAuthenticator(t *testing.T, roots *x509.CertPool, users ...*sdkiam.User) quicCertificatePeerAuthenticator {
	t.Helper()
	peer := quicCertificatePeerAuthenticator{authenticator: newTestMTLSPeerAuthenticator(t, roots).authenticator}
	if users != nil {
		peer.users = &storedUsersIAM{pageSize: 10, users: users}
	}
	return peer
}

// TestQUICCertificatePeerAuthenticator_RolesFromIAM: a certificate caller carries the
// roles of its stored IAM user, so a non-admin user is refused by an
// admin-gated guard (the ROLE_ADMIN check rest_service.go makes).
func TestQUICCertificatePeerAuthenticator_RolesFromIAM(t *testing.T) {
	t.Parallel()
	bundle := testutil.GenerateTestTLSBundle(t)
	chain := []*x509.Certificate{leafOf(t, bundle.ClientCert), bundle.CACert}
	const tenant = "Test Platform Client"
	adminGuard := func(authCtx *platformtoken.AuthorizedContext) bool {
		return authCtx != nil && slices.Contains(authCtx.Roles, common.ROLE_ADMIN)
	}

	t.Run("non-admin user", func(t *testing.T) {
		peer := newIAMMTLSPeerAuthenticator(t, bundle.CAPool,
			&sdkiam.User{ID: "7701", TenantID: tenant, Username: "test-client", Lifecycle: "active", Roles: []string{"kms-operator"}})
		authCtx, err := peer.AuthenticatePeer(context.Background(), chain)
		require.NoError(t, err)
		assert.Equal(t, []string{"kms-operator"}, authCtx.Roles)
		assert.False(t, adminGuard(authCtx), "a non-admin certificate user is refused by an admin-gated guard")
	})
	t.Run("admin user", func(t *testing.T) {
		peer := newIAMMTLSPeerAuthenticator(t, bundle.CAPool,
			&sdkiam.User{ID: "7702", TenantID: tenant, Username: "test-client", Lifecycle: "active", Roles: []string{common.ROLE_ADMIN}})
		authCtx, err := peer.AuthenticatePeer(context.Background(), chain)
		require.NoError(t, err)
		assert.True(t, adminGuard(authCtx))
	})
	t.Run("no stored user", func(t *testing.T) {
		peer := newIAMMTLSPeerAuthenticator(t, bundle.CAPool,
			&sdkiam.User{ID: "7703", TenantID: tenant, Username: "someone-else", Lifecycle: "active"})
		_, err := peer.AuthenticatePeer(context.Background(), chain)
		assert.Error(t, err)
	})
	t.Run("disabled user", func(t *testing.T) {
		peer := newIAMMTLSPeerAuthenticator(t, bundle.CAPool,
			&sdkiam.User{ID: "7704", TenantID: tenant, Username: "test-client", Lifecycle: "disabled", Roles: []string{common.ROLE_ADMIN}})
		_, err := peer.AuthenticatePeer(context.Background(), chain)
		assert.Error(t, err)
	})
	t.Run("no IAM client", func(t *testing.T) {
		peer := newIAMMTLSPeerAuthenticator(t, bundle.CAPool)
		authCtx, err := peer.AuthenticatePeer(context.Background(), chain)
		require.NoError(t, err)
		assert.False(t, adminGuard(authCtx), "without IAM a certificate holds no role")
	})
}

// TestMTLSPeer_PEPSubjectMatchesHandlerSubject: the PEP decides on the same
// subject the handlers see (callerSubject parses it as the IAM user ID in
// resolveCallerUserID).
func TestMTLSPeer_PEPSubjectMatchesHandlerSubject(t *testing.T) {
	t.Parallel()
	bundle := testutil.GenerateTestTLSBundle(t)
	chain := []*x509.Certificate{leafOf(t, bundle.ClientCert), bundle.CACert}
	user := &sdkiam.User{ID: "7801", TenantID: "Test Platform Client", Username: "test-client", Lifecycle: "active", Roles: []string{"kms-operator"}}
	peer := newIAMMTLSPeerAuthenticator(t, bundle.CAPool, user)

	authCtx, err := peer.AuthenticatePeer(context.Background(), chain)
	require.NoError(t, err)
	handlerID, err := strconv.ParseUint(authCtx.Subject, 10, 64)
	require.NoError(t, err, "the handler resolves the subject as the IAM user ID")

	var asked []*sdkiam.CheckRequest
	authz := &iamTokenAuthorizer{pep: pepGrantingRole("kms-operator", "kms", "delete", &asked), iam: peer.users}
	allowed, err := authz.CheckPeerPermission(context.Background(), authCtx, "kms", "delete")
	require.NoError(t, err)
	assert.True(t, allowed)
	require.Len(t, asked, 1)
	assert.Equal(t, authCtx.Subject, asked[0].Subject.ID, "the PEP and the handler use one subject")
	assert.Equal(t, strconv.FormatUint(handlerID, 10), asked[0].Subject.ID)
}
