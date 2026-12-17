package daemon

import (
	"context"
	"strings"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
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
