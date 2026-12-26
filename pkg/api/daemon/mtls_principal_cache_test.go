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

package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
)

// countingPrincipals answers a fixed principal (or error) and counts the
// resolutions it is asked for.
type countingPrincipals struct {
	calls     int
	principal *CertificatePrincipal
	err       error
}

func (c *countingPrincipals) ResolveCertificatePrincipal(_ context.Context, identity *auth.Identity) (*CertificatePrincipal, error) {
	c.calls++
	if c.err != nil {
		return nil, c.err
	}
	out := c.principal.clone()
	out.TenantID = identity.TenantID
	return out, nil
}

func TestCachedCertificatePrincipals_ReusesAResolutionWithinTheTTL(t *testing.T) {
	t.Parallel()
	next := &countingPrincipals{principal: &CertificatePrincipal{Subject: "u-1", Scopes: []string{"device:read"}}}
	cache := newCachedCertificatePrincipals(next)
	now := time.Now()
	cache.now = func() time.Time { return now }
	identity := &auth.Identity{ID: "device-01", TenantID: "tenant-a"}

	first, err := cache.ResolveCertificatePrincipal(context.Background(), identity)
	require.NoError(t, err)
	first.Scopes[0] = "changed by a caller"
	second, err := cache.ResolveCertificatePrincipal(context.Background(), identity)
	require.NoError(t, err)

	assert.Equal(t, 1, next.calls, "the second request is answered from the cache")
	assert.Equal(t, []string{"device:read"}, second.Scopes, "a caller cannot change the cached principal")

	_, err = cache.ResolveCertificatePrincipal(context.Background(), &auth.Identity{ID: "device-01", TenantID: "tenant-b"})
	require.NoError(t, err)
	assert.Equal(t, 2, next.calls, "another tenant's identity is resolved on its own")

	now = now.Add(certificatePrincipalTTL)
	_, err = cache.ResolveCertificatePrincipal(context.Background(), identity)
	require.NoError(t, err)
	assert.Equal(t, 3, next.calls, "an expired entry is resolved again")
}

func TestCachedCertificatePrincipals_NeverCachesARefusal(t *testing.T) {
	t.Parallel()
	next := &countingPrincipals{err: ErrCertificatePrincipalUnresolved{Reason: "the certificate's principal is not active"}}
	cache := newCachedCertificatePrincipals(next)
	identity := &auth.Identity{ID: "invited", TenantID: "tenant-a"}

	for i := 0; i < 2; i++ {
		_, err := cache.ResolveCertificatePrincipal(context.Background(), identity)
		var unresolved ErrCertificatePrincipalUnresolved
		require.True(t, errors.As(err, &unresolved))
	}
	assert.Equal(t, 2, next.calls, "a refusal is asked again")

	next.err = nil
	next.principal = &CertificatePrincipal{Subject: "u-invited"}
	principal, err := cache.ResolveCertificatePrincipal(context.Background(), identity)
	require.NoError(t, err)
	assert.Equal(t, "u-invited", principal.Subject, "an account activated since is admitted at once")
}

func TestCachedCertificatePrincipals_StaysWithinItsBound(t *testing.T) {
	t.Parallel()
	next := &countingPrincipals{principal: &CertificatePrincipal{Subject: "u"}}
	cache := newCachedCertificatePrincipals(next)
	cache.max = 4
	for i := 0; i < 10; i++ {
		_, err := cache.ResolveCertificatePrincipal(context.Background(),
			&auth.Identity{ID: string(rune('a' + i)), TenantID: "tenant-a"})
		require.NoError(t, err)
		assert.LessOrEqual(t, len(cache.entries), cache.max)
	}
}
