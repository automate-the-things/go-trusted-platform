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
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
)

const (
	// certificatePrincipalTTL is how long a resolved certificate principal
	// is reused. It bounds how long a lifecycle, role or policy change in
	// IAM takes to reach an mTLS caller that keeps connecting.
	certificatePrincipalTTL = 30 * time.Second

	// certificatePrincipalCacheSize bounds the number of principals held.
	certificatePrincipalCacheSize = 1024
)

// cachedCertificatePrincipals reuses a resolved certificate principal for
// certificatePrincipalTTL, so an mTLS request does not read the user, its
// roles and one PEP decision per catalog permission from IAM every time
// (#1906 review). Only a resolved principal is cached: a refusal or an IAM
// failure is asked again on the next request, so a newly activated account
// is admitted at once and an IAM outage is never remembered as an answer.
type cachedCertificatePrincipals struct {
	next CertificatePrincipalResolver
	ttl  time.Duration
	max  int
	now  func() time.Time

	mu      sync.Mutex
	entries map[certificatePrincipalKey]cachedCertificatePrincipal
}

// certificatePrincipalKey names a certificate identity by every field the
// resolver reads, so two identities that could resolve differently never
// share an entry.
type certificatePrincipalKey struct {
	tenantID, id, userID, email string
}

type cachedCertificatePrincipal struct {
	principal *CertificatePrincipal
	expires   time.Time
}

// newCachedCertificatePrincipals caches next's resolved principals.
func newCachedCertificatePrincipals(next CertificatePrincipalResolver) *cachedCertificatePrincipals {
	return &cachedCertificatePrincipals{
		next:    next,
		ttl:     certificatePrincipalTTL,
		max:     certificatePrincipalCacheSize,
		now:     time.Now,
		entries: make(map[certificatePrincipalKey]cachedCertificatePrincipal),
	}
}

// ResolveCertificatePrincipal answers a principal resolved within the TTL,
// or resolves it through next and caches a success.
func (c *cachedCertificatePrincipals) ResolveCertificatePrincipal(ctx context.Context, identity *auth.Identity) (*CertificatePrincipal, error) {
	if identity == nil {
		return c.next.ResolveCertificatePrincipal(ctx, identity)
	}
	key := certificatePrincipalKey{
		tenantID: identity.TenantID, id: identity.ID, userID: identity.UserID, email: identity.Email,
	}
	now := c.now()
	c.mu.Lock()
	if entry, ok := c.entries[key]; ok {
		if now.Before(entry.expires) {
			c.mu.Unlock()
			return entry.principal.clone(), nil
		}
		delete(c.entries, key)
	}
	c.mu.Unlock()

	principal, err := c.next.ResolveCertificatePrincipal(ctx, identity)
	if err != nil || principal == nil {
		return principal, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		for k, entry := range c.entries {
			if !now.Before(entry.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			// Still full of live entries: start over rather than grow.
			c.entries = make(map[certificatePrincipalKey]cachedCertificatePrincipal)
		}
	}
	c.entries[key] = cachedCertificatePrincipal{principal: principal.clone(), expires: now.Add(c.ttl)}
	return principal, nil
}

// clone copies the principal so no caller can change a cached one.
func (p *CertificatePrincipal) clone() *CertificatePrincipal {
	if p == nil {
		return nil
	}
	out := *p
	out.Roles = append([]string(nil), p.Roles...)
	out.RoleNames = append([]string(nil), p.RoleNames...)
	out.Scopes = append([]string(nil), p.Scopes...)
	return &out
}
