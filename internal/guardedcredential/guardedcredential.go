// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

// Package guardedcredential carries the credential the REST scope guard
// admitted a request's caller by to the daemon handler that maps the caller
// to an IAM user, without making it part of the public REST API (#3359).
package guardedcredential

import (
	"context"
	"crypto/x509"
)

// Credential is the credential a REST scope guard admitted a request's
// caller by.
type Credential struct {
	// Certificate is the verified leaf certificate the caller was admitted
	// by; nil when the caller presented a bearer token.
	Certificate *x509.Certificate
}

// key is the context key WithContext stores under.
type key struct{}

// WithContext records on ctx the credential the guard admitted the caller
// by, so a handler that maps the caller to an IAM user knows the caller
// came over REST and whether it holds a certificate.
func WithContext(ctx context.Context, credential Credential) context.Context {
	return context.WithValue(ctx, key{}, credential)
}

// FromContext returns the credential a REST scope guard admitted the
// request's caller by. The boolean is false for a context no guard
// admitted.
func FromContext(ctx context.Context) (Credential, bool) {
	credential, ok := ctx.Value(key{}).(Credential)
	return credential, ok
}
