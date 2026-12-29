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

// Package certlisttest is the paging check every transport of
// CAService.ListCertificates runs: 120 certificates in three pages.
package certlisttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// Total is the number of certificates of a Fixture, with the root and
	// the intermediate.
	Total = 120
	// PageSize makes three pages of Total: 50, 50 and 20.
	PageSize = 50
)

// Store is a certificate store that holds Certs, or fails with Err.
type Store struct {
	xkmssdk.CertStore
	Certs []*x509.Certificate
	Err   error
}

// ListCertificates returns Certs or Err.
func (s *Store) ListCertificates() ([]*x509.Certificate, error) {
	if s.Err != nil {
		return nil, s.Err
	}
	return slices.Clone(s.Certs), nil
}

// Fixture is a CA's root and intermediate, and a store of leaves that also
// holds both, as the store of a real CA does.
type Fixture struct {
	Root         *x509.Certificate
	Intermediate *x509.Certificate
	Store        *Store
}

// New returns a Fixture of Total certificates.
func New(t testing.TB) *Fixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	sign := func(serial int64, cn string, isCA bool, parent *x509.Certificate) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  isCA,
			BasicConstraintsValid: true,
		}
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}

	// The CA serials are the highest, so only their role puts them first.
	root := sign(9002, "List Root CA", true, nil)
	intermediate := sign(9001, "List Intermediate CA", true, root)
	certs := make([]*x509.Certificate, 0, Total)
	for i := range Total - 2 {
		certs = append(certs, sign(int64(1000+i), fmt.Sprintf("leaf-%03d.test", i), false, intermediate))
	}
	slices.Reverse(certs)
	return &Fixture{
		Root:         root,
		Intermediate: intermediate,
		Store:        &Store{Certs: append(certs, intermediate, root)},
	}
}

// CheckPages reads the Fixture through list in three pages. It checks that
// each certificate comes once, the root and the intermediate first, and that
// every page answers its own number and the totals.
func (f *Fixture) CheckPages(t testing.TB, list func(page, pageSize uint32) *platformv1.ListCertificatesResponse) {
	t.Helper()
	var serials []string
	for page, wantLen := range []int{PageSize, PageSize, Total - 2*PageSize} {
		resp := list(uint32(page+1), PageSize)
		require.NotNil(t, resp)
		assert.Len(t, resp.GetCertificates(), wantLen, "page %d", page+1)
		assert.Equal(t, uint32(page+1), resp.GetPagination().GetPage())
		assert.Equal(t, uint32(PageSize), resp.GetPagination().GetPageSize())
		assert.Equal(t, uint32(3), resp.GetPagination().GetTotalPages())
		assert.Equal(t, uint64(Total), resp.GetPagination().GetTotalItems())
		for _, cert := range resp.GetCertificates() {
			serials = append(serials, cert.GetSerial())
		}
	}

	want := make([]string, 0, Total)
	for _, cert := range f.Store.Certs {
		want = append(want, Serial(cert))
	}
	require.ElementsMatch(t, want, serials, "each certificate comes once")
	assert.Equal(t, []string{Serial(f.Root), Serial(f.Intermediate)}, serials[:2])
}

// Serial is the serial of cert as the API writes it.
func Serial(cert *x509.Certificate) string {
	return hex.EncodeToString(cert.SerialNumber.Bytes())
}
