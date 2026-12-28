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

package certlist_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/certlist"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/certlist/certlisttest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errTest = errors.New("test failure")

// authority is a CA with the given certificates and revoked serials. A nil
// certificate is one the CA does not have.
type authority struct {
	root, intermediate *x509.Certificate
	revoked            map[int64]bool
	revokedErr         error
}

func (a *authority) TrustedRoot() (*x509.Certificate, error) {
	if a.root == nil {
		return nil, errTest
	}
	return a.root, nil
}

func (a *authority) TrustedIntermediate() (*x509.Certificate, error) {
	if a.intermediate == nil {
		return nil, errTest
	}
	return a.intermediate, nil
}

func (a *authority) IsRevoked(serial *big.Int) (bool, error) {
	return a.revoked[serial.Int64()], a.revokedErr
}

// selfSigned returns a certificate of tmpl with cn, valid now unless tmpl
// says otherwise.
func selfSigned(t *testing.T, serial int64, cn string, tmpl x509.Certificate) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl.SerialNumber = big.NewInt(serial)
	tmpl.Subject = pkix.Name{CommonName: cn}
	tmpl.BasicConstraintsValid = true
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func names(resp *platformv1.ListCertificatesResponse) []string {
	out := []string{}
	for _, cert := range resp.GetCertificates() {
		out = append(out, cert.GetCommonName())
	}
	return out
}

func requireStatus(t *testing.T, err error, code codes.Code, text string) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, code, status.Code(err), "%v", err)
	assert.Contains(t, err.Error(), text)
}

func TestListThreePages(t *testing.T) {
	f := certlisttest.New(t)
	ca := &authority{root: f.Root, intermediate: f.Intermediate}
	f.CheckPages(t, func(page, pageSize uint32) *platformv1.ListCertificatesResponse {
		resp, err := certlist.List(ca, f.Store, &platformv1.ListCertificatesRequest{
			Pagination: &platformv1.PaginationRequest{Page: page, PageSize: pageSize},
		})
		require.NoError(t, err)
		return resp
	})
}

func TestListPageBounds(t *testing.T) {
	f := certlisttest.New(t)
	ca := &authority{root: f.Root, intermediate: f.Intermediate}
	tests := []struct {
		name               string
		page, size         uint32
		wantPage, wantSize uint32
		wantPages          uint32
		wantLen            int
	}{
		{"defaults", 0, 0, 1, certlist.DefaultPageSize, 3, 50},
		{"size above the maximum", 1, certlist.MaxPageSize + 1, 1, certlist.MaxPageSize, 1, 120},
		{"exact last page", 2, 60, 2, 60, 2, 60},
		{"past the end", 4, 50, 4, 50, 3, 0},
		// 2^26 * 64 is 0 in 32 bits, which would answer the first page.
		{"offset beyond 32 bits", 1<<26 + 1, 64, 1<<26 + 1, 64, 2, 0},
		{"largest page", math.MaxUint32, certlist.MaxPageSize, math.MaxUint32, certlist.MaxPageSize, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := certlist.List(ca, f.Store, &platformv1.ListCertificatesRequest{
				Pagination: &platformv1.PaginationRequest{Page: tt.page, PageSize: tt.size},
			})
			require.NoError(t, err)
			assert.Len(t, resp.GetCertificates(), tt.wantLen)
			assert.Equal(t, tt.wantPage, resp.GetPagination().GetPage())
			assert.Equal(t, tt.wantSize, resp.GetPagination().GetPageSize())
			assert.Equal(t, tt.wantPages, resp.GetPagination().GetTotalPages())
			assert.Equal(t, uint64(certlisttest.Total), resp.GetPagination().GetTotalItems())
		})
	}
}

func TestListWithoutCertificates(t *testing.T) {
	resp, err := certlist.List(&authority{}, &certlisttest.Store{Certs: []*x509.Certificate{nil}}, nil)
	require.NoError(t, err)
	assert.Empty(t, resp.GetCertificates())
	assert.Equal(t, uint32(1), resp.GetPagination().GetPage())
	assert.Zero(t, resp.GetPagination().GetTotalPages())
	assert.Zero(t, resp.GetPagination().GetTotalItems())
}

func TestListFilters(t *testing.T) {
	usage := func(u ...x509.ExtKeyUsage) x509.Certificate { return x509.Certificate{ExtKeyUsage: u} }
	now := time.Now()
	root := selfSigned(t, 1, "root", x509.Certificate{IsCA: true})
	store := &certlisttest.Store{Certs: []*x509.Certificate{
		selfSigned(t, 2, "server", usage(x509.ExtKeyUsageServerAuth)),
		selfSigned(t, 3, "client", usage(x509.ExtKeyUsageClientAuth)),
		selfSigned(t, 4, "both", usage(x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)),
		selfSigned(t, 5, "code", usage(x509.ExtKeyUsageCodeSigning)),
		selfSigned(t, 6, "email", usage(x509.ExtKeyUsageEmailProtection)),
		selfSigned(t, 7, "expired", x509.Certificate{NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)}),
		selfSigned(t, 8, "pending", x509.Certificate{NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour)}),
		selfSigned(t, 9, "revoked", x509.Certificate{}),
	}}
	ca := &authority{root: root, revoked: map[int64]bool{9: true}}

	tests := []struct {
		name string
		req  *platformv1.ListCertificatesRequest
		want []string
	}{
		{"none", &platformv1.ListCertificatesRequest{}, []string{"root", "expired", "server", "client", "both", "code", "email", "revoked", "pending"}},
		{"ca", &platformv1.ListCertificatesRequest{TypeFilter: platformv1.CertificateType_CERTIFICATE_TYPE_CA}, []string{"root"}},
		{"server", &platformv1.ListCertificatesRequest{TypeFilter: platformv1.CertificateType_CERTIFICATE_TYPE_SERVER}, []string{"server", "both"}},
		{"client", &platformv1.ListCertificatesRequest{TypeFilter: platformv1.CertificateType_CERTIFICATE_TYPE_CLIENT}, []string{"client", "both"}},
		{"code signing", &platformv1.ListCertificatesRequest{TypeFilter: platformv1.CertificateType_CERTIFICATE_TYPE_CODE_SIGNING}, []string{"code"}},
		{"email", &platformv1.ListCertificatesRequest{TypeFilter: platformv1.CertificateType_CERTIFICATE_TYPE_EMAIL}, []string{"email"}},
		{"expired", &platformv1.ListCertificatesRequest{StatusFilter: platformv1.CertificateStatus_CERTIFICATE_STATUS_EXPIRED}, []string{"expired"}},
		{"pending", &platformv1.ListCertificatesRequest{StatusFilter: platformv1.CertificateStatus_CERTIFICATE_STATUS_PENDING}, []string{"pending"}},
		{"revoked", &platformv1.ListCertificatesRequest{StatusFilter: platformv1.CertificateStatus_CERTIFICATE_STATUS_REVOKED}, []string{"revoked"}},
		{"issuer", &platformv1.ListCertificatesRequest{IssuerFilter: "code"}, []string{"code"}},
		{"issuer and status without a match", &platformv1.ListCertificatesRequest{IssuerFilter: "code", StatusFilter: platformv1.CertificateStatus_CERTIFICATE_STATUS_REVOKED}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := certlist.List(ca, store, tt.req)
			require.NoError(t, err)
			assert.Equal(t, tt.want, names(resp))
			assert.Equal(t, uint64(len(tt.want)), resp.GetPagination().GetTotalItems())
		})
	}

	t.Run("applied before paging", func(t *testing.T) {
		resp, err := certlist.List(ca, store, &platformv1.ListCertificatesRequest{
			Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 1},
			TypeFilter: platformv1.CertificateType_CERTIFICATE_TYPE_SERVER,
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"both"}, names(resp))
		assert.Equal(t, uint32(2), resp.GetPagination().GetTotalPages())
		assert.Equal(t, uint64(2), resp.GetPagination().GetTotalItems())
	})
}

// Two issuers may give the same serial: these are two certificates.
func TestListKeepsEqualSerialsOfTwoIssuers(t *testing.T) {
	store := &certlisttest.Store{Certs: []*x509.Certificate{
		selfSigned(t, 5, "one", x509.Certificate{}),
		selfSigned(t, 5, "two", x509.Certificate{}),
	}}
	resp, err := certlist.List(&authority{}, store, nil)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"one", "two"}, names(resp))
}

func TestListRefusals(t *testing.T) {
	cert := selfSigned(t, 1, "cert", x509.Certificate{})
	store := &certlisttest.Store{Certs: []*x509.Certificate{cert}}
	selector := func(s *platformv1.LabelSelector) *platformv1.ListCertificatesRequest {
		return &platformv1.ListCertificatesRequest{Selector: s}
	}

	t.Run("match labels", func(t *testing.T) {
		_, err := certlist.List(&authority{}, store, selector(&platformv1.LabelSelector{MatchLabels: map[string]string{"a": "b"}}))
		requireStatus(t, err, codes.InvalidArgument, "selector")
	})
	t.Run("match expressions", func(t *testing.T) {
		_, err := certlist.List(&authority{}, store, selector(&platformv1.LabelSelector{MatchExpressions: []string{"a in (b)"}}))
		requireStatus(t, err, codes.InvalidArgument, "selector")
	})
	t.Run("empty selector is no filter", func(t *testing.T) {
		resp, err := certlist.List(&authority{}, store, selector(&platformv1.LabelSelector{}))
		require.NoError(t, err)
		assert.Len(t, resp.GetCertificates(), 1)
	})
	t.Run("unknown status", func(t *testing.T) {
		_, err := certlist.List(&authority{}, store, &platformv1.ListCertificatesRequest{StatusFilter: 99})
		requireStatus(t, err, codes.InvalidArgument, "status_filter")
	})
	t.Run("unknown type", func(t *testing.T) {
		_, err := certlist.List(&authority{}, store, &platformv1.ListCertificatesRequest{TypeFilter: 99})
		requireStatus(t, err, codes.InvalidArgument, "type_filter")
	})
	t.Run("no store", func(t *testing.T) {
		_, err := certlist.List(&authority{}, nil, nil)
		requireStatus(t, err, codes.FailedPrecondition, "certificate store not available")
	})
	t.Run("store error", func(t *testing.T) {
		resp, err := certlist.List(&authority{root: cert}, &certlisttest.Store{Err: errTest}, nil)
		requireStatus(t, err, codes.Internal, errTest.Error())
		assert.Nil(t, resp)
	})
	t.Run("revocation error", func(t *testing.T) {
		resp, err := certlist.List(&authority{revokedErr: errTest}, store, nil)
		requireStatus(t, err, codes.Internal, errTest.Error())
		assert.Nil(t, resp)
	})
}

func TestRequestFromQuery(t *testing.T) {
	parse := func(t *testing.T, raw string) (*platformv1.ListCertificatesRequest, error) {
		t.Helper()
		query, err := url.ParseQuery(raw)
		require.NoError(t, err)
		return certlist.RequestFromQuery(query)
	}

	t.Run("every parameter", func(t *testing.T) {
		req, err := parse(t, "page=2&page_size=7&limit=9&status_filter=valid&type_filter=CERTIFICATE_TYPE_SERVER&issuer_filter=Test+CA&selector=a%3Db")
		require.NoError(t, err)
		assert.Equal(t, uint32(2), req.GetPagination().GetPage())
		assert.Equal(t, uint32(7), req.GetPagination().GetPageSize())
		assert.Equal(t, platformv1.CertificateStatus_CERTIFICATE_STATUS_VALID, req.GetStatusFilter())
		assert.Equal(t, platformv1.CertificateType_CERTIFICATE_TYPE_SERVER, req.GetTypeFilter())
		assert.Equal(t, "Test CA", req.GetIssuerFilter())
		assert.Equal(t, []string{"a=b"}, req.GetSelector().GetMatchExpressions())
	})
	t.Run("limit is the page size", func(t *testing.T) {
		req, err := parse(t, "limit=9")
		require.NoError(t, err)
		assert.Equal(t, uint32(9), req.GetPagination().GetPageSize())
	})
	t.Run("empty", func(t *testing.T) {
		req, err := parse(t, "")
		require.NoError(t, err)
		assert.Zero(t, req.GetPagination().GetPage())
		assert.Nil(t, req.GetSelector())
	})

	refused := map[string]string{
		"cursor=abc":          "cursor",
		"page=-1":             "page",
		"page=x":              "page",
		"page_size=-5":        "page_size",
		"limit=4294967296":    "limit",
		"status_filter=great": "status_filter",
		"type_filter=great":   "type_filter",
	}
	for raw, name := range refused {
		t.Run("refuses "+raw, func(t *testing.T) {
			_, err := parse(t, raw)
			requireStatus(t, err, codes.InvalidArgument, name)
		})
	}
}
