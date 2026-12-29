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

// Package certlist is the one implementation of CAService.ListCertificates.
// Every transport calls List, so a page, a total, a filter and a refusal are
// the same over gRPC, REST, QUIC, MCP and the web service.
package certlist

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"slices"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// DefaultPageSize is the page size of a request that names none.
	DefaultPageSize uint32 = 50
	// MaxPageSize is the largest page; a larger page_size is lowered to it.
	MaxPageSize uint32 = 1000
)

// Authority is what List reads from a CA besides its certificate store.
type Authority interface {
	// TrustedRoot returns the root, or an error when the CA has none.
	TrustedRoot() (*x509.Certificate, error)
	// TrustedIntermediate returns the intermediate, or an error when the CA
	// has none (a pure root).
	TrustedIntermediate() (*x509.Certificate, error)
	// IsRevoked reports whether the CA revoked the serial.
	IsRevoked(serial *big.Int) (bool, error)
}

// List returns the page req names of the certificates of ca and store: the
// root, the intermediate, then the rest by start of validity and serial, each
// certificate once. The filters apply before paging, so the totals count the
// matching certificates. A page past the last one is empty and still answers
// its number and the totals.
//
// Errors are gRPC status errors: InvalidArgument names a filter List cannot
// apply, FailedPrecondition a missing store, and Internal a failed read of
// the store or of a certificate's revocation.
func List(ca Authority, store xkmssdk.CertStore, req *platformv1.ListCertificatesRequest) (*platformv1.ListCertificatesResponse, error) {
	if err := checkFilters(req); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, status.Error(codes.FailedPrecondition, "certificate store not available")
	}

	certs, err := collect(ca, store)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	matched := make([]*platformv1.CertificateSummary, 0, len(certs))
	for _, cert := range certs {
		if !matchesIssuerAndType(cert, req) {
			continue
		}
		certStatus, err := statusOf(ca, cert, now)
		if err != nil {
			return nil, err
		}
		if want := req.GetStatusFilter(); want != platformv1.CertificateStatus_CERTIFICATE_STATUS_UNSPECIFIED && want != certStatus {
			continue
		}
		matched = append(matched, summaryOf(cert, certStatus))
	}

	page := max(req.GetPagination().GetPage(), 1)
	pageSize := req.GetPagination().GetPageSize()
	if pageSize == 0 {
		pageSize = DefaultPageSize
	}
	pageSize = min(pageSize, MaxPageSize)

	total := uint64(len(matched))
	// 64-bit: page * page_size of a large page number overflows uint32.
	start := min(uint64(page-1)*uint64(pageSize), total)
	end := min(start+uint64(pageSize), total)

	return &platformv1.ListCertificatesResponse{
		Certificates: matched[start:end],
		Pagination: &platformv1.PaginationResponse{
			Page:       page,
			PageSize:   pageSize,
			TotalPages: uint32((total + uint64(pageSize) - 1) / uint64(pageSize)),
			TotalItems: total,
		},
		Timestamp: timestamppb.New(now),
	}, nil
}

// checkFilters refuses, by name, a filter List cannot apply.
func checkFilters(req *platformv1.ListCertificatesRequest) error {
	if selector := req.GetSelector(); len(selector.GetMatchLabels()) > 0 || len(selector.GetMatchExpressions()) > 0 {
		return status.Error(codes.InvalidArgument, "selector is not supported: certificates carry no labels")
	}
	if f := req.GetStatusFilter(); platformv1.CertificateStatus_name[int32(f)] == "" {
		return status.Errorf(codes.InvalidArgument, "status_filter %d is not a certificate status", f)
	}
	if f := req.GetTypeFilter(); platformv1.CertificateType_name[int32(f)] == "" {
		return status.Errorf(codes.InvalidArgument, "type_filter %d is not a certificate type", f)
	}
	return nil
}

// collect returns the root, the intermediate and the stored certificates,
// each once, in an order that does not depend on the store's.
func collect(ca Authority, store xkmssdk.CertStore) ([]*x509.Certificate, error) {
	stored, err := store.ListCertificates()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to list the certificate store: %v", err)
	}
	stored = slices.DeleteFunc(slices.Clone(stored), func(c *x509.Certificate) bool { return c == nil })
	slices.SortStableFunc(stored, func(a, b *x509.Certificate) int {
		return cmp.Or(
			a.NotBefore.Compare(b.NotBefore),
			a.SerialNumber.Cmp(b.SerialNumber),
			bytes.Compare(a.Raw, b.Raw),
		)
	})

	var certs []*x509.Certificate
	seen := make(map[string]struct{}, len(stored)+2)
	add := func(cert *x509.Certificate) {
		// A serial is unique per issuer (RFC 5280 section 4.1.2.2).
		key := string(cert.RawIssuer) + "\x00" + cert.Issuer.String() + "\x00" + cert.SerialNumber.Text(16)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		certs = append(certs, cert)
	}
	if root, err := ca.TrustedRoot(); err == nil && root != nil {
		add(root)
	}
	if intermediate, err := ca.TrustedIntermediate(); err == nil && intermediate != nil {
		add(intermediate)
	}
	for _, cert := range stored {
		add(cert)
	}
	return certs, nil
}

func matchesIssuerAndType(cert *x509.Certificate, req *platformv1.ListCertificatesRequest) bool {
	if issuer := req.GetIssuerFilter(); issuer != "" && cert.Issuer.CommonName != issuer {
		return false
	}
	switch req.GetTypeFilter() {
	case platformv1.CertificateType_CERTIFICATE_TYPE_UNSPECIFIED:
		return true
	case platformv1.CertificateType_CERTIFICATE_TYPE_CA:
		return cert.IsCA
	case platformv1.CertificateType_CERTIFICATE_TYPE_SERVER:
		return hasUsage(cert, x509.ExtKeyUsageServerAuth)
	case platformv1.CertificateType_CERTIFICATE_TYPE_CLIENT:
		return hasUsage(cert, x509.ExtKeyUsageClientAuth)
	case platformv1.CertificateType_CERTIFICATE_TYPE_CODE_SIGNING:
		return hasUsage(cert, x509.ExtKeyUsageCodeSigning)
	case platformv1.CertificateType_CERTIFICATE_TYPE_EMAIL:
		return hasUsage(cert, x509.ExtKeyUsageEmailProtection)
	default:
		return false
	}
}

// hasUsage reports whether cert is an end-entity certificate for usage. A
// certificate with several usages is of each of their types.
func hasUsage(cert *x509.Certificate, usage x509.ExtKeyUsage) bool {
	return !cert.IsCA && slices.Contains(cert.ExtKeyUsage, usage)
}

func statusOf(ca Authority, cert *x509.Certificate, now time.Time) (platformv1.CertificateStatus, error) {
	revoked, err := ca.IsRevoked(cert.SerialNumber)
	switch {
	case err != nil:
		return 0, status.Errorf(codes.Internal, "failed to read the revocation of certificate %s: %v", serialOf(cert), err)
	case revoked:
		return platformv1.CertificateStatus_CERTIFICATE_STATUS_REVOKED, nil
	case now.Before(cert.NotBefore):
		return platformv1.CertificateStatus_CERTIFICATE_STATUS_PENDING, nil
	case now.After(cert.NotAfter):
		return platformv1.CertificateStatus_CERTIFICATE_STATUS_EXPIRED, nil
	default:
		return platformv1.CertificateStatus_CERTIFICATE_STATUS_VALID, nil
	}
}

func serialOf(cert *x509.Certificate) string {
	return hex.EncodeToString(cert.SerialNumber.Bytes())
}

func summaryOf(cert *x509.Certificate, certStatus platformv1.CertificateStatus) *platformv1.CertificateSummary {
	return &platformv1.CertificateSummary{
		Serial:       serialOf(cert),
		CommonName:   cert.Subject.CommonName,
		Issuer:       cert.Issuer.CommonName,
		NotBefore:    timestamppb.New(cert.NotBefore),
		NotAfter:     timestamppb.New(cert.NotAfter),
		Status:       certStatus,
		KeyAlgorithm: keyAlgorithmOf(cert.PublicKeyAlgorithm),
		IsCa:         cert.IsCA,
		IsSelfSigned: bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.Issuer.String() == cert.Subject.String(),
	}
}

func keyAlgorithmOf(alg x509.PublicKeyAlgorithm) platformv1.KeyAlgorithm {
	switch alg {
	case x509.RSA:
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_2048
	case x509.ECDSA:
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256
	case x509.Ed25519:
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_ED25519
	default:
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED
	}
}
