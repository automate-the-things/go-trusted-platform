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

package main

import (
	"context"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// row2055IDevIDServer records the request of each IDevIDService call the
// desktop binding makes for the six operations row #2055 adds to it.
type row2055IDevIDServer struct {
	platformv1.UnimplementedIDevIDServiceServer
	cov964Recorder
}

func (f *row2055IDevIDServer) CreateIAKCSR(_ context.Context, r *platformv1.CreateIAKCSRRequest) (*platformv1.CreateIAKCSRResponse, error) {
	f.got = r
	return &platformv1.CreateIAKCSRResponse{CsrPem: []byte("csr")}, nil
}

func (f *row2055IDevIDServer) InstallIAKCertificate(_ context.Context, r *platformv1.InstallIAKCertificateRequest) (*platformv1.InstallIAKCertificateResponse, error) {
	f.got = r
	return &platformv1.InstallIAKCertificateResponse{}, nil
}

func (f *row2055IDevIDServer) DeleteIAKCertificate(_ context.Context, r *platformv1.DeleteIAKCertificateRequest) (*platformv1.DeleteIAKCertificateResponse, error) {
	f.got = r
	return &platformv1.DeleteIAKCertificateResponse{}, nil
}

func (f *row2055IDevIDServer) CreateLDevID(_ context.Context, r *platformv1.CreateLDevIDRequest) (*platformv1.CreateLDevIDResponse, error) {
	f.got = r
	return &platformv1.CreateLDevIDResponse{}, nil
}

func (f *row2055IDevIDServer) FlushTransientContexts(_ context.Context, r *platformv1.FlushTransientContextsRequest) (*platformv1.FlushTransientContextsResponse, error) {
	f.got = r
	return &platformv1.FlushTransientContextsResponse{FlushedCount: 2}, nil
}

func (f *row2055IDevIDServer) ActivateCredential(_ context.Context, r *platformv1.ActivateCredentialRequest) (*platformv1.ActivateCredentialResponse, error) {
	f.got = r
	return &platformv1.ActivateCredentialResponse{DecryptedSecret: []byte("s")}, nil
}

// TestIDevIDBindingSendsTheRow2055Requests pins the request each of the six
// binding methods row #2055 adds sends: the CSR and LDevID common name go in
// the template, the certificate PEM and the credential blob and secret go as
// given, and the deletes and the flush send an empty request.
func TestIDevIDBindingSendsTheRow2055Requests(t *testing.T) {
	fake := &row2055IDevIDServer{}
	reg := cov964Registry()
	reg.IDevID = fake
	b := cov964NewSet(cov964Connected(t, reg)).idevid
	cov964CheckSent(t, &fake.cov964Recorder, []cov964Sent{
		{"CreateIAKCSR", func() (map[string]interface{}, error) { return b.CreateIAKCSR("iak.example") },
			&platformv1.CreateIAKCSRRequest{Template: &platformv1.CSRTemplate{CommonName: "iak.example"}}},
		{"CreateIAKCSRNoName", func() (map[string]interface{}, error) { return b.CreateIAKCSR("") },
			&platformv1.CreateIAKCSRRequest{}},
		{"InstallIAKCertificate", func() (map[string]interface{}, error) { return b.InstallIAKCertificate([]byte("pem")) },
			&platformv1.InstallIAKCertificateRequest{CertificatePem: []byte("pem")}},
		{"DeleteIAKCertificate", b.DeleteIAKCertificate, &platformv1.DeleteIAKCertificateRequest{}},
		{"CreateLDevID", func() (map[string]interface{}, error) { return b.CreateLDevID("ldevid.example") },
			&platformv1.CreateLDevIDRequest{Template: &platformv1.CSRTemplate{CommonName: "ldevid.example"}}},
		{"FlushTransientContexts", b.FlushTransientContexts, &platformv1.FlushTransientContextsRequest{}},
		{"ActivateCredential", func() (map[string]interface{}, error) { return b.ActivateCredential([]byte("blob"), []byte("secret")) },
			&platformv1.ActivateCredentialRequest{CredentialBlob: []byte("blob"), Secret: []byte("secret")}},
	})
}
