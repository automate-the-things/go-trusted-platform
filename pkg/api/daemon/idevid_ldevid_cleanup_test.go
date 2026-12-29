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
	"crypto"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ldevidRecordingBackend records the keys CreateLDevID removes. Any other key
// store call panics through the embedded nil interface.
type ldevidRecordingBackend struct {
	xkmssdk.TPMKeyBackend

	deleted   []*xkmssdk.KeyAttributes
	deleteErr error
}

func (b *ldevidRecordingBackend) Delete(attrs *xkmssdk.KeyAttributes) error {
	b.deleted = append(b.deleted, attrs)
	return b.deleteErr
}

// ldevidBackedPKS is ldevidMockPKS with a key store backend.
type ldevidBackedPKS struct {
	ldevidMockPKS

	backend xkmssdk.TPMKeyBackend
}

func (p *ldevidBackedPKS) Backend() xkmssdk.TPMKeyBackend {
	return p.backend
}

// ldevidNoSignTPM creates the LDevID key but cannot sign with it.
type ldevidNoSignTPM struct {
	*ldevidMockTPM
}

func (m *ldevidNoSignTPM) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("sign refused")
}

// A request that gets no certificate must not leave its key in the key store:
// the next request without overwrite would answer that the key exists.
func TestCreateLDevID_FailedIssueRemovesTheKey(t *testing.T) {
	now := time.Now()
	issued := &ldevidMockCA{cert: ldevidTestCert(t, "device-01", now.Add(-time.Hour), now.Add(time.Hour))}
	offline := &ldevidMockCA{err: errors.New("ca offline")}

	tests := []struct {
		name        string
		ca          quicbaasca.CACertificateAuthority
		createErr   error
		noSign      bool
		deleteErr   error
		wantCode    codes.Code
		wantText    string
		wantDeletes int
	}{
		{name: "issued", ca: issued, wantCode: codes.OK},
		{name: "CA refuses", ca: offline, wantCode: codes.Internal, wantText: "ca offline", wantDeletes: 1},
		{name: "CSR fails", ca: issued, noSign: true, wantCode: codes.Internal, wantText: "sign refused", wantDeletes: 1},
		{name: "removal fails", ca: offline, deleteErr: errors.New("store read-only"),
			wantCode: codes.Internal, wantText: "ca offline", wantDeletes: 1},
		// The key that already exists belongs to an earlier request.
		{name: "key exists", ca: issued, createErr: errors.New("key already exists"),
			wantCode: codes.AlreadyExists, wantText: "key already exists"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &ldevidRecordingBackend{deleteErr: tt.deleteErr}
			tpm := ldevidHappyTPM(t)
			tpm.pks = &ldevidBackedPKS{backend: backend}
			tpm.createECDSAErr = tt.createErr

			svc := newLDevIDTestService(t)
			if tt.noSign {
				svc.SetTPM2Service(&ldevidNoSignTPM{ldevidMockTPM: tpm})
			} else {
				svc.SetTPM2Service(tpm)
			}
			svc.SetCAService(tt.ca)

			_, err := svc.CreateLDevID(context.Background(), &platformv1.CreateLDevIDRequest{
				Algorithm: platformv1.DeviceKeyAlgorithm_DEVICE_KEY_ALGORITHM_ECDSA_P256,
			})

			if status.Code(err) != tt.wantCode {
				t.Fatalf("code = %v, want %v (%v)", status.Code(err), tt.wantCode, err)
			}
			if err != nil && !strings.Contains(err.Error(), tt.wantText) {
				t.Errorf("error %q does not name %q", err, tt.wantText)
			}
			if len(backend.deleted) != tt.wantDeletes {
				t.Fatalf("removed %d keys, want %d", len(backend.deleted), tt.wantDeletes)
			}
			for _, attrs := range backend.deleted {
				if attrs == nil || attrs.CN != "device-01" {
					t.Errorf("removed key %+v, want the LDevID key of device-01", attrs)
				}
			}
		})
	}
}
