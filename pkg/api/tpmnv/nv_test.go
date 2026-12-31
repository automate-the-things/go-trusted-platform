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

package tpmnv

import (
	"errors"
	"testing"

	tpmgo "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
)

func TestBuildAttributes_Defaults(t *testing.T) {
	a := BuildAttributes(nil)
	assert.True(t, a.AuthRead, "default AuthRead")
	assert.True(t, a.AuthWrite, "default AuthWrite")
	assert.True(t, a.NoDA, "default NoDA (must not lock out DA hierarchy)")
	assert.Equal(t, tpmgo.TPMNTOrdinary, a.NT)
}

func TestBuildAttributes_NamedFlags(t *testing.T) {
	a := BuildAttributes([]string{
		"AUTHREAD", "AUTHWRITE", "OWNERREAD", "OWNERWRITE",
		"PPREAD", "PPWRITE", "WRITELOCK", "READLOCK",
		"WRITTEN", "WRITEALL", "GLOBALLOCK", "POLICYREAD", "POLICYWRITE",
	})
	assert.True(t, a.AuthRead)
	assert.True(t, a.AuthWrite)
	assert.True(t, a.OwnerRead)
	assert.True(t, a.OwnerWrite)
	assert.True(t, a.PPRead)
	assert.True(t, a.PPWrite)
	assert.True(t, a.WriteDefine)
	assert.True(t, a.ReadSTClear)
	assert.True(t, a.Written)
	assert.True(t, a.WriteAll)
	assert.True(t, a.GlobalLock)
	assert.True(t, a.PolicyRead)
	assert.True(t, a.PolicyWrite)
	// A non-empty list defaults NoDA to true unless "DA" is present.
	assert.True(t, a.NoDA)
}

func TestBuildAttributes_DAOverride(t *testing.T) {
	a := BuildAttributes([]string{"AUTHREAD", "DA"})
	assert.True(t, a.AuthRead)
	assert.False(t, a.NoDA, "explicit DA must clear NoDA")

	b := BuildAttributes([]string{"AUTHREAD", "NO_DA"})
	assert.True(t, b.NoDA)
}

func TestBuildAttributes_UnknownIgnored(t *testing.T) {
	a := BuildAttributes([]string{"BOGUS", "AUTHREAD"})
	assert.True(t, a.AuthRead)
	assert.False(t, a.AuthWrite, "unknown names must not set unrelated flags")
}

func TestCov964CheckTargetWithoutTransport(t *testing.T) {
	err := checkTarget(nil, IndexFirst)
	if !errors.As(err, &ErrTransportUnavailable{}) {
		t.Fatalf("checkTarget(nil, valid index) = %v, want ErrTransportUnavailable", err)
	}
}

func TestCov964CheckTargetValidatesIndexBeforeTransport(t *testing.T) {
	err := checkTarget(nil, IndexLast+1)
	if !errors.As(err, &ErrIndexOutOfRange{}) {
		t.Fatalf("checkTarget(nil, out-of-range index) = %v, want ErrIndexOutOfRange", err)
	}
}

func TestCov964AuthHandleHierarchy(t *testing.T) {
	const nvHandle = tpmgo.TPMHandle(IndexFirst + 7)
	name := tpmgo.TPM2BName{Buffer: []byte("cov964-name")}
	password := []byte("cov964-password")

	tests := []struct {
		name       string
		attrs      tpmgo.TPMANV
		wantRead   tpmgo.TPMHandle
		wantWrite  tpmgo.TPMHandle
		wantNVName bool
	}{
		{
			name:      "owner hierarchy without index auth",
			attrs:     tpmgo.TPMANV{OwnerRead: true, OwnerWrite: true},
			wantRead:  tpmgo.TPMRHOwner,
			wantWrite: tpmgo.TPMRHOwner,
		},
		{
			name:      "platform hierarchy",
			attrs:     tpmgo.TPMANV{PPRead: true, PPWrite: true},
			wantRead:  tpmgo.TPMRHPlatform,
			wantWrite: tpmgo.TPMRHPlatform,
		},
		{
			name:       "owner bits with index auth use the index itself",
			attrs:      tpmgo.TPMANV{OwnerRead: true, AuthRead: true, OwnerWrite: true, AuthWrite: true},
			wantRead:   nvHandle,
			wantWrite:  nvHandle,
			wantNVName: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pub := &tpmgo.TPMSNVPublic{NVIndex: nvHandle, Attributes: tt.attrs}
			checks := map[string]struct {
				got  tpmgo.AuthHandle
				want tpmgo.TPMHandle
			}{
				"read":  {got: readAuthHandle(pub, nvHandle, name, password), want: tt.wantRead},
				"write": {got: writeAuthHandle(pub, nvHandle, name, password), want: tt.wantWrite},
			}
			for op, c := range checks {
				if c.got.Handle != c.want {
					t.Fatalf("%s auth handle = 0x%08x, want 0x%08x", op, c.got.Handle, c.want)
				}
				hasName := len(c.got.Name.Buffer) > 0
				if hasName != tt.wantNVName {
					t.Fatalf("%s auth handle carries the NV name = %v, want %v", op, hasName, tt.wantNVName)
				}
				if c.got.Auth == nil {
					t.Fatalf("%s auth handle has no password session", op)
				}
			}
		})
	}
}
