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

//go:build integration

package helpers

import (
	"errors"
	"fmt"
	"testing"
)

func TestGRPCMTLSDropped_FollowsTheRunnerVariable(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  error
	}{
		{value: "", want: nil},
		{value: "0", want: nil},
		{value: "1", want: ErrGRPCMTLSDropped},
	} {
		t.Run(fmt.Sprintf("%q", tc.value), func(t *testing.T) {
			t.Setenv(EnvGRPCMTLSDropped, tc.value)
			if got := GRPCMTLSDropped(); !errors.Is(got, tc.want) || (tc.want == nil && got != nil) {
				t.Errorf("GRPCMTLSDropped() = %v, want %v", got, tc.want)
			}
		})
	}
}

// A dropped gRPC transport is skipped, not failed, and not counted as run.
func TestRequireAdapterSetup_SkipsDroppedGRPC(t *testing.T) {
	var skipped bool
	t.Run("dropped", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		RequireAdapterSetup(t, "tenant", "gRPC", fmt.Errorf("setup: %w", ErrGRPCMTLSDropped))
		t.Error("RequireAdapterSetup returned on a dropped gRPC transport")
	})
	if !skipped {
		t.Fatal("a dropped gRPC transport must skip its test")
	}
}

func TestAdapterGate_DroppedGRPCIsNotCounted(t *testing.T) {
	gate := &AdapterGate{suite: "tenant", configured: []string{"gRPC"}}
	t.Run("gRPC", func(t *testing.T) {
		gate.RequireSetup(t, "gRPC", ErrGRPCMTLSDropped)
	})
	if got := gate.Count(); got != 0 {
		t.Errorf("a skipped transport counted as executed: %d", got)
	}
}

func TestSkipOnGRPCMTLSDropped(t *testing.T) {
	for _, tc := range []struct {
		err      error
		wantSkip bool
	}{
		{err: fmt.Errorf("setup: %w", ErrGRPCMTLSDropped), wantSkip: true},
		{err: errors.New("connection refused"), wantSkip: false},
	} {
		var skipped bool
		t.Run(tc.err.Error(), func(t *testing.T) {
			defer func() { skipped = t.Skipped() }()
			SkipOnGRPCMTLSDropped(t, tc.err)
		})
		if skipped != tc.wantSkip {
			t.Errorf("SkipOnGRPCMTLSDropped(%v) skipped = %v, want %v", tc.err, skipped, tc.wantSkip)
		}
	}
}

func TestSkipIfGRPCMTLSDropped(t *testing.T) {
	t.Setenv(EnvGRPCMTLSDropped, "1")
	var skipped bool
	t.Run("dropped", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		SkipIfGRPCMTLSDropped(t)
	})
	if !skipped {
		t.Fatal("SkipIfGRPCMTLSDropped must skip when the runner dropped mTLS gRPC")
	}
}
