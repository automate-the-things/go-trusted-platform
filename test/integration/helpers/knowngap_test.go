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
	"strings"
	"testing"
)

// Errorf records a formatted failure the way Error does, so KnownGap's
// strict-on-pass report can be asserted without failing the outer test.
func (r *recordingTB) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

var knownGapMethods = []string{
	MethodIAMGroupAddMember,
	MethodIAMCreateGroup,
	MethodIAMGetGroup,
	MethodIAMUpdateGroup,
	MethodIAMDeleteGroup,
	MethodIAMListGroups,
}

// TestKnownGap_GroupRefusalSkipsOnEveryAdapter: the v0.16.2 IAM SDK has no
// group client, so each transport's group refusal is the known gap, and
// any other error is left to the caller.
func TestKnownGap_GroupRefusalSkipsOnEveryAdapter(t *testing.T) {
	refusal := errors.New("REST adapter error [POST /api/v1/iam/tenants/system/groups]: request failed (status: 501): UNIMPLEMENTED: iam.CreateGroup: " + GroupsNotSupportedRefusal)
	for _, adapter := range []string{"REST", "gRPC", "QUIC", "MCP", "Unix", "CLI", "gRPC-UDS"} {
		rec := &recordingTB{TB: t}
		if !KnownGap(rec, adapter, MethodIAMCreateGroup, refusal) {
			t.Errorf("%s: KnownGap = false, want true for the group refusal", adapter)
		}
		if KnownGap(rec, adapter, MethodIAMCreateGroup, errors.New("connection refused")) {
			t.Errorf("%s: KnownGap = true for another error, want false", adapter)
		}
		if len(rec.failures) != 0 {
			t.Errorf("%s: recorded failures %q, want none", adapter, rec.failures)
		}
	}
}

func TestKnownGap_UnknownMethodOnEmbeddedSkips(t *testing.T) {
	unixErr := errors.New("rpc error: code = Internal desc = UNIMPLEMENTED: embedded: unknown method: quicbaas.IAM.Group/AddMember")
	cliErr := fmt.Errorf("CLI command failed: exit status 1\nstderr: Error: %v", unixErr)
	cases := []struct {
		adapter string
		err     error
	}{
		{"Unix", unixErr},
		{"CLI", cliErr},
	}
	for _, tc := range cases {
		rec := &recordingTB{TB: t}
		if !KnownGap(rec, tc.adapter, MethodIAMGroupAddMember, tc.err) {
			t.Errorf("%s: KnownGap = false, want true for %v", tc.adapter, tc.err)
		}
		if len(rec.failures) != 0 {
			t.Errorf("%s: recorded failures %q, want none", tc.adapter, rec.failures)
		}
	}
}

// TestKnownGap_ServedAdapterIsLeftToTheCaller: a row served on gRPC-UDS
// neither skips nor fails there: a nil error is the caller's success and
// any error the caller's failure. No row of the table is served on an
// embedded adapter at the pinned tag, so the test adds a sample row.
func TestKnownGap_ServedAdapterIsLeftToTheCaller(t *testing.T) {
	const served = "quicbaas.Sample.Served/Call"
	KnownGaps[served] = KnownGapRow{Reason: "sample row", RemovedBy: "this test", ServedOn: []string{"gRPC-UDS"}}
	t.Cleanup(func() { delete(KnownGaps, served) })
	unixErr := errors.New("rpc error: code = Internal desc = UNIMPLEMENTED: embedded: unknown method: " + served)
	for _, err := range []error{nil, unixErr} {
		rec := &recordingTB{TB: t}
		if KnownGap(rec, "gRPC-UDS", served, err) {
			t.Errorf("gRPC-UDS served row (%v): KnownGap = true, want false", err)
		}
		if len(rec.failures) != 0 {
			t.Errorf("gRPC-UDS served row (%v): recorded failures %q, want none", err, rec.failures)
		}
	}
	rec := &recordingTB{TB: t}
	if !KnownGap(rec, "gRPC-UDS", MethodIAMGroupAddMember, errors.New("embedded: unknown method: quicbaas.IAM.Group/AddMember")) {
		t.Error("gRPC-UDS AddMember: KnownGap = false, want true")
	}
}

// TestKnownGap_RetiredSecretsRowsAreUnlisted: go-quicbaas v0.16.8 routes
// Secrets/Rotate and Secrets/UpdateStatus on the embedded transport, so
// their rows are gone and a guard on either fails as unlisted. The same
// holds for the retired IAM.User AssignRole and RevokeRole rows.
func TestKnownGap_RetiredSecretsRowsAreUnlisted(t *testing.T) {
	err := errors.New("rpc error: code = Unimplemented desc = secret rotation failed: UNIMPLEMENTED: embedded: unknown method: quicbaas.Secrets/Rotate")
	for _, method := range []string{"quicbaas.Secrets/Rotate", "quicbaas.Secrets/UpdateStatus", "quicbaas.IAM.User/AssignRole", "quicbaas.IAM.User/RevokeRole"} {
		rec := &recordingTB{TB: t}
		if KnownGap(rec, "Unix", method, err) {
			t.Errorf("%s: KnownGap = true, want false for a retired row", method)
		}
		if len(rec.failures) != 1 || !strings.Contains(rec.failures[0], "not in helpers.KnownGaps") {
			t.Errorf("%s: recorded failures %q, want one containing %q", method, rec.failures, "not in helpers.KnownGaps")
		}
	}
}

func TestKnownGap_PassingRowFails(t *testing.T) {
	for _, method := range knownGapMethods {
		rec := &recordingTB{TB: t}
		if KnownGap(rec, "Unix", method, nil) {
			t.Errorf("%s: KnownGap(nil) = true, want false", method)
		}
		if len(rec.failures) != 1 {
			t.Fatalf("%s: recorded %d failures %q, want 1", method, len(rec.failures), rec.failures)
		}
		msg := rec.failures[0]
		for _, want := range []string{method, "now passes", "delete its row from helpers.KnownGaps (ruling 1234)"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: failure %q does not contain %q", method, msg, want)
			}
		}
	}
}

func TestKnownGap_OtherErrorIsNotMasked(t *testing.T) {
	for _, err := range []error{
		errors.New("auth: tenant not found in certificate"),
		errors.New("rpc error: code = Internal desc = UNIMPLEMENTED: embedded: unknown method: quicbaas.IAM.PEP/Check"),
	} {
		rec := &recordingTB{TB: t}
		if KnownGap(rec, "Unix", MethodIAMGroupAddMember, err) {
			t.Errorf("KnownGap = true for %v, want false", err)
		}
		if len(rec.failures) != 0 {
			t.Errorf("recorded failures %q for %v, want none", rec.failures, err)
		}
	}
}

func TestKnownGap_NonEmbeddedAdapterIsNotMasked(t *testing.T) {
	err := errors.New("rpc error: code = Internal desc = UNIMPLEMENTED: embedded: unknown method: quicbaas.IAM.Group/AddMember")
	for _, adapter := range []string{"REST", "gRPC", "QUIC", "MCP"} {
		rec := &recordingTB{TB: t}
		if KnownGap(rec, adapter, MethodIAMGroupAddMember, err) {
			t.Errorf("%s: KnownGap = true, want false", adapter)
		}
		if KnownGap(rec, adapter, MethodIAMGroupAddMember, nil) {
			t.Errorf("%s: KnownGap(nil) = true, want false", adapter)
		}
		if len(rec.failures) != 0 {
			t.Errorf("%s: recorded failures %q, want none", adapter, rec.failures)
		}
	}
}

func TestKnownGap_UnlistedMethodFails(t *testing.T) {
	rec := &recordingTB{TB: t}
	err := errors.New("unknown method: quicbaas.IAM.PEP/Check")
	if KnownGap(rec, "Unix", "quicbaas.IAM.PEP/Check", err) {
		t.Fatal("KnownGap = true for an unlisted method, want false")
	}
	if len(rec.failures) != 1 || !strings.Contains(rec.failures[0], "not in helpers.KnownGaps") {
		t.Fatalf("recorded failures %q, want one containing %q", rec.failures, "not in helpers.KnownGaps")
	}
}

func TestKnownGaps_ExactlyTheRulingRows(t *testing.T) {
	if len(KnownGaps) != len(knownGapMethods) {
		t.Fatalf("len(KnownGaps) = %d, want %d (ruling 1234's AddMember row and the five #2735 group rows)", len(KnownGaps), len(knownGapMethods))
	}
	for _, method := range knownGapMethods {
		row, ok := KnownGaps[method]
		if !ok {
			t.Errorf("KnownGaps lacks %s", method)
			continue
		}
		if row.Reason == "" || row.RemovedBy == "" {
			t.Errorf("KnownGaps[%s] = %+v, want non-empty Reason and RemovedBy", method, row)
		}
	}
}
