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

package container

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// AttestContainer answers attestResp, or verified evidence without digests
// when the test set none.
func (f *fakeComputeServer) AttestContainer(_ context.Context, req *platformv1.AttestContainerRequest) (*platformv1.AttestContainerResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attestReq = req
	if f.attestErr != nil {
		return nil, f.attestErr
	}
	if f.attestResp != nil {
		return f.attestResp, nil
	}
	return &platformv1.AttestContainerResponse{
		Status:    &platformv1.Status{Success: true},
		Quote:     []byte{1},
		Signature: []byte{2},
		Verified:  true,
	}, nil
}

// serverEvidence is a verified answer whose register values are out of order.
func serverEvidence() *platformv1.AttestContainerResponse {
	return &platformv1.AttestContainerResponse{
		Status:       &platformv1.Status{Success: true, Message: "attestation completed"},
		ContainerId:  "c-964",
		Quote:        []byte{0xca, 0xfe},
		Signature:    []byte{0xbe, 0xef},
		AkPublic:     []byte{0xa0},
		ImageDigest:  []byte("sha256:def"),
		ConfigDigest: []byte("sha256:123"),
		PcrValues: []*platformv1.PCRValue{
			{Index: 14, Bank: platformv1.PCRBank_PCR_BANK_SHA256, Value: []byte{0x14}},
			{Index: 7, Bank: platformv1.PCRBank_PCR_BANK_SHA256, Value: []byte{0x07}},
		},
		Verified:  true,
		Timestamp: timestamppb.New(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)),
	}
}

func TestRunAttest_PrintsTheServersQuote(t *testing.T) {
	srv := &fakeComputeServer{container: runningContainer(), attestResp: serverEvidence()}
	sock := startComputeServer(t, srv)
	opts := &attestOptions{nonce: "c0ffee", pcrs: "7,14"}

	out, err := runCaptured(t, func() error {
		return runAttest(computeFlags(sock, cli.OutputFormatTable), "c-964", opts)
	})
	require.NoError(t, err)
	for _, line := range []string{
		"Quote: cafe",
		"Signature: beef",
		"Attestation Key: a0",
		"Image Digest: sha256:def",
		"Config Digest: sha256:123",
		"Verified: Yes",
		"PCR 7: 07\nPCR 14: 14",
	} {
		assert.Contains(t, out, line+"\n")
	}
	assert.Equal(t, "c-964", srv.attestReq.GetId())
	assert.Equal(t, []byte{0xc0, 0xff, 0xee}, srv.attestReq.GetNonce())
	assert.Equal(t, []uint32{7, 14}, srv.attestReq.GetPcrIndices())
	assert.Equal(t, platformv1.PCRBank_PCR_BANK_SHA256, srv.attestReq.GetPcrBank())

	for format, decode := range map[cli.OutputFormat]func([]byte, any) error{
		cli.OutputFormatJSON: json.Unmarshal,
		cli.OutputFormatYAML: yaml.Unmarshal,
	} {
		out, err = runCaptured(t, func() error { return runAttest(computeFlags(sock, format), "c-964", opts) })
		require.NoError(t, err)
		var got containerAttestationResult
		require.NoError(t, decode([]byte(out), &got), "%s", format)
		assert.Equal(t, "cafe", got.Quote)
		assert.Equal(t, "beef", got.Signature)
		assert.Equal(t, "a0", got.AKPublic)
		assert.Equal(t, "sha256:def", got.ImageDigest)
		assert.Equal(t, "sha256:123", got.ConfigDigest)
		assert.True(t, got.Verified)
		assert.True(t, got.Timestamp.Equal(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)))
		assert.Equal(t, []containerPCRValue{
			{Index: 7, Bank: "sha256", Value: "07"},
			{Index: 14, Bank: "sha256", Value: "14"},
		}, got.PCRValues)
	}
}

func TestRunAttest_RefusalIsAnError(t *testing.T) {
	withEvidence := func(change func(*platformv1.AttestContainerResponse)) *platformv1.AttestContainerResponse {
		resp := serverEvidence()
		change(resp)
		return resp
	}

	tests := []struct {
		name    string
		resp    *platformv1.AttestContainerResponse
		err     error
		message string
		printed bool
	}{
		{name: "the server refuses", err: status.Error(codes.FailedPrecondition, "no attester"), message: "no attester"},
		{name: "no quote", message: "no signed quote",
			resp: withEvidence(func(r *platformv1.AttestContainerResponse) { r.Quote = nil })},
		{name: "no signature", message: "no signed quote",
			resp: withEvidence(func(r *platformv1.AttestContainerResponse) { r.Signature = nil })},
		{name: "not verified", message: "did not verify", printed: true,
			resp: withEvidence(func(r *platformv1.AttestContainerResponse) { r.Verified = false })},
		{name: "not successful", message: "did not verify", printed: true,
			resp: withEvidence(func(r *platformv1.AttestContainerResponse) { r.Status.Success = false })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &fakeComputeServer{container: runningContainer(), attestResp: tt.resp, attestErr: tt.err}
			sock := startComputeServer(t, srv)
			out, err := runCaptured(t, func() error {
				return runAttest(computeFlags(sock, cli.OutputFormatTable), "c-964", &attestOptions{})
			})

			var failed ErrAttestationFailed
			require.ErrorAs(t, err, &failed)
			assert.Equal(t, "c-964", failed.ID)
			assert.ErrorContains(t, err, tt.message)
			if tt.err == nil {
				assert.ErrorAs(t, err, &ErrAttestationRefused{})
			}
			assert.NotContains(t, out, "attestation collected", "a refusal is not reported as a success")
			if tt.printed {
				assert.Contains(t, out, "Quote: cafe\n", "the evidence is there to look at")
			} else {
				assert.Empty(t, out)
			}
		})
	}
}

// Tests for newAttestCommand edge cases
func TestNewAttestCommand_RunEHandler(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := newAttestCommand(getFlags)

	// Verify RunE is set
	if cmd.RunE == nil {
		t.Error("RunE should be set on attest command")
	}
}

func TestNewAttestCommand_FlagUsage(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newAttestCommand(getFlags)

	expectedFlags := []string{"nonce", "pcrs"}

	for _, flagName := range expectedFlags {
		flag := cmd.Flags().Lookup(flagName)
		if flag == nil {
			t.Errorf("flag %q not found", flagName)
			continue
		}
		if flag.Usage == "" {
			t.Errorf("flag %q has no usage string", flagName)
		}
	}
}

// Test for runAttest with missing container ID validation
func TestRunAttest_MissingContainerID(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
	}

	opts := &attestOptions{
		nonce: "",
		pcrs:  "",
	}

	err := runAttest(flags, "", opts)
	if err == nil {
		t.Error("expected error for missing container ID")
	}

	if _, ok := err.(ErrInvalidContainerConfig); !ok {
		t.Errorf("expected ErrInvalidContainerConfig, got %T", err)
	}
}
