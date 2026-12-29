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

package compute

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// attestClient answers the two attestation RPCs and records what it was sent.
type attestClient struct {
	MockComputeClient
	attestReply *platformv1.AttestVMResponse
	verifyReply *platformv1.VerifyVMAttestationResponse
	err         error
	attestSent  *platformv1.AttestVMRequest
	verifySent  *platformv1.VerifyVMAttestationRequest
}

func (c *attestClient) AttestVM(_ context.Context, in *platformv1.AttestVMRequest, _ ...grpc.CallOption) (*platformv1.AttestVMResponse, error) {
	c.attestSent = in
	return c.attestReply, c.err
}

func (c *attestClient) VerifyVMAttestation(_ context.Context, in *platformv1.VerifyVMAttestationRequest, _ ...grpc.CallOption) (*platformv1.VerifyVMAttestationResponse, error) {
	c.verifySent = in
	return c.verifyReply, c.err
}

// testEvidence is a reply with every field of AttestVMResponse set.
func testEvidence() *platformv1.AttestVMResponse {
	return &platformv1.AttestVMResponse{
		Status:    &platformv1.Status{Success: true, Message: "quoted"},
		Quote:     []byte{0xff, 0x54, 0x43, 0x47},
		Signature: []byte("signature <&> bytes"),
		PcrValues: []*platformv1.PCRValue{
			{Index: 0, Bank: platformv1.PCRBank_PCR_BANK_SHA256, Value: bytes.Repeat([]byte{1}, 32)},
			{Index: 7, Bank: platformv1.PCRBank_PCR_BANK_SHA256, Value: bytes.Repeat([]byte{2}, 32)},
		},
		EventLog:           []byte("event log"),
		AkPublic:           []byte("public area"),
		SignatureAlgorithm: "SHA256-RSAPSS",
	}
}

// writeEvidence writes text to a file and returns its path.
func writeEvidence(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runAttestWith runs attest for vm-1 against client and returns what it wrote
// to standard output and to standard error.
func runAttestWith(t *testing.T, client *attestClient, opts attestOptions) (string, string, error) {
	t.Helper()
	req, err := newAttestRequest("vm-1", opts, cli.OutputFormatTable)
	if err != nil {
		t.Fatalf("newAttestRequest: %v", err)
	}
	var stdout, stderr bytes.Buffer
	err = req.run(context.Background(), computesvc.NewClientFromGRPC(client), &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

// The file attest writes is the protobuf JSON of the server's reply, and
// verify-attestation sends every part of it the check takes, with the nonce
// attest printed.
func TestAttestCommand_EvidenceRoundTrip(t *testing.T) {
	client := &attestClient{
		attestReply: testEvidence(),
		verifyReply: &platformv1.VerifyVMAttestationResponse{Status: &platformv1.Status{Success: true}, Verified: true},
	}
	stdout, stderr, err := runAttestWith(t, client, attestOptions{pcrs: "0, 7"})
	if err != nil {
		t.Fatalf("attest: %v", err)
	}

	sent := client.attestSent
	if sent.GetVmId() != "vm-1" || sent.GetPcrBank() != platformv1.PCRBank_PCR_BANK_SHA256 {
		t.Errorf("sent %v, want vm-1 and the SHA-256 bank", sent)
	}
	if got := sent.GetPcrIndices(); len(got) != 2 || got[0] != 0 || got[1] != 7 {
		t.Errorf("sent registers %v, want [0 7]", got)
	}
	if len(sent.GetNonce()) != attestNonceSize {
		t.Errorf("made a nonce of %d bytes, want %d", len(sent.GetNonce()), attestNonceSize)
	}
	nonceHex := hex.EncodeToString(sent.GetNonce())
	if want := "nonce: " + nonceHex + "\n"; stderr != want {
		t.Errorf("standard error = %q, want %q", stderr, want)
	}

	written := &platformv1.AttestVMResponse{}
	if err := protojson.Unmarshal([]byte(stdout), written); err != nil {
		t.Fatalf("standard output is not the protobuf JSON of AttestVMResponse: %v\n%s", err, stdout)
	}
	if !proto.Equal(written, testEvidence()) {
		t.Errorf("wrote %v, want %v", written, testEvidence())
	}

	req, err := newVerifyRequest("vm-1", verifyAttestationOptions{evidence: writeEvidence(t, stdout), nonce: nonceHex})
	if err != nil {
		t.Fatalf("newVerifyRequest: %v", err)
	}
	var out bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &out)
	if err := verifyAttestation(context.Background(), computesvc.NewClientFromGRPC(client), printer, cli.OutputFormatTable, req); err != nil {
		t.Fatalf("verify-attestation: %v", err)
	}
	if want := "[SUCCESS] VM attestation verified: vm-1\n"; out.String() != want {
		t.Errorf("output = %q, want %q", out.String(), want)
	}
	want := &platformv1.VerifyVMAttestationRequest{
		VmId:               "vm-1",
		Quote:              testEvidence().Quote,
		Signature:          testEvidence().Signature,
		Nonce:              sent.GetNonce(),
		ExpectedPcrs:       testEvidence().PcrValues,
		SignatureAlgorithm: "SHA256-RSAPSS",
	}
	if !proto.Equal(client.verifySent, want) {
		t.Errorf("sent %v, want %v", client.verifySent, want)
	}
}

// A nonce the operator gives is sent as it is and not printed again.
func TestAttestCommand_GivenNonce(t *testing.T) {
	client := &attestClient{attestReply: testEvidence()}
	_, stderr, err := runAttestWith(t, client, attestOptions{nonce: "00ff10", nonceSet: true})
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	if got := client.attestSent.GetNonce(); !bytes.Equal(got, []byte{0x00, 0xff, 0x10}) {
		t.Errorf("sent nonce %x, want 00ff10", got)
	}
	if stderr != "" {
		t.Errorf("standard error = %q, want nothing", stderr)
	}
}

// Without a quote from the server there is no evidence on standard output.
func TestAttestCommand_FailureWritesNoEvidence(t *testing.T) {
	tests := map[string]*attestClient{
		"rpc error": {err: status.Error(codes.FailedPrecondition, "not running")},
		"refused":   {attestReply: &platformv1.AttestVMResponse{Status: &platformv1.Status{Message: "busy"}}},
	}
	for name, client := range tests {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, err := runAttestWith(t, client, attestOptions{})
			var opErr ErrVMOperationFailed
			if !errors.As(err, &opErr) || opErr.Operation != "attest" || opErr.ID != "vm-1" {
				t.Fatalf("err = %T %v, want ErrVMOperationFailed for attest vm-1", err, err)
			}
			var rendered *cli.RenderedError
			if errors.As(err, &rendered) {
				t.Error("the error is marked as printed, and nothing printed it")
			}
			if stdout != "" || stderr != "" {
				t.Errorf("wrote %q and %q on failure", stdout, stderr)
			}
		})
	}
}

// failingWriter refuses every write.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// Evidence that could not be written whole is an error, not a short file.
func TestAttestCommand_WriteErrorIsReturned(t *testing.T) {
	req, err := newAttestRequest("vm-1", attestOptions{}, cli.OutputFormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	full := errors.New("no space left")
	client := computesvc.NewClientFromGRPC(&attestClient{attestReply: testEvidence()})
	err = req.run(context.Background(), client, failingWriter{full}, &bytes.Buffer{})
	var writeErr ErrEvidenceWriteFailed
	if !errors.As(err, &writeErr) || !errors.Is(err, full) {
		t.Errorf("standard output: err = %T %v, want ErrEvidenceWriteFailed", err, err)
	}
	err = req.run(context.Background(), client, &bytes.Buffer{}, failingWriter{full})
	if !errors.As(err, &writeErr) || !errors.Is(err, full) {
		t.Errorf("standard error: err = %T %v, want ErrEvidenceWriteFailed", err, err)
	}
}

func TestAttestCommand_InvalidFlags(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		format cli.OutputFormat
		flag   string
	}{
		{"nonce not hex", []string{"--nonce", "xyz"}, cli.OutputFormatTable, "nonce"},
		{"empty nonce", []string{"--nonce", ""}, cli.OutputFormatTable, "nonce"},
		{"register not a number", []string{"--pcrs", "0,a"}, cli.OutputFormatTable, "pcrs"},
		{"register out of range", []string{"--pcrs", "24"}, cli.OutputFormatTable, "pcrs"},
		{"empty register", []string{"--pcrs", "0,,7"}, cli.OutputFormatTable, "pcrs"},
		{"evidence as yaml", nil, cli.OutputFormatYAML, "output"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newAttestCommand(func() *cli.CommonFlags { return &cli.CommonFlags{OutputFormat: tc.format} })
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			cmd.SetArgs(append([]string{"vm-1"}, tc.args...))
			err := cmd.Execute()
			var flagErr ErrInvalidAttestationFlag
			if !errors.As(err, &flagErr) || flagErr.Flag != tc.flag {
				t.Fatalf("err = %T %v, want ErrInvalidAttestationFlag for --%s", err, err, tc.flag)
			}
		})
	}
}

func TestVerifyAttestationCommand_NotVerifiedIsAnError(t *testing.T) {
	replies := map[string]*platformv1.VerifyVMAttestationResponse{
		"not verified": {Status: &platformv1.Status{Success: true}, Message: "nonce mismatch"},
		"refused":      {Status: &platformv1.Status{Message: "nonce mismatch"}, Verified: true},
	}
	outputs := map[cli.OutputFormat]string{
		cli.OutputFormatTable: "[ERROR] VM attestation not verified: nonce mismatch\n",
		cli.OutputFormatJSON:  "nonce mismatch",
		cli.OutputFormatYAML:  "nonce mismatch",
	}
	for name, reply := range replies {
		for format, want := range outputs {
			t.Run(name+" "+string(format), func(t *testing.T) {
				client := computesvc.NewClientFromGRPC(&attestClient{verifyReply: reply})
				var out bytes.Buffer
				err := verifyAttestation(context.Background(), client, cli.NewPrinterWithWriter(format, true, &out), format,
					&platformv1.VerifyVMAttestationRequest{VmId: "vm-1"})
				var notVerified ErrAttestationNotVerified
				if !errors.As(err, &notVerified) || notVerified.ID != "vm-1" || notVerified.Reason != "nonce mismatch" {
					t.Fatalf("err = %T %v, want ErrAttestationNotVerified for vm-1", err, err)
				}
				if cli.ExitCode(err) == 0 {
					t.Error("the command exits 0")
				}
				if !strings.Contains(out.String(), want) {
					t.Errorf("output = %q, want %q in it", out.String(), want)
				}
			})
		}
	}
}

// The structured output names the verdict even when it is false.
func TestVerifyAttestationCommand_JSONPrintsTheVerdict(t *testing.T) {
	client := computesvc.NewClientFromGRPC(&attestClient{verifyReply: &platformv1.VerifyVMAttestationResponse{Message: "bad signature"}})
	var out bytes.Buffer
	err := verifyAttestation(context.Background(), client, cli.NewPrinterWithWriter(cli.OutputFormatJSON, true, &out), cli.OutputFormatJSON,
		&platformv1.VerifyVMAttestationRequest{VmId: "vm-1"})
	if err == nil {
		t.Fatal("no error for evidence that is not verified")
	}
	if !strings.Contains(out.String(), `"verified": false`) {
		t.Errorf("output = %s, want the verdict in it", out.String())
	}
}

func TestVerifyAttestationCommand_ServerErrorIsTyped(t *testing.T) {
	client := computesvc.NewClientFromGRPC(&attestClient{err: status.Error(codes.NotFound, "no such instance")})
	var out bytes.Buffer
	err := verifyAttestation(context.Background(), client, cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &out), cli.OutputFormatTable,
		&platformv1.VerifyVMAttestationRequest{VmId: "vm-1"})
	var opErr ErrVMOperationFailed
	if !errors.As(err, &opErr) || opErr.Operation != "verify-attestation" || opErr.ID != "vm-1" {
		t.Fatalf("err = %T %v, want ErrVMOperationFailed for verify-attestation vm-1", err, err)
	}
	if out.Len() != 0 {
		t.Errorf("printed %q on error", out.String())
	}
}

// A check without a nonce is refused before the evidence is read or a
// connection is made: neither the file nor a context exists here.
func TestVerifyAttestationCommand_NonceRequired(t *testing.T) {
	for name, args := range map[string][]string{
		"absent": {"vm-1", "--evidence", "does-not-exist.json"},
		"empty":  {"vm-1", "--evidence", "does-not-exist.json", "--nonce", ""},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := newVerifyAttestationCommand(func() *cli.CommonFlags { return &cli.CommonFlags{OutputFormat: cli.OutputFormatTable} })
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			cmd.SetArgs(args)
			err := cmd.Execute()
			var required ErrAttestationNonceRequired
			if !errors.As(err, &required) {
				t.Fatalf("err = %T %v, want ErrAttestationNonceRequired", err, err)
			}
		})
	}
}

func TestNewVerifyRequest_Refusals(t *testing.T) {
	good, err := protojson.Marshal(testEvidence())
	if err != nil {
		t.Fatal(err)
	}
	var flagErr ErrInvalidAttestationFlag
	if _, err := newVerifyRequest("vm-1", verifyAttestationOptions{evidence: writeEvidence(t, string(good)), nonce: "zz"}); !errors.As(err, &flagErr) || flagErr.Flag != "nonce" {
		t.Errorf("nonce not hex: err = %T %v, want ErrInvalidAttestationFlag for --nonce", err, err)
	}
	if _, err := newVerifyRequest("vm-1", verifyAttestationOptions{nonce: "00"}); !errors.As(err, &flagErr) || flagErr.Flag != "evidence" {
		t.Errorf("no file: err = %T %v, want ErrInvalidAttestationFlag for --evidence", err, err)
	}
	var idErr ErrInvalidVMConfig
	if _, err := newVerifyRequest("", verifyAttestationOptions{}); !errors.As(err, &idErr) {
		t.Errorf("no id: err = %T %v, want ErrInvalidVMConfig", err, err)
	}

	files := map[string]string{
		"missing file":          filepath.Join(t.TempDir(), "absent.json"),
		"not json":              writeEvidence(t, "quote"),
		"field not known":       writeEvidence(t, `{"quote":"AA==","later_field":"AA=="}`),
		"field of a part":       writeEvidence(t, `{"pcr_values":[{"index":1,"later_field":1}]}`),
		"truncated":             writeEvidence(t, string(good[:len(good)/2])),
		"empty":                 writeEvidence(t, ""),
		"two documents, joined": writeEvidence(t, string(good)+string(good)),
	}
	for name, path := range files {
		t.Run(name, func(t *testing.T) {
			_, err := newVerifyRequest("vm-1", verifyAttestationOptions{evidence: path, nonce: "00"})
			var evidenceErr ErrInvalidEvidence
			if !errors.As(err, &evidenceErr) || evidenceErr.Path != path || evidenceErr.Err == nil {
				t.Fatalf("err = %T %v, want ErrInvalidEvidence for %s", err, err, path)
			}
		})
	}
}

// Every field of the evidence either has a field of the request it is sent
// in, or is one the check is known not to take. A field a later release adds
// to both messages needs no change here; one added to the evidence alone
// fails this test.
func TestCopyEvidence_CoversEveryField(t *testing.T) {
	fields := testEvidence().ProtoReflect().Descriptor().Fields()
	full := testEvidence().ProtoReflect()
	for i := 0; i < fields.Len(); i++ {
		if !full.Has(fields.Get(i)) {
			t.Errorf("testEvidence does not set %s", fields.Get(i).Name())
		}
	}
	if err := copyEvidence(&platformv1.VerifyVMAttestationRequest{}, testEvidence()); err != nil {
		t.Errorf("copyEvidence: %v", err)
	}
}

// A field with no place in the request is an error, not dropped.
func TestCopyEvidence_FieldWithNoPlaceIsAnError(t *testing.T) {
	var fieldErr ErrEvidenceFieldNotSent
	// Status has no quote field.
	err := copyEvidence(&platformv1.Status{}, &platformv1.AttestVMResponse{Quote: []byte{1}})
	if !errors.As(err, &fieldErr) || fieldErr.Field != "quote" {
		t.Errorf("err = %T %v, want ErrEvidenceFieldNotSent for quote", err, err)
	}
	// The signature of this request is a string, not bytes.
	err = copyEvidence(&platformv1.CeremonyClaimCertCompleteRequest{}, &platformv1.AttestVMResponse{Signature: []byte{1}})
	if !errors.As(err, &fieldErr) || fieldErr.Field != "signature" {
		t.Errorf("err = %T %v, want ErrEvidenceFieldNotSent for signature", err, err)
	}
}

func TestAttestationCommands_NoContext(t *testing.T) {
	good, err := protojson.Marshal(testEvidence())
	if err != nil {
		t.Fatal(err)
	}
	getFlags := func() *cli.CommonFlags { return &cli.CommonFlags{OutputFormat: cli.OutputFormatTable} }
	attest := newAttestCommand(getFlags)
	attest.SetArgs([]string{"vm-1"})
	verify := newVerifyAttestationCommand(getFlags)
	verify.SetArgs([]string{"vm-1", "--nonce", "00", "--evidence", writeEvidence(t, string(good))})
	for _, cmd := range []*cobra.Command{attest, verify} {
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		var noContext cli.ErrNoContextSet
		if err := cmd.Execute(); !errors.As(err, &noContext) {
			t.Errorf("err = %T %v, want cli.ErrNoContextSet", err, err)
		}
	}
}

func TestNewCommand_HasAttestationVerbs(t *testing.T) {
	root := NewCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	for _, name := range []string{"attest", "verify-attestation"} {
		cmd, _, err := root.Find([]string{name})
		if err != nil || cmd.Name() != name {
			t.Errorf("compute has no %s verb: %v", name, err)
		}
	}
}
