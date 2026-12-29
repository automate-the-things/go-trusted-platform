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
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

const (
	// attestNonceSize is the size in bytes of a nonce attest makes itself.
	attestNonceSize = 32
	// maxPCRIndex is the highest register of a TPM 2.0 PC client bank.
	maxPCRIndex = 23

	operationAttest            = "attest"
	operationVerifyAttestation = "verify-attestation"
)

// evidenceJSON writes the evidence with its proto field names, the names the
// other commands print.
var evidenceJSON = protojson.MarshalOptions{UseProtoNames: true}

// verdictJSON is evidenceJSON with every field present, so a check that
// failed prints "verified": false.
var verdictJSON = protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}

// attestOptions holds the flags of the attest command.
type attestOptions struct {
	nonce string
	// nonceSet reports that --nonce was given, so an empty value is refused
	// and not replaced by a random nonce.
	nonceSet bool
	pcrs     string
}

// newAttestCommand creates the compute attest subcommand.
func newAttestCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := attestOptions{}

	cmd := &cobra.Command{
		Use:   "attest <vm-id>",
		Short: "Write the attestation evidence of a virtual machine",
		Long: `Ask for a quote of a running virtual machine's virtual TPM and write the
evidence to standard output as JSON.

The evidence is the protobuf JSON of AttestVMResponse, the file that
"platformctl compute verify-attestation" reads. Without --nonce the command
makes a random nonce and prints it on standard error; the check needs it.

Examples:
  # Write the evidence to a file; the nonce is printed on standard error
  platformctl compute attest myvm > evidence.json

  # Attest registers 0 and 7 with a nonce of your own
  platformctl compute attest myvm --nonce 00112233445566778899aabbccddeeff --pcrs 0,7 > evidence.json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := getFlags()
			opts.nonceSet = cmd.Flags().Changed("nonce")
			req, err := newAttestRequest(args[0], opts, flags.OutputFormat)
			if err != nil {
				return err
			}
			return withComputeClient(flags, func(ctx context.Context, client *computesvc.Client, _ *cli.Printer) error {
				return req.run(ctx, client, cmd.OutOrStdout(), cmd.ErrOrStderr())
			})
		},
	}

	cmd.Flags().StringVar(&opts.nonce, "nonce", "", "hex-encoded nonce the evidence answers (random if not given, printed on standard error)")
	cmd.Flags().StringVar(&opts.pcrs, "pcrs", "", "comma-separated list of PCR indices to quote, 0 to 23 (the server's choice if not given)")

	return cmd
}

// verifyAttestationOptions holds the flags of the verify-attestation command.
type verifyAttestationOptions struct {
	evidence string
	nonce    string
}

// newVerifyAttestationCommand creates the compute verify-attestation
// subcommand.
func newVerifyAttestationCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := verifyAttestationOptions{}

	cmd := &cobra.Command{
		Use:   "verify-attestation <vm-id>",
		Short: "Verify the attestation evidence of a virtual machine",
		Long: `Send the evidence that "platformctl compute attest" wrote to the server, which
checks it against the virtual machine's virtual TPM.

The command fails when the evidence is not verified. --nonce is required: it is
the nonce the evidence was asked for with, and it shows that the evidence is not
an old one. A file with a field this version does not know is refused.

Examples:
  # Verify evidence with the nonce it was asked for with
  platformctl compute verify-attestation myvm --evidence evidence.json --nonce 00112233445566778899aabbccddeeff`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			req, err := newVerifyRequest(args[0], opts)
			if err != nil {
				return err
			}
			flags := getFlags()
			return withComputeClient(flags, func(ctx context.Context, client *computesvc.Client, printer *cli.Printer) error {
				return verifyAttestation(ctx, client, printer, flags.OutputFormat, req)
			})
		},
	}

	cmd.Flags().StringVar(&opts.evidence, "evidence", "", "file with the evidence attest wrote (required)")
	cmd.Flags().StringVar(&opts.nonce, "nonce", "", "hex-encoded nonce the evidence was asked for with (required)")

	return cmd
}

// withComputeClient connects to the daemon and calls run with the SDK compute
// client.
func withComputeClient(flags *cli.CommonFlags, run func(ctx context.Context, client *computesvc.Client, printer *cli.Printer) error) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	grpcClient := base.Client().Compute()
	if grpcClient == nil {
		return ErrComputeClientNotInitialized{}
	}
	return run(base.Context(), computesvc.NewClientFromGRPC(grpcClient), base.Printer())
}

// attestRequest is one checked call of the attest command.
type attestRequest struct {
	vmID  string
	nonce []byte
	// nonceMade reports that the command made the nonce, so it must tell it.
	nonceMade bool
	pcrs      []uint32
}

// newAttestRequest checks the arguments of the attest command and makes a
// nonce when none is given.
func newAttestRequest(vmID string, opts attestOptions, format cli.OutputFormat) (*attestRequest, error) {
	if vmID == "" {
		return nil, ErrInvalidVMConfig{Field: "id", Reason: "VM ID is required"}
	}
	// The evidence is a file for the check, which reads JSON alone.
	if format != cli.OutputFormatJSON && format != cli.OutputFormatTable {
		return nil, ErrInvalidAttestationFlag{Flag: "output", Reason: "the evidence is written as JSON, not as " + string(format)}
	}

	pcrs, err := parsePCRIndices(opts.pcrs)
	if err != nil {
		return nil, err
	}
	req := &attestRequest{vmID: vmID, pcrs: pcrs}
	if opts.nonceSet {
		req.nonce, err = parseNonce(opts.nonce)
		return req, err
	}

	req.nonce, req.nonceMade = make([]byte, attestNonceSize), true
	if _, err := rand.Read(req.nonce); err != nil {
		return nil, ErrVMOperationFailed{Operation: operationAttest, ID: vmID, Err: &cli.WrappedError{Msg: "failed to generate a nonce", Err: err}}
	}
	return req, nil
}

// run asks for the evidence, writes it to stdout and a nonce the command made
// to stderr.
func (r *attestRequest) run(ctx context.Context, client *computesvc.Client, stdout, stderr io.Writer) error {
	evidence, err := client.AttestVM(ctx, r.vmID, r.nonce, r.pcrs, platformv1.PCRBank_PCR_BANK_SHA256)
	if err != nil {
		return ErrVMOperationFailed{Operation: operationAttest, ID: r.vmID, Err: err}
	}
	if status := evidence.GetStatus(); status != nil && !status.GetSuccess() {
		return ErrVMOperationFailed{Operation: operationAttest, ID: r.vmID, Err: &cli.MessageError{Msg: cli.RefusalReason(status.GetMessage())}}
	}

	document, err := evidenceJSON.Marshal(evidence)
	if err != nil {
		return ErrEvidenceWriteFailed{Err: err}
	}
	if r.nonceMade {
		if _, err := fmt.Fprintf(stderr, "nonce: %s\n", hex.EncodeToString(r.nonce)); err != nil {
			return ErrEvidenceWriteFailed{Err: err}
		}
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(json.RawMessage(document)); err != nil {
		return ErrEvidenceWriteFailed{Err: err}
	}
	return nil
}

// newVerifyRequest checks the arguments of the verify-attestation command and
// reads the evidence file into the request.
func newVerifyRequest(vmID string, opts verifyAttestationOptions) (*platformv1.VerifyVMAttestationRequest, error) {
	if vmID == "" {
		return nil, ErrInvalidVMConfig{Field: "id", Reason: "VM ID is required"}
	}
	if opts.nonce == "" {
		return nil, ErrAttestationNonceRequired{}
	}
	nonce, err := parseNonce(opts.nonce)
	if err != nil {
		return nil, err
	}
	if opts.evidence == "" {
		return nil, ErrInvalidAttestationFlag{Flag: "evidence", Reason: "a file is required"}
	}

	document, err := os.ReadFile(opts.evidence)
	if err != nil {
		return nil, ErrInvalidEvidence{Path: opts.evidence, Err: err}
	}
	evidence := &platformv1.AttestVMResponse{}
	// Unmarshal refuses a field this build does not know.
	if err := protojson.Unmarshal(document, evidence); err != nil {
		return nil, ErrInvalidEvidence{Path: opts.evidence, Err: err}
	}

	req := &platformv1.VerifyVMAttestationRequest{}
	if err := copyEvidence(req, evidence); err != nil {
		return nil, ErrInvalidEvidence{Path: opts.evidence, Err: err}
	}
	// Set last: the machine and the nonce are the operator's, never the file's.
	req.VmId, req.Nonce = vmID, nonce
	return req, nil
}

// evidenceRequestFields names the request field of each evidence field that
// is sent under another name.
var evidenceRequestFields = map[protoreflect.Name]protoreflect.Name{
	"pcr_values": "expected_pcrs",
}

// evidenceFieldsNotSent are the evidence fields the request has no place for:
// the server checks against the attestation key of the machine itself.
var evidenceFieldsNotSent = map[protoreflect.Name]bool{
	"status":    true,
	"event_log": true,
	"ak_public": true,
}

// copyEvidence sets each field of evidence in the field of req that has its
// name and type, so a field added to both messages is sent with no change
// here. A field that is set and has no place in req is an error.
func copyEvidence(req, evidence proto.Message) error {
	dst := req.ProtoReflect()
	var err error
	evidence.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if evidenceFieldsNotSent[field.Name()] {
			return true
		}
		name, renamed := evidenceRequestFields[field.Name()]
		if !renamed {
			name = field.Name()
		}
		target := dst.Descriptor().Fields().ByName(name)
		if target == nil || !sameFieldType(target, field) {
			err = ErrEvidenceFieldNotSent{Field: string(field.Name())}
			return false
		}
		dst.Set(target, value)
		return true
	})
	return err
}

// sameFieldType reports whether a value of field b can be set in field a.
func sameFieldType(a, b protoreflect.FieldDescriptor) bool {
	return a.Kind() == b.Kind() && a.Cardinality() == b.Cardinality() && a.IsMap() == b.IsMap() &&
		a.Message() == b.Message() && a.Enum() == b.Enum()
}

// verifyAttestation sends req, prints the server's verdict and returns an
// error unless the evidence is verified.
func verifyAttestation(ctx context.Context, client *computesvc.Client, printer *cli.Printer, format cli.OutputFormat, req *platformv1.VerifyVMAttestationRequest) error {
	vmID := req.GetVmId()
	verdict, err := client.VerifyVMAttestation(ctx, req)
	if err != nil {
		return ErrVMOperationFailed{Operation: operationVerifyAttestation, ID: vmID, Err: err}
	}
	verified, reason := attestationVerdict(verdict)

	switch format {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		document, err := verdictJSON.Marshal(verdict)
		if err != nil {
			return ErrVMOperationFailed{Operation: operationVerifyAttestation, ID: vmID, Err: err}
		}
		var view map[string]any
		if err := json.Unmarshal(document, &view); err != nil {
			return ErrVMOperationFailed{Operation: operationVerifyAttestation, ID: vmID, Err: err}
		}
		if err := printer.Print(view); err != nil {
			return err
		}

	case cli.OutputFormatTable:
		if verified {
			printer.PrintSuccess("VM attestation verified: " + vmID)
		} else {
			printer.PrintError("VM attestation not verified: " + reason)
		}

	default:
		return cli.ErrInvalidOutputFormat{Format: string(format)}
	}

	if !verified {
		return &cli.RenderedError{Err: ErrAttestationNotVerified{ID: vmID, Reason: reason}}
	}
	return nil
}

// attestationVerdict reports whether the server verified the evidence, and
// why not. A reply whose status is a failure verifies nothing.
func attestationVerdict(verdict *platformv1.VerifyVMAttestationResponse) (bool, string) {
	status := verdict.GetStatus()
	if status != nil && !status.GetSuccess() {
		return false, cli.RefusalReason(status.GetMessage())
	}
	if !verdict.GetVerified() {
		return false, cli.RefusalReason(verdict.GetMessage())
	}
	return true, ""
}

// parseNonce decodes the value of --nonce, which must not be empty.
func parseNonce(value string) ([]byte, error) {
	nonce, err := hex.DecodeString(value)
	if err != nil {
		return nil, ErrInvalidAttestationFlag{Flag: "nonce", Reason: "not hex-encoded"}
	}
	if len(nonce) == 0 {
		return nil, ErrInvalidAttestationFlag{Flag: "nonce", Reason: "the nonce is empty"}
	}
	return nonce, nil
}

// parsePCRIndices parses the comma-separated value of --pcrs. An empty value
// leaves the choice to the server.
func parsePCRIndices(list string) ([]uint32, error) {
	if list == "" {
		return nil, nil
	}
	parts := strings.Split(list, ",")
	indices := make([]uint32, 0, len(parts))
	for _, part := range parts {
		index, err := strconv.ParseUint(strings.TrimSpace(part), 10, 32)
		if err != nil || index > maxPCRIndex {
			return nil, ErrInvalidAttestationFlag{Flag: "pcrs", Reason: fmt.Sprintf("%q is not a PCR index from 0 to %d", part, maxPCRIndex)}
		}
		indices = append(indices, uint32(index))
	}
	return indices, nil
}
