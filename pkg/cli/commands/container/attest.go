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
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// attestOptions holds the options for the attest command
type attestOptions struct {
	nonce string
	pcrs  string
}

// newAttestCommand creates the container attest subcommand
func newAttestCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := &attestOptions{}

	cmd := &cobra.Command{
		Use:   "attest <container-id>",
		Short: "Attest container integrity",
		Long: `Attest the integrity of a container using TPM measurements.

This command asks the server to attest the specified container and prints
the TPM quote, its signature and the PCR values the server answers, with the
container's image and configuration digest. The PCR 14 chain measurements
represent both digests. Binary values are hex-encoded.

The command fails when the server refuses, answers no signed quote, or does
not verify the evidence.

The attestation can be used to verify that the container is running
the expected image and configuration.

Examples:
  # Attest a container
  platformctl container attest myapp

  # Attest with custom nonce (hex-encoded)
  platformctl container attest myapp --nonce abc123def456

  # Attest with JSON output
  platformctl container attest myapp --output json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := getFlags()
			return runAttest(flags, args[0], opts)
		},
	}

	cmd.Flags().StringVar(&opts.nonce, "nonce", "", "hex-encoded nonce for anti-replay (generated if not provided)")
	cmd.Flags().StringVar(&opts.pcrs, "pcrs", "", "comma-separated list of PCR indices to include (optional)")

	return cmd
}

// runAttest executes the container attest command
func runAttest(flags *cli.CommonFlags, containerID string, opts *attestOptions) error {
	if containerID == "" {
		return ErrInvalidContainerConfig{Field: "id", Reason: "container ID is required"}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	// First get the container to verify it exists
	grpcClient := base.Client().Compute()
	if grpcClient == nil {
		return ErrContainerClientNotInitialized{}
	}

	sdkClient := computesvc.NewClientFromGRPC(grpcClient)

	// Verify container exists
	ctx := base.Context()
	container, err := sdkClient.GetContainerDomain(ctx, containerID)
	if err != nil {
		return ErrContainerNotFound{ID: containerID}
	}

	// Parse nonce
	var nonce []byte
	if opts.nonce != "" {
		nonce, err = hex.DecodeString(opts.nonce)
		if err != nil {
			return ErrInvalidContainerConfig{Field: "nonce", Reason: "invalid hex encoding"}
		}
	} else {
		// Generate random nonce
		nonce = make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return ErrAttestationFailed{ID: containerID, Err: &WrappedError{Msg: "failed to generate nonce", Err: err}}
		}
	}

	// Parse PCR indices
	pcrIndices, err := parsePCRIndices(opts.pcrs)
	if err != nil {
		return err
	}

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML, cli.OutputFormatTable:
	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}

	resp, err := sdkClient.AttestContainer(ctx, containerID, nonce, pcrIndices, platformv1.PCRBank_PCR_BANK_SHA256)
	if err != nil {
		return ErrAttestationFailed{ID: containerID, Err: err}
	}
	report := computesvc.ContainerAttestationFromProto(resp)
	if len(report.Quote) == 0 || len(report.Signature) == 0 {
		return ErrAttestationFailed{ID: containerID, Err: ErrAttestationRefused{Reason: "the server answered no signed quote"}}
	}

	// Build attestation result
	result := newContainerAttestationResult(container, report)
	result.ContainerID = containerID
	result.Nonce = hex.EncodeToString(nonce)
	result.PCRIndices = pcrIndices

	refused := !report.Verified || (report.Status != nil && !report.Status.Success)

	printer := base.Printer()
	if flags.OutputFormat == cli.OutputFormatTable {
		if !refused {
			printer.PrintSuccess(fmt.Sprintf("Container attestation collected: %s", containerID))
			fmt.Println()
		}
		printContainerAttestation(printer, result)
	} else if err := printer.Print(result); err != nil {
		return err
	}

	if refused {
		return ErrAttestationFailed{ID: containerID, Err: ErrAttestationRefused{Reason: "the server did not verify the evidence"}}
	}
	return nil
}

// containerAttestationResult holds the attestation result for display. The
// quote, the signature, the register values and the attestation key are
// hex-encoded.
type containerAttestationResult struct {
	ContainerID   string              `json:"container_id" yaml:"container_id"`
	ContainerName string              `json:"container_name" yaml:"container_name"`
	ImageID       string              `json:"image_id" yaml:"image_id"`
	ImageDigest   string              `json:"image_digest,omitempty" yaml:"image_digest,omitempty"`
	ConfigDigest  string              `json:"config_digest,omitempty" yaml:"config_digest,omitempty"`
	State         string              `json:"state" yaml:"state"`
	Nonce         string              `json:"nonce" yaml:"nonce"`
	PCRIndices    []uint32            `json:"pcr_indices,omitempty" yaml:"pcr_indices,omitempty"`
	Quote         string              `json:"quote" yaml:"quote"`
	Signature     string              `json:"signature" yaml:"signature"`
	PCRValues     []containerPCRValue `json:"pcr_values,omitempty" yaml:"pcr_values,omitempty"`
	AKPublic      string              `json:"ak_public,omitempty" yaml:"ak_public,omitempty"`
	Verified      bool                `json:"verified" yaml:"verified"`
	Timestamp     time.Time           `json:"timestamp" yaml:"timestamp"`
}

// containerPCRValue is one register value of an attestation
type containerPCRValue struct {
	Index uint32 `json:"index" yaml:"index"`
	Bank  string `json:"bank,omitempty" yaml:"bank,omitempty"`
	Value string `json:"value" yaml:"value"`
}

// newContainerAttestationResult joins the container's record with the evidence
// the server answered. The register values are in the order of their index.
func newContainerAttestationResult(container *computesvc.Container, report *computesvc.ContainerAttestation) *containerAttestationResult {
	result := &containerAttestationResult{
		ImageDigest:  string(report.ImageDigest),
		ConfigDigest: string(report.ConfigDigest),
		State:        formatContainerState(container.State),
		Quote:        hex.EncodeToString(report.Quote),
		Signature:    hex.EncodeToString(report.Signature),
		AKPublic:     hex.EncodeToString(report.AKPublic),
		Verified:     report.Verified,
		Timestamp:    report.Timestamp,
	}
	if container.Config != nil {
		result.ContainerName = container.Config.Name
		result.ImageID = container.Config.Image
		if result.ImageDigest == "" {
			result.ImageDigest = container.Config.ImageHash
		}
	}
	for _, pcr := range report.PCRValues {
		if pcr == nil {
			continue
		}
		result.PCRValues = append(result.PCRValues, containerPCRValue{
			Index: pcr.Index,
			Bank:  pcr.Bank,
			Value: hex.EncodeToString(pcr.Value),
		})
	}
	sort.Slice(result.PCRValues, func(i, j int) bool {
		return result.PCRValues[i].Index < result.PCRValues[j].Index
	})
	return result
}

// printContainerAttestation prints an attestation as key-value lines
func printContainerAttestation(printer *cli.Printer, result *containerAttestationResult) {
	printer.PrintKeyValue("Container ID", result.ContainerID)
	printer.PrintKeyValue("Name", result.ContainerName)
	printer.PrintKeyValue("Image", result.ImageID)
	if result.ImageDigest != "" {
		printer.PrintKeyValue("Image Digest", result.ImageDigest)
	}
	if result.ConfigDigest != "" {
		printer.PrintKeyValue("Config Digest", result.ConfigDigest)
	}
	printer.PrintKeyValue("State", result.State)
	printer.PrintKeyValue("Nonce", result.Nonce)
	if len(result.PCRIndices) > 0 {
		printer.PrintKeyValue("PCR Indices", formatPCRIndices(result.PCRIndices))
	}
	printer.PrintKeyValue("Verified", formatBool(result.Verified))
	printer.PrintKeyValue("Timestamp", formatTimestamp(result.Timestamp))
	printer.PrintKeyValue("Quote", result.Quote)
	printer.PrintKeyValue("Signature", result.Signature)
	if result.AKPublic != "" {
		printer.PrintKeyValue("Attestation Key", result.AKPublic)
	}
	for _, pcr := range result.PCRValues {
		printer.PrintKeyValue(fmt.Sprintf("PCR %d", pcr.Index), pcr.Value)
	}
}

// parsePCRIndices parses a comma-separated list of PCR indices
func parsePCRIndices(spec string) ([]uint32, error) {
	if spec == "" {
		return nil, nil
	}

	parts := strings.Split(spec, ",")
	indices := make([]uint32, 0, len(parts))

	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}

		val, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, ErrInvalidContainerConfig{Field: "pcrs", Reason: fmt.Sprintf("invalid PCR index: %s", p)}
		}

		if val > 23 {
			return nil, ErrInvalidContainerConfig{Field: "pcrs", Reason: fmt.Sprintf("PCR index out of range (0-23): %d", val)}
		}

		indices = append(indices, uint32(val))
	}

	return indices, nil
}

// formatPCRIndices formats PCR indices for display
func formatPCRIndices(indices []uint32) string {
	if len(indices) == 0 {
		return "none"
	}

	strs := make([]string, len(indices))
	for i, idx := range indices {
		strs[i] = strconv.FormatUint(uint64(idx), 10)
	}
	return strings.Join(strs, ", ")
}
