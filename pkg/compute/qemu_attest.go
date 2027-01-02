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
	"errors"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/vm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// Compile-time proof that QEMUOrchestrator provides the VM attestation
// capability.
var _ VMAttester = (*QEMUOrchestrator)(nil)

// attestNonceSize is the size in bytes of platform-generated attestation
// nonces when the caller does not supply one.
const attestNonceSize = 32

// defaultAttestPCRs is the default PCR selection for VM quotes: the
// firmware/boot PCRs 0-7.
var defaultAttestPCRs = []int{0, 1, 2, 3, 4, 5, 6, 7}

// defaultVTPMDevice opens a go-xkms TPM connection to the instance's swtpm
// socket (cached by the orchestrator's TPM provider) and wraps it in the VM
// attestor device adapter. Closing the device releases the cached
// connection.
func (o *QEMUOrchestrator) defaultVTPMDevice(socketPath string) (vm.VTPMDevice, error) {
	tpm, err := o.tpmProvider.GetTPM(socketPath)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrVTPMNotAvailable, Cause: err}
	}
	device, err := vtpm.NewVMAttestorDevice(tpm, func() error {
		return o.tpmProvider.CloseTPM(socketPath)
	})
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrVTPMNotAvailable, Cause: err}
	}
	return device, nil
}

// attestSession is one attestation request: what was read of the machine, the
// device bound to its emulator, and the hold on its bundle.
type attestSession struct {
	name       string
	socketPath string
	device     vm.VTPMDevice
	release    func()
}

// callerOwnsMachine reports whether the tenant ctx is bound to created the
// machine. A machine without a recorded tenant has no owner to prove. Without
// a generator nobody can name the caller, so only a machine that records
// neither a tenant nor a bundle is open.
func (o *QEMUOrchestrator) callerOwnsMachine(ctx context.Context, qemuInst *qemuInstance) bool {
	binding := qemuInst.binding
	if o.vtpmGenerator == nil {
		return binding == vtpm.BundleBinding{}
	}
	if binding.TenantID == "" {
		return false
	}
	caller, err := o.vtpmGenerator.CallerTenant(ctx)
	return err == nil && caller == binding.TenantID
}

// holdBundle keeps the bundle the machine was created with in place until the
// returned function is called. It returns ErrVTPMBundleChanged when that
// bundle is gone or replaced, and ErrVTPMBundleUnreadable when it cannot be
// read.
func (o *QEMUOrchestrator) holdBundle(ctx context.Context, binding vtpm.BundleBinding) (func(), error) {
	if o.vtpmGenerator == nil {
		return nil, &SentinelCauseError{
			Sentinel: ErrVTPMBundleUnreadable,
			Cause:    &MessageError{Msg: "no vTPM generator is configured"},
		}
	}
	release, err := o.vtpmGenerator.HoldBinding(ctx, binding)
	if err == nil {
		return release, nil
	}
	var notFound vtpm.ErrVTPMNotFound
	var replaced vtpm.ErrBundleReplaced
	switch {
	case errors.As(err, &notFound), errors.As(err, &replaced):
		return nil, &SentinelCauseError{Sentinel: ErrVTPMBundleChanged, Cause: err}
	case ctx.Err() != nil:
		return nil, err
	}
	return nil, &SentinelCauseError{Sentinel: ErrVTPMBundleUnreadable, Cause: err}
}

// openAttestSession validates the instance and opens a vTPM attestor device on
// its emulator. The caller closes the device and then calls release. The
// machine is read once, under its lock, and its bundle is held until release.
// Another tenant's machine, and a machine whose bundle is gone or replaced,
// are answered like one that does not exist: the tenant, which never changes, is
// compared before the lock is taken and before the TPM or the state is looked at.
func (o *QEMUOrchestrator) openAttestSession(ctx context.Context, instanceID string) (*attestSession, error) {
	if instanceID == "" {
		return nil, ErrInvalidInstanceID
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()

	if !exists || !o.callerOwnsMachine(ctx, qemuInst) {
		return nil, ErrInstanceNotFound
	}

	qemuInst.mu.Lock()
	session := &attestSession{
		name:       qemuInst.instance.Name,
		socketPath: qemuInst.instance.Metadata["tpm_socket"],
		release:    func() {},
	}
	binding := qemuInst.binding
	state, err := o.lifecycle.GetState(instanceID)
	qemuInst.mu.Unlock()

	if session.socketPath == "" {
		return nil, &SentinelCauseError{
			Sentinel: ErrVTPMNotAvailable,
			Cause:    &MessageError{Msg: "instance has no vTPM socket (TPM disabled at creation)"},
		}
	}
	if err != nil {
		return nil, err
	}

	if binding.BundleID != "" {
		session.release, err = o.holdBundle(ctx, binding)
		if errors.Is(err, ErrVTPMBundleChanged) {
			o.logger.Warnf("Attestation of VM instance %s refused: %v", instanceID, err)
			return nil, ErrInstanceNotFound
		}
		if err != nil {
			return nil, err
		}
	}

	// The per-instance swtpm daemon only runs while the VM runs.
	if state != StateRunning {
		session.release()
		return nil, &SentinelCauseError{
			Sentinel: ErrInstanceNotRunning,
			Cause:    &MessageError{Msg: "vTPM attestation requires a running VM (swtpm runs with the VM)"},
		}
	}

	session.device, err = o.vtpmDeviceFor(session.socketPath)
	if err != nil {
		session.release()
		return nil, err
	}
	return session, nil
}

// AttestVM generates a TPM quote from the instance's vTPM. A nil nonce is
// replaced with a platform-generated random nonce and an empty PCR selection
// defaults to PCRs 0-7 (SHA-256 bank).
func (o *QEMUOrchestrator) AttestVM(ctx context.Context, instanceID string, nonce []byte, pcrIndices []int) (*VMAttestationReport, error) {
	session, err := o.openAttestSession(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	defer session.release() // after the attestor has closed the device
	device := session.device

	if len(nonce) == 0 {
		nonce = make([]byte, attestNonceSize)
		if _, err := rand.Read(nonce); err != nil {
			if closeErr := device.Close(); closeErr != nil {
				o.logger.Warnf("Failed to close vTPM device: %v", closeErr)
			}
			return nil, &WrappedError{Msg: "failed to generate attestation nonce", Err: err}
		}
	}

	if len(pcrIndices) == 0 {
		pcrIndices = append([]int(nil), defaultAttestPCRs...)
	}

	// The attestor takes ownership of the device and closes it.
	attestor := vm.NewVMAttestor(
		vm.WithVTPMDevice(device),
		vm.WithAttestorLogger(o.logger.Slog()),
	)
	defer func() {
		if err := attestor.Close(); err != nil {
			o.logger.Warnf("Failed to close VM attestor: %v", err)
		}
	}()

	if err := attestor.Initialize(ctx, &vm.AttestorConfig{
		VTPMDevicePath:       session.socketPath,
		DefaultHashAlgorithm: vm.HashAlgorithmSHA256,
		DefaultPCRIndices:    defaultAttestPCRs,
	}); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrVTPMNotAvailable, Cause: err}
	}

	quote, err := attestor.GenerateQuote(ctx, &vm.QuoteRequest{
		Nonce:         nonce,
		PCRIndices:    pcrIndices,
		HashAlgorithm: vm.HashAlgorithmSHA256,
	})
	if err != nil {
		return nil, err
	}

	pcrValues := make(map[int][]byte, len(quote.PCRs))
	for _, pcr := range quote.PCRs {
		pcrValues[pcr.Index] = pcr.Value
	}

	report := &VMAttestationReport{
		VMID:               instanceID,
		VMName:             session.name,
		Timestamp:          quote.Timestamp,
		Verified:           false,
		Nonce:              nonce,
		PCRValues:          pcrValues,
		Quote:              quote.QuoteData,
		Signature:          quote.Signature,
		SignatureAlgorithm: quote.SignatureAlgorithm,
		AKPublicKey:        quote.AIKPublicKey,
	}

	o.logger.Infof("Generated vTPM quote for VM instance %s (%d PCRs)", instanceID, len(pcrValues))

	return report, nil
}

// VerifyVMAttestation verifies quote evidence against the instance's live
// vTPM attestation key: the AK signature over the quote, the embedded
// anti-replay nonce, and — when expected PCR values are supplied — the
// quote's PCR digest computed from the expected values.
func (o *QEMUOrchestrator) VerifyVMAttestation(ctx context.Context, instanceID string, evidence *VMAttestationEvidence) (*VMVerificationResult, error) {
	if evidence == nil {
		return nil, &SentinelCauseError{
			Sentinel: ErrInvalidAttestationEvidence,
			Cause:    &MessageError{Msg: "evidence is required"},
		}
	}
	if len(evidence.Quote) == 0 {
		return nil, &SentinelCauseError{
			Sentinel: ErrInvalidAttestationEvidence,
			Cause:    &MessageError{Msg: "quote is required"},
		}
	}
	if len(evidence.Signature) == 0 {
		return nil, &SentinelCauseError{
			Sentinel: ErrInvalidAttestationEvidence,
			Cause:    &MessageError{Msg: "signature is required"},
		}
	}
	if len(evidence.Nonce) == 0 {
		return nil, &SentinelCauseError{
			Sentinel: ErrInvalidAttestationEvidence,
			Cause:    &MessageError{Msg: "nonce is required"},
		}
	}

	session, err := o.openAttestSession(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	defer session.release() // after the device is closed
	device := session.device
	defer func() {
		if err := device.Close(); err != nil {
			o.logger.Warnf("Failed to close vTPM device: %v", err)
		}
	}()

	akPublicKey, err := device.GetAIKPublicKey(ctx)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrVTPMNotAvailable, Cause: err}
	}

	result := &VMVerificationResult{}
	var failures []string

	err = vm.VerifyQuoteSignatureWithAlgorithm(akPublicKey, evidence.Quote, evidence.Signature, evidence.SignatureAlgorithm)
	if err != nil {
		failures = append(failures, err.Error())
	} else {
		result.SignatureValid = true
	}

	if err := vm.VerifyQuoteNonce(evidence.Quote, evidence.Nonce); err != nil {
		failures = append(failures, err.Error())
	} else {
		result.NonceValid = true
	}

	if len(evidence.ExpectedPCRs) > 0 {
		if err := vm.VerifyQuotePCRDigest(evidence.Quote, evidence.ExpectedPCRs); err != nil {
			failures = append(failures, err.Error())
		} else {
			result.PCRsValid = true
		}

		// Read the live PCR values for the expected indices as
		// diagnostics for the verifier.
		result.ActualPCRs = make(map[int][]byte, len(evidence.ExpectedPCRs))
		for idx := range evidence.ExpectedPCRs {
			value, readErr := device.ReadPCR(ctx, idx, vm.HashAlgorithmSHA256)
			if readErr != nil {
				o.logger.Warnf("Failed to read live PCR %d for verification diagnostics: %v", idx, readErr)
				continue
			}
			result.ActualPCRs[idx] = value
		}
	} else {
		result.PCRsValid = true
	}

	result.Verified = result.SignatureValid && result.NonceValid && result.PCRsValid
	if result.Verified {
		result.Message = "attestation verified"
	} else {
		result.Message = strings.Join(failures, "; ")
	}

	o.logger.Infof("Verified vTPM attestation for VM instance %s (verified=%v)", instanceID, result.Verified)

	return result, nil
}
