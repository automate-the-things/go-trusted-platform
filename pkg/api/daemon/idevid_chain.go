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
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"

	tpmgo "github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/internal/certpath"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SetPlatformDir sets the platform directory, where the issuers of the
// device's IDevID certificate are kept. Without it, an install that brings
// issuers is refused.
func (s *IDevIDGRPCService) SetPlatformDir(dir string) {
	s.platformDir = dir
}

// parseIDevIDIssuers reads the certificates that follow the device
// certificate in an install request. Blocks of other types are skipped. A
// damaged certificate block, which pem.Decode passes over in silence, is
// refused: the chain would be kept without it.
func parseIDevIDIssuers(rest []byte) ([]*x509.Certificate, error) {
	begun := bytes.Count(rest, []byte("-----BEGIN CERTIFICATE-----"))
	var issuers []*x509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(issuers) != begun {
				return nil, status.Error(codes.InvalidArgument, "an issuer certificate in the request is damaged")
			}
			return issuers, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid issuer certificate: "+err.Error())
		}
		issuers = append(issuers, cert)
	}
}

// stageIDevIDChain checks the issuers against the device certificate and
// stages them for keeping. Nothing is installed yet when it refuses.
func (s *IDevIDGRPCService) stageIDevIDChain(device *x509.Certificate, issuers []*x509.Certificate) (*app.StagedIDevIDChain, error) {
	staged, err := app.StageIDevIDChain(s.platformDir, device, issuers)
	if err == nil {
		return staged, nil
	}
	s.logger.Error(err, "Failed to keep the IDevID certificate chain")
	var foreign app.ErrForeignChainCertificate
	var noDir app.ErrIDevIDChainDirMissing
	switch {
	case errors.As(err, &foreign):
		return nil, status.Error(codes.InvalidArgument, foreign.Error())
	case errors.As(err, &noDir):
		return nil, status.Error(codes.FailedPrecondition, noDir.Error())
	default:
		return nil, status.Error(codes.Internal, err.Error())
	}
}

// idevidProvisionError is an install the TPM refused. It keeps the TPM's error
// for each transport to map as it does for its other TPM operations.
type idevidProvisionError struct {
	cause error
}

// Error implements the error interface.
func (e *idevidProvisionError) Error() string { return e.cause.Error() }

// Unwrap returns the TPM's error.
func (e *idevidProvisionError) Unwrap() error { return e.cause }

// idevidInstaller returns svc, or, for a listener that was given no IDevID
// service, one without a platform directory: it installs a certificate that
// comes alone and refuses one that brings issuers.
func idevidInstaller(svc *IDevIDGRPCService) *IDevIDGRPCService {
	if svc != nil {
		return svc
	}
	return NewIDevIDGRPCService(logging.DefaultLogger())
}

// installIDevIDChain stores cert in tpm and keeps the issuers in rest, the
// part of the request behind it. It is the one install path of all transports.
// The caller holds the TPM command lock. The error is an *idevidProvisionError
// when the TPM refused, else a gRPC status.
func (s *IDevIDGRPCService) installIDevIDChain(tpm xkmssdk.TrustedPlatformModule, cert *x509.Certificate, rest []byte) error {
	issuers, err := parseIDevIDIssuers(rest)
	if err != nil {
		return err
	}
	keptChain, err := s.stageIDevIDChain(cert, issuers)
	if err != nil {
		return err
	}
	defer keptChain.Discard()

	if err := tpm.ProvisionIDevIDCert(cert); err != nil {
		return &idevidProvisionError{cause: err}
	}
	if err := keptChain.Commit(); err != nil {
		s.logger.Error(err, "IDevID certificate installed without its issuers")
		return status.Error(codes.Internal, "IDevID certificate installed, but its issuers are not kept: "+err.Error())
	}
	return nil
}

// SetPlatformAnchor sets the anchors a device's IDevID chain is checked
// against. Without them no chain is valid.
func (s *IDevIDGRPCService) SetPlatformAnchor(anchor *trust.Anchor) {
	s.anchor = anchor
}

// GetIDevIDChain returns the certificates from the installed IDevID
// certificate to its root and the verdict on them.
func (s *IDevIDGRPCService) GetIDevIDChain(ctx context.Context, _ *platformv1.GetIDevIDChainRequest) (*platformv1.GetIDevIDChainResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, err := s.lockTPM(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	device, err := s.tpm2Service.IDevIDCertificate()
	if err != nil {
		s.logger.Error(err, "Failed to get IDevID certificate")
		if idevidCertificateAbsent(err) {
			return nil, status.Error(codes.NotFound, "IDevID certificate not found")
		}
		return nil, status.Error(codes.Internal, "the IDevID certificate cannot be read: "+err.Error())
	}
	chain, err := s.knownIDevIDChain(device)
	if err != nil {
		s.logger.Error(err, "Failed to read the kept IDevID certificate chain")
		return nil, status.Error(codes.Internal, "the kept IDevID certificate chain cannot be read: "+err.Error())
	}
	verdict, err := s.checkIDevIDChain(ctx, chain)
	var noAnchors *platformAnchorsUnreadableError
	if errors.As(err, &noAnchors) {
		s.logger.Error(err, "Failed to read the platform anchors")
		return nil, status.Error(codes.Unavailable, "the IDevID certificate chain is not checked: "+err.Error())
	}
	if err != nil {
		s.logger.Error(err, "Failed to check the IDevID certificate chain")
		return nil, status.Error(codes.Internal, "the IDevID certificate chain cannot be checked: "+err.Error())
	}

	resp := &platformv1.GetIDevIDChainResponse{Verdict: verdict}
	for _, cert := range chain {
		resp.Certificates = append(resp.Certificates, s.certToProto(cert))
	}
	return resp, nil
}

// knownIDevIDChain returns the installed device certificate and the kept
// certificates that follow it, each the issuer of the one before. Kept
// certificates of another device certificate are not used, and neither are
// those behind a gap.
func (s *IDevIDGRPCService) knownIDevIDChain(device *x509.Certificate) ([]*x509.Certificate, error) {
	chain := []*x509.Certificate{device}
	if s.platformDir == "" {
		return chain, nil
	}
	raw, err := os.ReadFile(app.IDevIDChainPath(s.platformDir))
	if errors.Is(err, fs.ErrNotExist) {
		return chain, nil
	}
	if err != nil {
		return nil, err
	}
	kept, err := parseIDevIDIssuers(raw)
	if err != nil {
		return nil, errors.New(status.Convert(err).Message())
	}
	if len(kept) == 0 || !kept[0].Equal(device) {
		return chain, nil
	}
	for _, issuer := range kept[1:] {
		if !bytes.Equal(chain[len(chain)-1].RawIssuer, issuer.RawSubject) {
			break
		}
		chain = append(chain, issuer)
	}
	return chain, nil
}

// checkIDevIDChain gives the verdict on a chain, leaf first. The check of the
// certificates is go-xkms's, with the platform's anchors as the only roots.
// It runs from the root down, one certificate more each time, so the
// certificate it fails at is the one that was added.
func (s *IDevIDGRPCService) checkIDevIDChain(ctx context.Context, chain []*x509.Certificate) (*platformv1.IDevIDChainVerdict, error) {
	top := chain[len(chain)-1]
	if !certpath.SelfSigned(top) {
		return &platformv1.IDevIDChainVerdict{
			Status:      platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INCOMPLETE,
			Position:    uint32(len(chain)) + 1, // #nosec G115 -- the length of a certificate chain
			Certificate: top.Issuer.String(),
			Reason:      "the certificate is missing: the issuer of " + top.Subject.String() + " is not known",
		}, nil
	}

	anchors, anchorErr := s.platformAnchors(ctx)
	if anchorErr != nil && !noAnchorYet(anchorErr) {
		return nil, &platformAnchorsUnreadableError{cause: anchorErr}
	}
	verifier := service.NewAttestationService(anchors, nil)
	pems := make([][]byte, len(chain))
	for i, cert := range chain {
		pems[i] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	for i := len(chain) - 1; i >= 0; i-- {
		result, err := verifier.VerifyChain(ctx, &service.VerifyAttestationChainRequest{ChainPEM: pems[i:]})
		if err != nil {
			return nil, err
		}
		if result.Valid {
			continue
		}
		reason := result.Reason
		if anchorErr != nil {
			reason += ": no platform anchor yet: " + anchorErr.Error()
		}
		return &platformv1.IDevIDChainVerdict{
			Status:      platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INVALID,
			Position:    uint32(i) + 1, // #nosec G115 -- an index in a certificate chain
			Certificate: chain[i].Subject.String(),
			Reason:      reason,
		}, nil
	}
	return &platformv1.IDevIDChainVerdict{Status: platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_VALID}, nil
}

// platformAnchorsUnreadableError says that the source of the platform's
// anchors failed, so that nothing is known about the chain.
type platformAnchorsUnreadableError struct {
	cause error
}

// Error implements the error interface.
func (e *platformAnchorsUnreadableError) Error() string {
	return "the platform anchors cannot be read: " + e.cause.Error()
}

// Unwrap returns the failure of the source.
func (e *platformAnchorsUnreadableError) Unwrap() error { return e.cause }

// noAnchorYet reports whether err of platformAnchors says that the node has no
// anchor so far: none is set, or the node has no identity to take one from.
// Any other error is a source that failed.
func noAnchorYet(err error) bool {
	var noIdentity app.ErrPlatformAnchorNoIdentity
	var empty trust.ErrAnchorEmpty
	if errors.As(err, &noIdentity) || errors.As(err, &empty) {
		return true
	}
	var unavailable *trust.ErrAnchorUnavailable
	return errors.As(err, &unavailable) && unavailable.Cause == nil
}

// The TPM library's two answers for a device without an IDevID certificate, by
// their texts: the SDK does not export the error values.
const (
	// idevidCertificateNotFoundText is the answer when the certificate store
	// holds no IDevID certificate.
	idevidCertificateNotFoundText = "tpm: IDevID certificate not found"
	// idevidNotConfiguredText is the answer when the TPM was set up without an
	// IDevID.
	idevidNotConfiguredText = "tpm: IDevID not configured"
)

// idevidCertificateAbsent reports whether err of the TPM's IDevIDCertificate
// says that the device holds none: the TPM was set up without an IDevID, the
// certificate store has no such entry, or the TPM has nothing at the
// certificate's handle. Any other error is a failed read, also when its text
// says that something else was not found or not configured.
func idevidCertificateAbsent(err error) bool {
	if errors.Is(err, xkmssdk.ErrTPMStoreCertNotFound) || errors.Is(err, tpmgo.TPMRCHandle) {
		return true
	}
	for ; err != nil; err = errors.Unwrap(err) {
		switch err.Error() {
		case idevidCertificateNotFoundText, idevidNotConfiguredText:
			return true
		}
	}
	return false
}

// platformAnchors returns the platform's anchors for device identities.
func (s *IDevIDGRPCService) platformAnchors(ctx context.Context) ([]*x509.Certificate, error) {
	if s.anchor == nil {
		return nil, &trust.ErrAnchorUnavailable{}
	}
	return s.anchor.Certificates(ctx)
}
