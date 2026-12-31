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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	tpmgo "github.com/google/go-tpm/tpm2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmlock"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// IDevIDGRPCService implements the IDevID gRPC service for device identity operations.
// It provides IDevID (Initial Device Identifier) and IAK (Initial Attestation Key)
// management per TCG (Trusted Computing Group) specifications.
type IDevIDGRPCService struct {
	platformv1.UnimplementedIDevIDServiceServer

	logger      *logging.Logger
	tpm2Service xkmssdk.TrustedPlatformModule
	// ca issues LDevID (802.1AR) certificates from the platform CA.
	ca quicbaasca.CACertificateAuthority
	// caSource, when set, answers the CA per call (the shared CAHolder), so
	// a CA InitCA brings up issues LDevIDs without a restart.
	caSource func() quicbaasca.CACertificateAuthority
	// platformDir is where the issuers of the IDevID certificate are kept.
	platformDir string
	// anchor holds the roots an IDevID chain is checked against.
	anchor *trust.Anchor
}

// NewIDevIDGRPCService creates a new IDevID gRPC service instance.
func NewIDevIDGRPCService(logger *logging.Logger) *IDevIDGRPCService {
	return &IDevIDGRPCService{
		logger: logger,
	}
}

// SetTPM2Service sets the TPM2 service for device identity operations.
func (s *IDevIDGRPCService) SetTPM2Service(svc xkmssdk.TrustedPlatformModule) {
	s.tpm2Service = svc
}

// lockTPM takes the device's process-wide TPM command lock, the
// tpmlock.Lock the TPM gRPC service, the MCP TPM tools and the QUIC TPM
// handler share, so identity commands never interleave with theirs on the
// one TPM command transport. A caller whose ctx ends before or while it
// waits gets Canceled or DeadlineExceeded and never reaches the TPM. The
// caller has checked that tpm2Service is set; the release must be called
// exactly once.
func (s *IDevIDGRPCService) lockTPM(ctx context.Context) (func(), error) {
	unlock, err := tpmlock.For(s.tpm2Service).Acquire(ctx)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	return unlock, nil
}

// =============================================================================
// IDevID Operations
// =============================================================================

// GenerateIDevID creates a new IDevID key in the TPM.
func (s *IDevIDGRPCService) GenerateIDevID(ctx context.Context, req *platformv1.GenerateIDevIDRequest) (*platformv1.GenerateIDevIDResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	// Get EK attributes for IAK creation (needed before IDevID)
	ekAttrs, err := s.tpm2Service.EKAttributes()
	if err != nil {
		s.logger.Error(err, "Failed to get EK attributes")
		return nil, s.mapTPM2Error(err, "get EK attributes")
	}

	// The TCG CSR of the IDevID embeds the EK certificate. Read it before any
	// key is created, so a TPM without one is refused unchanged.
	ekCert, err := s.tpm2Service.EKCertificate()
	if err != nil {
		s.logger.Error(err, "Failed to read EK certificate")
		return nil, s.mapTPM2Error(err, "read EK certificate")
	}

	// Create IAK first (required for IDevID creation)
	iakAttrs, err := s.tpm2Service.CreateIAK(ekAttrs, nil)
	if err != nil {
		s.logger.Error(err, "Failed to create IAK")
		return nil, s.mapTPM2Error(err, "create IAK")
	}

	// Create IDevID using IAK
	idevidAttrs, _, err := s.tpm2Service.CreateIDevID(iakAttrs, ekCert, nil)
	if err != nil {
		s.logger.Error(err, "Failed to create IDevID")
		return nil, s.mapTPM2Error(err, "create IDevID")
	}

	s.logger.Info("IDevID generated", "handle", idevidAttrs.TPMAttributes.Handle)

	return &platformv1.GenerateIDevIDResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IDevID generated successfully",
		},
	}, nil
}

// GetIDevIDInfo retrieves information about the IDevID key.
func (s *IDevIDGRPCService) GetIDevIDInfo(ctx context.Context, req *platformv1.GetIDevIDInfoRequest) (*platformv1.GetIDevIDInfoResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	attrs, err := s.tpm2Service.IDevIDAttributes()
	if err != nil {
		return nil, s.idevidReadError(err)
	}

	keyInfo := &platformv1.DeviceKeyInfo{
		Handle:    uint32(attrs.TPMAttributes.Handle),
		Algorithm: deviceKeyAlgorithm(devicePublicKeyAlgorithm(attrs)),
	}

	// Encode public key as PEM
	pubKeyPEM, err := encodePublicKeyPEM(attrs)
	if err == nil {
		keyInfo.PublicKeyPem = []byte(pubKeyPEM)
	}

	keyInfo.CreatedAt = timestamppb.Now()

	// Check if certificate exists
	cert, certErr := s.tpm2Service.IDevIDCertificate()
	if certErr == nil && cert != nil {
		keyInfo.HasCertificate = true
		keyInfo.CertificateInfo = s.certToProto(cert)
	}

	return &platformv1.GetIDevIDInfoResponse{
		KeyInfo: keyInfo,
	}, nil
}

// HasIDevID checks if an IDevID key exists in the TPM.
func (s *IDevIDGRPCService) HasIDevID(ctx context.Context, req *platformv1.HasIDevIDRequest) (*platformv1.HasIDevIDResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	if _, err := s.tpm2Service.IDevIDAttributes(); err != nil {
		readErr := s.idevidReadError(err)
		if status.Code(readErr) != codes.NotFound {
			return nil, readErr
		}
		return &platformv1.HasIDevIDResponse{Exists: false}, nil
	}

	return &platformv1.HasIDevIDResponse{Exists: true}, nil
}

// DeleteIDevID refuses with ErrDeviceIdentityKeyNotDeletable (FailedPrecondition)
// and changes nothing.
func (s *IDevIDGRPCService) DeleteIDevID(ctx context.Context, req *platformv1.DeleteIDevIDRequest) (*platformv1.DeleteIDevIDResponse, error) {
	// The persistent IDevID key is not evicted here, so refuse rather than
	// report a deletion; the certificate has DeleteIDevIDCertificate.
	return nil, ErrDeviceIdentityKeyNotDeletable{Key: "IDevID"}
}

// =============================================================================
// IAK Operations
// =============================================================================

// GenerateIAK creates a new IAK (Initial Attestation Key) in the TPM.
func (s *IDevIDGRPCService) GenerateIAK(ctx context.Context, req *platformv1.GenerateIAKRequest) (*platformv1.GenerateIAKResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	// An IAK the daemon already holds (the platform provisions one at
	// start-up) is not created twice: the caller is told it exists, the
	// same test HasIAK answers with.
	if _, heldErr := s.tpm2Service.IAKAttributes(); heldErr == nil {
		return nil, status.Error(codes.AlreadyExists, "IAK already exists")
	}

	// Get EK attributes for IAK creation
	ekAttrs, err := s.tpm2Service.EKAttributes()
	if err != nil {
		s.logger.Error(err, "Failed to get EK attributes")
		return nil, s.mapTPM2Error(err, "get EK attributes")
	}

	// Create IAK
	iakAttrs, err := s.tpm2Service.CreateIAK(ekAttrs, nil)
	if err != nil {
		s.logger.Error(err, "Failed to create IAK")
		return nil, s.mapTPM2Error(err, "create IAK")
	}

	s.logger.Info("IAK generated", "handle", iakAttrs.TPMAttributes.Handle)

	return &platformv1.GenerateIAKResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IAK generated successfully",
		},
	}, nil
}

// GetIAKInfo retrieves information about the IAK key.
func (s *IDevIDGRPCService) GetIAKInfo(ctx context.Context, req *platformv1.GetIAKInfoRequest) (*platformv1.GetIAKInfoResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	attrs, err := s.tpm2Service.IAKAttributes()
	if err != nil {
		return nil, status.Error(codes.NotFound, "IAK not found")
	}

	keyInfo := &platformv1.DeviceKeyInfo{
		Handle:    uint32(attrs.TPMAttributes.Handle),
		Algorithm: deviceKeyAlgorithm(devicePublicKeyAlgorithm(attrs)),
	}

	// Encode public key as PEM
	pubKeyPEM, err := encodePublicKeyPEM(attrs)
	if err == nil {
		keyInfo.PublicKeyPem = []byte(pubKeyPEM)
	}

	keyInfo.CreatedAt = timestamppb.Now()

	// Check if certificate exists
	cert, certErr := s.tpm2Service.IAKCertificate()
	if certErr == nil && cert != nil {
		keyInfo.HasCertificate = true
		keyInfo.CertificateInfo = s.certToProto(cert)
	}

	return &platformv1.GetIAKInfoResponse{
		KeyInfo: keyInfo,
	}, nil
}

// HasIAK checks if an IAK key exists in the TPM.
func (s *IDevIDGRPCService) HasIAK(ctx context.Context, req *platformv1.HasIAKRequest) (*platformv1.HasIAKResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	_, err := s.tpm2Service.IAKAttributes()
	exists := err == nil

	return &platformv1.HasIAKResponse{
		Exists: exists,
	}, nil
}

// DeleteIAK refuses with ErrDeviceIdentityKeyNotDeletable (FailedPrecondition)
// and changes nothing.
func (s *IDevIDGRPCService) DeleteIAK(ctx context.Context, req *platformv1.DeleteIAKRequest) (*platformv1.DeleteIAKResponse, error) {
	// The persistent IAK is not evicted here, so refuse rather than report a
	// deletion; the certificate has DeleteIAKCertificate.
	return nil, ErrDeviceIdentityKeyNotDeletable{Key: "IAK"}
}

// =============================================================================
// CSR Operations
// =============================================================================

// CreateIDevIDCSR creates a certificate signing request for the IDevID key.
func (s *IDevIDGRPCService) CreateIDevIDCSR(ctx context.Context, req *platformv1.CreateIDevIDCSRRequest) (*platformv1.CreateIDevIDCSRResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	// Get IDevID attributes
	idevidAttrs, err := s.tpm2Service.IDevIDAttributes()
	if err != nil {
		s.logger.Error(err, "Failed to get IDevID attributes")
		return nil, s.idevidReadError(err)
	}

	// Get IAK attributes for CSR creation
	iakAttrs, err := s.tpm2Service.IAKAttributes()
	if err != nil {
		s.logger.Error(err, "Failed to get IAK attributes")
		return nil, status.Error(codes.NotFound, "IAK not found")
	}

	// The TCG CSR carries the EK certificate; xkms rejects a nil one.
	ekCert, err := s.tpm2Service.EKCertificate()
	if err != nil {
		s.logger.Error(err, "Failed to read EK certificate")
		return nil, s.mapTPM2Error(err, "read EK certificate")
	}

	// Create TCG CSR using TPM2
	tcgCSR, err := s.tpm2Service.CreateTCG_CSR_IDEVID(ekCert, iakAttrs, idevidAttrs)
	if err != nil {
		s.logger.Error(err, "Failed to create TCG CSR")
		return nil, s.mapTPM2Error(err, "create IDevID CSR")
	}

	// Marshal CSR to bytes
	csrBytes, err := tcgCSR.Marshal()
	if err != nil {
		s.logger.Error(err, "Failed to marshal TCG CSR")
		return nil, status.Error(codes.Internal, "failed to marshal CSR")
	}

	s.logger.Info("IDevID CSR generated")

	return &platformv1.CreateIDevIDCSRResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IDevID CSR generated successfully",
		},
		CsrPem: csrBytes,
	}, nil
}

// CreateIAKCSR creates a certificate signing request for the IAK key.
func (s *IDevIDGRPCService) CreateIAKCSR(ctx context.Context, req *platformv1.CreateIAKCSRRequest) (*platformv1.CreateIAKCSRResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	// The TPM library's TCG CSR builder reads the IDevID configuration
	// unconditionally; refuse here rather than let it dereference nil.
	if cfg := s.tpm2Service.Config(); cfg == nil || cfg.IDevID == nil {
		return nil, status.Error(codes.FailedPrecondition, "IAK CSR requires an IDevID configuration")
	}

	// Get IAK attributes
	iakAttrs, err := s.tpm2Service.IAKAttributes()
	if err != nil {
		s.logger.Error(err, "Failed to get IAK attributes")
		return nil, status.Error(codes.NotFound, "IAK not found")
	}

	// The TCG CSR carries the EK certificate; xkms rejects a nil one.
	ekCert, err := s.tpm2Service.EKCertificate()
	if err != nil {
		s.logger.Error(err, "Failed to read EK certificate")
		return nil, s.mapTPM2Error(err, "read EK certificate")
	}

	// Create TCG CSR for IAK - use CreateTCG_CSR_IDEVID with iakAttrs for both params
	tcgCSR, err := s.tpm2Service.CreateTCG_CSR_IDEVID(ekCert, iakAttrs, iakAttrs)
	if err != nil {
		s.logger.Error(err, "Failed to create IAK CSR")
		return nil, s.mapTPM2Error(err, "create IAK CSR")
	}

	// Marshal CSR to bytes
	csrBytes, err := tcgCSR.Marshal()
	if err != nil {
		s.logger.Error(err, "Failed to marshal TCG CSR")
		return nil, status.Error(codes.Internal, "failed to marshal CSR")
	}

	s.logger.Info("IAK CSR generated")

	return &platformv1.CreateIAKCSRResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IAK CSR generated successfully",
		},
		CsrPem: csrBytes,
	}, nil
}

// =============================================================================
// Certificate Operations
// =============================================================================

// InstallIDevIDCertificate installs an IDevID certificate and keeps the
// issuers that follow it in the request. A certificate that is not in the
// chain of the device certificate refuses the whole install.
func (s *IDevIDGRPCService) InstallIDevIDCertificate(ctx context.Context, req *platformv1.InstallIDevIDCertificateRequest) (*platformv1.InstallIDevIDCertificateResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	certPEM := req.GetCertificatePem()
	if len(certPEM) == 0 {
		return nil, status.Error(codes.InvalidArgument, "certificate PEM is required")
	}

	// Parse PEM certificate
	block, rest := pem.Decode(certPEM)
	if block == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid certificate PEM format")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid certificate: "+err.Error())
	}

	issuers, err := parseIDevIDIssuers(rest)
	if err != nil {
		return nil, err
	}
	keptChain, err := s.stageIDevIDChain(cert, issuers)
	if err != nil {
		return nil, err
	}
	defer keptChain.Discard()

	// Install using TPM2
	if err := s.tpm2Service.ProvisionIDevIDCert(cert); err != nil {
		s.logger.Error(err, "Failed to install IDevID certificate")
		return nil, s.mapTPM2Error(err, "install IDevID certificate")
	}
	if err := keptChain.Commit(); err != nil {
		s.logger.Error(err, "IDevID certificate installed without its issuers")
		return nil, status.Error(codes.Internal, "IDevID certificate installed, but its issuers are not kept: "+err.Error())
	}

	s.logger.Info("IDevID certificate installed", "subject", cert.Subject.CommonName)

	return &platformv1.InstallIDevIDCertificateResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IDevID certificate installed successfully",
		},
	}, nil
}

// InstallIAKCertificate installs an IAK certificate.
func (s *IDevIDGRPCService) InstallIAKCertificate(ctx context.Context, req *platformv1.InstallIAKCertificateRequest) (*platformv1.InstallIAKCertificateResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	certPEM := req.GetCertificatePem()
	if len(certPEM) == 0 {
		return nil, status.Error(codes.InvalidArgument, "certificate PEM is required")
	}

	// Parse PEM certificate
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid certificate PEM format")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid certificate: "+err.Error())
	}

	// Install using TPM2
	if err := s.tpm2Service.ProvisionIAKCert(cert); err != nil {
		s.logger.Error(err, "Failed to install IAK certificate")
		return nil, s.mapTPM2Error(err, "install IAK certificate")
	}

	s.logger.Info("IAK certificate installed", "subject", cert.Subject.CommonName)

	return &platformv1.InstallIAKCertificateResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IAK certificate installed successfully",
		},
	}, nil
}

// GetIDevIDCertificate retrieves the installed IDevID certificate.
func (s *IDevIDGRPCService) GetIDevIDCertificate(ctx context.Context, req *platformv1.GetIDevIDCertificateRequest) (*platformv1.GetIDevIDCertificateResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	cert, err := s.tpm2Service.IDevIDCertificate()
	if err != nil {
		s.logger.Error(err, "Failed to get IDevID certificate")
		return nil, status.Error(codes.NotFound, "IDevID certificate not found")
	}

	return &platformv1.GetIDevIDCertificateResponse{
		Certificate: s.certToProto(cert),
	}, nil
}

// GetIAKCertificate retrieves the installed IAK certificate.
func (s *IDevIDGRPCService) GetIAKCertificate(ctx context.Context, req *platformv1.GetIAKCertificateRequest) (*platformv1.GetIAKCertificateResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	cert, err := s.tpm2Service.IAKCertificate()
	if err != nil {
		s.logger.Error(err, "Failed to get IAK certificate")
		return nil, status.Error(codes.NotFound, "IAK certificate not found")
	}

	return &platformv1.GetIAKCertificateResponse{
		Certificate: s.certToProto(cert),
	}, nil
}

// DeleteIDevIDCertificate removes the installed IDevID certificate.
func (s *IDevIDGRPCService) DeleteIDevIDCertificate(ctx context.Context, req *platformv1.DeleteIDevIDCertificateRequest) (*platformv1.DeleteIDevIDCertificateResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	if err := s.tpm2Service.DeleteIDevIDCertificate(); err != nil {
		s.logger.Error(err, "Failed to delete IDevID certificate")
		return nil, s.mapTPM2Error(err, "delete IDevID certificate")
	}
	if err := app.RemoveIDevIDChain(s.platformDir); err != nil {
		s.logger.Error(err, "IDevID certificate deleted, its issuers remain")
		return nil, status.Error(codes.Internal, "IDevID certificate deleted, but its issuers remain: "+err.Error())
	}

	s.logger.Info("IDevID certificate deleted")

	return &platformv1.DeleteIDevIDCertificateResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IDevID certificate deleted successfully",
		},
	}, nil
}

// DeleteIAKCertificate removes the installed IAK certificate.
func (s *IDevIDGRPCService) DeleteIAKCertificate(ctx context.Context, req *platformv1.DeleteIAKCertificateRequest) (*platformv1.DeleteIAKCertificateResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	if err := s.tpm2Service.DeleteIAKCertificate(); err != nil {
		s.logger.Error(err, "Failed to delete IAK certificate")
		return nil, s.mapTPM2Error(err, "delete IAK certificate")
	}

	s.logger.Info("IAK certificate deleted")

	return &platformv1.DeleteIAKCertificateResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "IAK certificate deleted successfully",
		},
	}, nil
}

// =============================================================================
// Device Operations
// =============================================================================

// GetDeviceAttributes retrieves TCG device attributes from TPM and platform.
func (s *IDevIDGRPCService) GetDeviceAttributes(ctx context.Context, req *platformv1.GetDeviceAttributesRequest) (*platformv1.GetDeviceAttributesResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	// Use go-xkms's platform discovery (package-level function)
	platformAttrs := xkmssdk.DiscoverPlatformAttributes()

	// Get TPM properties
	var tpmManufacturer, tpmModel, tpmVersion string
	props, err := s.tpm2Service.FixedProperties()
	if err == nil && props != nil {
		tpmManufacturer = props.Manufacturer
		tpmModel = props.Family
		tpmVersion = fmt.Sprintf("%d.%d", props.FwMajor, props.FwMinor)
	}

	return &platformv1.GetDeviceAttributesResponse{
		Attributes: &platformv1.TCGDeviceAttributes{
			TpmManufacturer:      tpmManufacturer,
			TpmModel:             tpmModel,
			TpmVersion:           tpmVersion,
			PlatformManufacturer: platformAttrs.Manufacturer,
			PlatformModel:        platformAttrs.Model,
			PlatformVersion:      platformAttrs.Version,
			PlatformSerial:       platformAttrs.Serial,
		},
	}, nil
}

// FlushTransientContexts flushes every transient object context loaded
// in the TPM's transient handle range (0x80000000-0x80FFFFFF).
//
// The TrustedPlatformModule interface does not expose a dedicated
// flush-all primitive, but it does expose Transport() — the same raw
// go-tpm transport seam the TPMService NVRAM RPCs use. We enumerate
// loaded transient handles via TPM2_GetCapability(TPM_CAP_HANDLES) and
// issue TPM2_FlushContext for each. This is device-agnostic: it works
// identically against a hardware TPM (/dev/tpmrm0) and swtpm because
// the transport abstraction hides the underlying device.
func (s *IDevIDGRPCService) FlushTransientContexts(ctx context.Context, req *platformv1.FlushTransientContextsRequest) (*platformv1.FlushTransientContextsResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	tr := s.tpm2Service.Transport()
	if tr == nil {
		return nil, status.Error(codes.Unavailable, "TPM transport not available")
	}

	// TCG transient object handle range: 0x80000000 .. 0x80FFFFFF.
	const transientRangeStart = uint32(0x80000000)

	var flushed uint32
	property := transientRangeStart
	for {
		resp, err := tpmgo.GetCapability{
			Capability:    tpmgo.TPMCapHandles,
			Property:      property,
			PropertyCount: 16,
		}.Execute(tr)
		if err != nil {
			s.logger.Error(err, "Failed to enumerate transient TPM handles")
			return nil, s.mapTPM2Error(err, "flush transient contexts")
		}

		handleList, err := resp.CapabilityData.Data.Handles()
		if err != nil {
			return nil, status.Error(codes.Internal, "decode handle list: "+err.Error())
		}

		if len(handleList.Handle) == 0 {
			break
		}

		var last uint32
		for _, h := range handleList.Handle {
			// Stop if the TPM walked past the transient range.
			if uint32(h) < transientRangeStart {
				continue
			}
			if _, err := (tpmgo.FlushContext{FlushHandle: h}).Execute(tr); err != nil {
				s.logger.Error(err, "Failed to flush transient handle",
					"handle", fmt.Sprintf("0x%08x", uint32(h)))
				return nil, s.mapTPM2Error(err, "flush transient contexts")
			}
			flushed++
			last = uint32(h)
		}

		// TPM_CAP_HANDLES returns MoreData when the capability list was
		// truncated. Continue enumeration from just past the last handle
		// we saw. Flushing frees the handle, so re-querying the same
		// start value would otherwise loop; advancing past `last`
		// guarantees forward progress.
		if !resp.MoreData || last == 0 {
			break
		}
		property = last + 1
	}

	s.logger.Info("Flushed transient TPM contexts", "count", flushed)
	return &platformv1.FlushTransientContextsResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: fmt.Sprintf("flushed %d transient context(s)", flushed),
		},
		FlushedCount: flushed,
	}, nil
}

// ActivateCredential decrypts a credential blob using the EK and AK.
func (s *IDevIDGRPCService) ActivateCredential(ctx context.Context, req *platformv1.ActivateCredentialRequest) (*platformv1.ActivateCredentialResponse, error) {
	if s.tpm2Service == nil {
		return nil, status.Error(codes.FailedPrecondition, "TPM2 service not initialized")
	}
	unlock, lockErr := s.lockTPM(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	credentialBlob := req.GetCredentialBlob()
	secret := req.GetSecret()

	if len(credentialBlob) == 0 {
		return nil, status.Error(codes.InvalidArgument, "credential_blob is required")
	}
	if len(secret) == 0 {
		return nil, status.Error(codes.InvalidArgument, "secret is required")
	}

	// Delegate through the shared activateCredential path so the
	// TPMService and IDevID RPCs hit exactly one underlying TPM call.
	decrypted, err := activateCredential(s.tpm2Service, credentialBlob, secret)
	if err != nil {
		s.logger.Error(err, "Failed to activate credential")
		return nil, s.mapTPM2Error(err, "activate credential")
	}

	s.logger.Info("Credential activated successfully")

	return &platformv1.ActivateCredentialResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "Credential activated successfully",
		},
		DecryptedSecret: decrypted,
	}, nil
}

// =============================================================================
// Helper Functions
// =============================================================================

// certToProto converts an x509.Certificate to a platformv1.DeviceIdentityCertificate.
func (s *IDevIDGRPCService) certToProto(cert *x509.Certificate) *platformv1.DeviceIdentityCertificate {
	if cert == nil {
		return nil
	}

	// Encode to PEM
	pemBlock := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}
	pemBytes := pem.EncodeToMemory(pemBlock)

	// Calculate fingerprint
	fingerprint := sha256.Sum256(cert.Raw)

	// Determine key algorithm
	keyAlgo := "unknown"
	keySize := uint32(0)
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		keyAlgo = "RSA"
	case x509.ECDSA:
		keyAlgo = "ECDSA"
	case x509.Ed25519:
		keyAlgo = "Ed25519"
	}

	return &platformv1.DeviceIdentityCertificate{
		Pem:                pemBytes,
		Der:                cert.Raw,
		KeyType:            keyAlgo,
		IssuedAt:           timestamppb.New(cert.NotBefore),
		ExpiresAt:          timestamppb.New(cert.NotAfter),
		IssuerCn:           cert.Issuer.CommonName,
		SubjectCn:          cert.Subject.CommonName,
		SerialNumber:       cert.SerialNumber.String(),
		Fingerprint:        hex.EncodeToString(fingerprint[:]),
		KeyAlgorithm:       keyAlgo,
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		KeySize:            keySize,
	}
}

// idevidReadError maps an error of IDevIDAttributes. NotFound is for an
// identity that is known to be missing: the TPM has no key at the handle
// (TPM_RC_HANDLE), or the node is configured without an IDevID. Any other error
// is a failed read, and stays one even when its text says that something else,
// such as the TPM device, was not found.
func (s *IDevIDGRPCService) idevidReadError(err error) error {
	const operation = "read the IDevID"
	if errors.Is(err, tpmgo.TPMRCHandle) {
		return status.Error(codes.NotFound, "IDevID not found")
	}
	if config := s.tpm2Service.Config(); config != nil && config.IDevID == nil {
		return status.Error(codes.NotFound, "the node is configured without an IDevID")
	}
	mapped := s.mapTPM2Error(err, operation)
	if status.Code(mapped) == codes.NotFound {
		return status.Error(codes.Internal, operation+" failed: "+err.Error())
	}
	return mapped
}

// mapTPM2Error maps TPM2 errors to appropriate gRPC status codes.
func (s *IDevIDGRPCService) mapTPM2Error(err error, operation string) error {
	if err == nil {
		return nil
	}

	errStr := err.Error()

	// A typed TPM response code decides the status before any message text.
	if code, ok := tpm2ResponseCodeStatus(err); ok {
		if code == codes.Internal {
			return status.Error(code, operation+" failed: "+errStr)
		}
		return status.Error(code, operation+": "+errStr)
	}

	// Check for common TPM2 error patterns
	switch {
	case isCertificateKeyMismatch(err):
		return status.Error(codes.InvalidArgument, operation+": "+errStr)
	case strings.Contains(errStr, "not found") || strings.Contains(errStr, "does not exist") || strings.Contains(errStr, "no such"):
		return status.Error(codes.NotFound, operation+": "+errStr)
	case strings.Contains(errStr, "already exists") || strings.Contains(errStr, "duplicate"):
		return status.Error(codes.AlreadyExists, operation+": "+errStr)
	case strings.Contains(errStr, "invalid") || strings.Contains(errStr, "malformed"):
		return status.Error(codes.InvalidArgument, operation+": "+errStr)
	case strings.Contains(errStr, "permission") || strings.Contains(errStr, "unauthorized") || strings.Contains(errStr, "forbidden"):
		return status.Error(codes.PermissionDenied, operation+": "+errStr)
	case strings.Contains(errStr, "timeout") || strings.Contains(errStr, "deadline"):
		return status.Error(codes.DeadlineExceeded, operation+": "+errStr)
	case strings.Contains(errStr, "unavailable") || strings.Contains(errStr, "not ready"):
		return status.Error(codes.Unavailable, operation+": "+errStr)
	default:
		return status.Error(codes.Internal, operation+" failed: "+errStr)
	}
}

// tpm2ResponseCodeStatus maps a typed TPM response code carried by err (a
// go-tpm TPMRC, wrapped or not) to the gRPC code both transports answer
// with. ok is false when err carries no TPM response code this mapping
// knows, and the caller falls back to its message patterns.
func tpm2ResponseCodeStatus(err error) (codes.Code, bool) {
	var rc tpmgo.TPMRC
	if !errors.As(err, &rc) {
		return codes.Unknown, false
	}
	is := func(targets ...tpmgo.TPMRC) bool {
		for _, target := range targets {
			if errors.Is(err, target) {
				return true
			}
		}
		return false
	}
	switch {
	case is(tpmgo.TPMRCNVDefined):
		return codes.AlreadyExists, true
	case is(tpmgo.TPMRCInitialize, tpmgo.TPMRCNVUninitialized, tpmgo.TPMRCNVLocked,
		tpmgo.TPMRCHierarchy, tpmgo.TPMRCDisabled, tpmgo.TPMRCReboot,
		tpmgo.TPMRCNeedsTest, tpmgo.TPMRCUpgrade):
		return codes.FailedPrecondition, true
	case is(tpmgo.TPMRCBadAuth, tpmgo.TPMRCAuthFail, tpmgo.TPMRCNVAuthorization):
		return codes.PermissionDenied, true
	case is(tpmgo.TPMRCLockout, tpmgo.TPMRCRetry, tpmgo.TPMRCYielded,
		tpmgo.TPMRCTesting, tpmgo.TPMRCNVRate, tpmgo.TPMRCNVUnavailable,
		tpmgo.TPMRCCanceled):
		return codes.Unavailable, true
	case is(tpmgo.TPMRCObjectMemory, tpmgo.TPMRCSessionMemory, tpmgo.TPMRCMemory,
		tpmgo.TPMRCNVSpace, tpmgo.TPMRCObjectHandles, tpmgo.TPMRCSessionHandles):
		return codes.ResourceExhausted, true
	case is(tpmgo.TPMRCFailure):
		return codes.Internal, true
	}
	return codes.Unknown, false
}
