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
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"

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
