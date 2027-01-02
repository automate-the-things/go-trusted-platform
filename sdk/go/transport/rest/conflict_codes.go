// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package rest

import (
	"strings"

	"google.golang.org/grpc/codes"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// dnsRegistrationDisallowed ends the message of every DNS registration the
// node's configuration refuses: zone, external zone and internal zone.
const dnsRegistrationDisallowed = "disallowed"

// The daemon writes AlreadyExists, Aborted and FailedPrecondition all as 409.
// A 409 from NTP Step is the step refusing: no reachable source, or a chronyd
// that does not control the clock (Aborted over gRPC).
// A 409 from VerifyManifest is a request whose signature the node does not
// check, and one from CollectHostAttestation is a connection a quote cannot be
// bound to (FailedPrecondition over gRPC).
// A 409 from ListManifests, GetIDevIDInfo or GetIDevIDChain, which create
// nothing, is a node without the attestation backend or the TPM that the read
// needs.
// A 409 from DNS Register is a taken name or a disallowed registration.
func init() {
	restConflictCodes[platformv1.NTPService_Step_FullMethodName] = alwaysAborted
	restConflictCodes[platformv1.DNSService_Register_FullMethodName] = dnsRegisterConflictCode
	restConflictCodes[platformv1.AttestationService_VerifyManifest_FullMethodName] = alwaysFailedPrecondition
	restConflictCodes[platformv1.AttestationService_CollectHostAttestation_FullMethodName] = alwaysFailedPrecondition
	restConflictCodes[platformv1.AttestationService_ListManifests_FullMethodName] = alwaysFailedPrecondition
	restConflictCodes[platformv1.IDevIDService_GetIDevIDInfo_FullMethodName] = alwaysFailedPrecondition
	restConflictCodes[platformv1.IDevIDService_GetIDevIDChain_FullMethodName] = alwaysFailedPrecondition
}

// alwaysAborted is the conflict code of a route whose every 409 is an action
// that was refused before it changed anything.
func alwaysAborted(string) codes.Code { return codes.Aborted }

// dnsRegisterConflictCode tells a registration the node does not allow from a
// name that is already registered.
func dnsRegisterConflictCode(message string) codes.Code {
	if strings.HasSuffix(message, dnsRegistrationDisallowed) {
		return codes.FailedPrecondition
	}
	return codes.AlreadyExists
}
