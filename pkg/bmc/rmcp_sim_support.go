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

package bmc

import (
	"log/slog"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/internal/rmcpwire"
)

// Exported re-exports of the unexported RMCP+ wire constants so the
// simulator package (pkg/bmc/rmcpsim) can speak the same
// wire protocol without duplicating magic numbers. These mirror the
// values defined in rmcp.go verbatim.
const (
	RMCPVersion   = rmcpVersion
	RMCPClassIPMI = rmcpClassIPMI

	PayloadTypeIPMI            = payloadTypeIPMI
	PayloadTypeOpenSessionReq  = payloadTypeOpenSessionReq
	PayloadTypeOpenSessionResp = payloadTypeOpenSessionResp
	PayloadTypeRAKP1           = payloadTypeRAKP1
	PayloadTypeRAKP2           = payloadTypeRAKP2
	PayloadTypeRAKP3           = payloadTypeRAKP3
	PayloadTypeRAKP4           = payloadTypeRAKP4

	AuthAlgoHMACSHA1   = authAlgoHMACSHA1
	AuthAlgoHMACSHA256 = authAlgoHMACSHA256

	IntegrityAlgoNone           = integrityAlgoNone
	IntegrityAlgoHMACSHA1_96    = integrityAlgoHMACSHA1_96
	IntegrityAlgoHMACSHA256_128 = integrityAlgoHMACSHA256_128

	CryptoAlgoNone      = cryptoAlgoNone
	CryptoAlgoAESCBC128 = cryptoAlgoAESCBC128

	RMCPPrivilegeAdministrator = privilegeAdministrator

	NetFnChassis = netFnChassis
	NetFnApp     = netFnApp
	NetFnStorage = netFnStorage

	CmdGetDeviceID          = cmdGetDeviceID
	CmdSetSessionPrivilege  = cmdSetSessionPrivilege
	CmdCloseSession         = cmdCloseSession
	CmdChassisStatus        = cmdChassisStatus
	CmdChassisControl       = cmdChassisControl
	CmdGetSystemBootOptions = cmdGetSystemBootOptions
	CmdSetSystemBootOptions = cmdSetSystemBootOptions

	CmdSetUserAccess   = cmdSetUserAccess
	CmdGetUserAccess   = cmdGetUserAccess
	CmdSetUserName     = cmdSetUserName
	CmdGetUserName     = cmdGetUserName
	CmdSetUserPassword = cmdSetUserPassword

	BootDevicePXEBits = bootDevicePXEBits

	CmdGetSDRRepositoryInfo = cmdGetSDRRepositoryInfo
	CmdReserveSDRRepository = cmdReserveSDRRepository
	CmdGetSDR               = cmdGetSDR
	CmdGetFRUInventoryArea  = cmdGetFRUInventoryArea
	CmdReadFRUData          = cmdReadFRUData
)

// ExtractUnauthPayload is the exported wrapper around the unexported
// extractUnauthPayload helper. It validates the RMCP+ header for an
// unauthenticated (session-setup) packet and returns the payload
// portion. Intended for use by pkg/bmc/rmcpsim.
func ExtractUnauthPayload(resp []byte, expectedPayloadType byte) ([]byte, error) {
	return extractUnauthPayload(resp, expectedPayloadType)
}

// BuildRMCPPlusUnauthPacket is the exported wrapper around the
// unexported buildRMCPPlusUnauthPacket helper. It produces an
// unauthenticated RMCP+ packet (session setup / RAKP).
func BuildRMCPPlusUnauthPacket(payloadType byte, sessionID, seqNum uint32, payload []byte) []byte {
	return buildRMCPPlusUnauthPacket(payloadType, sessionID, seqNum, payload)
}

// IPMIChecksum computes the IPMI 2's-complement checksum over the
// given bytes. Exported so rmcpsim can build IPMI response frames.
func IPMIChecksum(data []byte) byte {
	return ipmiChecksum(data)
}

// DecryptSessionPayload decrypts an authenticated, AES-CBC-128 encrypted
// IPMI payload using the supplied K2 key. Returns the plaintext IPMI
// message bytes. It checks neither the session nor the integrity of a packet.
func DecryptSessionPayload(cryptoAlgo uint8, k2, data []byte) ([]byte, error) {
	s := &rmcpSession{cryptoAlgo: cryptoAlgo, k2: k2}
	return s.decryptPayload(data)
}

// WrapSessionPayload wraps a raw IPMI response in an RMCP+ session
// envelope with the negotiated confidentiality + integrity algorithms.
// The clientSessionID parameter is the BMC's peer session ID -- the
// value placed in the outgoing session header per IPMI 2.0 Table 13-8.
// Every packet has session sequence number 1.
func WrapSessionPayload(cryptoAlgo, integrityAlgo uint8, clientSessionID uint32, k1, k2, ipmiMsg []byte, logger *slog.Logger) ([]byte, error) {
	return newSimEnvelope(rmcpwire.Params{
		CryptoAlgo: cryptoAlgo, IntegrityAlgo: integrityAlgo, PeerID: clientSessionID, K1: k1, K2: k2, Logger: logger,
	}).WrapIPMI(ipmiMsg)
}

func init() {
	var suites []rmcpwire.Suite
	for _, suite := range rmcpCipherSuites() {
		suites = append(suites, rmcpwire.Suite{AuthAlgo: suite.auth, IntegrityAlgo: suite.integrity})
	}
	rmcpwire.Register(func(p rmcpwire.Params) rmcpwire.Envelope { return newSimEnvelope(p) }, suites)
}

// simEnvelope is the rmcpwire.Envelope of the simulator: the code of the
// client, so that pkg/bmc/rmcpsim speaks the same wire protocol.
type simEnvelope struct {
	session *rmcpSession
}

// newSimEnvelope returns the envelope of one end of a session.
func newSimEnvelope(p rmcpwire.Params) *simEnvelope {
	logger := p.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &simEnvelope{session: &rmcpSession{
		cryptoAlgo:      p.CryptoAlgo,
		integrityAlgo:   p.IntegrityAlgo,
		clientSessionID: p.LocalID,
		bmcSessionID:    p.PeerID,
		k1:              p.K1,
		k2:              p.K2,
		logger:          logger,
	}}
}

func (e *simEnvelope) Open(packet []byte) (payload []byte, payloadType byte, err error) {
	return e.session.acceptPacket(packet)
}

func (e *simEnvelope) WrapIPMI(ipmiMsg []byte) ([]byte, error) {
	return e.session.wrapPayload(ipmiMsg)
}

func (e *simEnvelope) WrapSOL(solPacket []byte) ([]byte, error) {
	return e.session.wrapSOLPayload(solPacket)
}
