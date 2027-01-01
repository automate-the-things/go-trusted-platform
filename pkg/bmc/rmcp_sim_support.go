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

import "log/slog"

// Exported re-exports of the unexported RMCP+ wire constants so the
// simulator package (pkg/bmc/rmcpsim) can speak the same
// wire protocol without duplicating magic numbers. These mirror the
// values defined in rmcp.go verbatim.
const (
	RMCPVersion   = rmcpVersion
	RMCPClassIPMI = rmcpClassIPMI

	PayloadTypeIPMI            = payloadTypeIPMI
	PayloadTypeSOL             = payloadTypeSOL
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
	CmdGetAuthCapabilities  = cmdGetAuthCapabilities
	CmdSetSessionPrivilege  = cmdSetSessionPrivilege
	CmdCloseSession         = cmdCloseSession
	CmdChassisStatus        = cmdChassisStatus
	CmdChassisControl       = cmdChassisControl
	CmdGetSystemBootOptions = cmdGetSystemBootOptions
	CmdSetSystemBootOptions = cmdSetSystemBootOptions

	CmdActivatePayload   = cmdActivatePayload
	CmdDeactivatePayload = cmdDeactivatePayload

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

// SessionEnvelopeParams is what the two ends of an RMCP+ session agreed on.
type SessionEnvelopeParams struct {
	// CryptoAlgo and IntegrityAlgo are the negotiated algorithms.
	CryptoAlgo    uint8
	IntegrityAlgo uint8
	// LocalID is the session ID of packets to this end, PeerID the one of
	// packets from it (IPMI 2.0 Table 13-8).
	LocalID uint32
	PeerID  uint32
	// K1 is the integrity key and K2 the confidentiality key.
	K1, K2 []byte
	// Logger defaults to slog.Default() when nil.
	Logger *slog.Logger
}

// SessionEnvelope opens and wraps the packets of one end of an established
// RMCP+ session with the code of the client, so that pkg/bmc/rmcpsim speaks
// the same wire protocol. It numbers the packets it wraps in order.
type SessionEnvelope struct {
	session *rmcpSession
}

// NewSessionEnvelope returns the envelope of one end of a session.
func NewSessionEnvelope(p SessionEnvelopeParams) *SessionEnvelope {
	logger := p.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &SessionEnvelope{session: &rmcpSession{
		cryptoAlgo:      p.CryptoAlgo,
		integrityAlgo:   p.IntegrityAlgo,
		clientSessionID: p.LocalID,
		bmcSessionID:    p.PeerID,
		k1:              p.K1,
		k2:              p.K2,
		logger:          logger,
	}}
}

// Open returns the payload and the payload type of a packet to this end. It
// refuses a packet of another session, one without the negotiated protection
// and one whose integrity check fails.
func (e *SessionEnvelope) Open(packet []byte) (payload []byte, payloadType byte, err error) {
	return e.session.openPacket(packet)
}

// WrapIPMI wraps an IPMI message for the other end.
func (e *SessionEnvelope) WrapIPMI(ipmiMsg []byte) ([]byte, error) {
	return e.session.wrapPayload(ipmiMsg)
}

// WrapSOL wraps a Serial Over LAN packet for the other end.
func (e *SessionEnvelope) WrapSOL(solPacket []byte) ([]byte, error) {
	return e.session.wrapSOLPayload(solPacket)
}
