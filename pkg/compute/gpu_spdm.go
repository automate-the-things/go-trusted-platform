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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"math/bits"
	"os"
	"strconv"
	"time"
)

// gpuReportFormatSPDM is the format of a report PCIGPUAttestor collects:
// Evidence is the JSON encoding of spdmEvidence.
const gpuReportFormatSPDM = "spdm-measurements+json"

// spdmEvidence is a GPU's signed SPDM measurement report with what a
// verifier needs to check it: the negotiation transcript, the signed
// GET_MEASUREMENTS exchange and the device's certificate chain. The
// signature in MeasurementsResponse covers, for SPDM 1.2, VCA followed by
// MeasurementsRequest and MeasurementsResponse less the signature; for
// SPDM 1.1, the measurement exchange alone (DSP0274).
type spdmEvidence struct {
	// Version is the negotiated SPDM version (for example "1.2").
	Version string `json:"version"`

	// Slot is the certificate slot the measurements are signed with.
	Slot uint8 `json:"slot"`

	// BaseAsymAlgo, BaseHashAlgo and MeasurementHashAlgo are the
	// algorithm selections of the ALGORITHMS response.
	BaseAsymAlgo        uint32 `json:"base_asym_algo"`
	BaseHashAlgo        uint32 `json:"base_hash_algo"`
	MeasurementHashAlgo uint32 `json:"measurement_hash_algo"`

	// VCA is GET_VERSION, VERSION, GET_CAPABILITIES, CAPABILITIES,
	// NEGOTIATE_ALGORITHMS and ALGORITHMS, concatenated as exchanged.
	VCA []byte `json:"vca"`

	// MeasurementsRequest is the GET_MEASUREMENTS request, which carries
	// the report's nonce.
	MeasurementsRequest []byte `json:"measurements_request"`

	// MeasurementsResponse is the device's signed MEASUREMENTS response.
	MeasurementsResponse []byte `json:"measurements_response"`

	// CertificateChain is the SPDM certificate chain of Slot as the device
	// returned it.
	CertificateChain []byte `json:"certificate_chain"`
}

// pciConfigSpace is a PCI device's configuration space opened for the
// register reads and writes of its DOE mailbox.
type pciConfigSpace interface {
	io.ReaderAt
	io.WriterAt
	io.Closer
}

// openSysfsConfig opens a PCI device's sysfs configuration space for
// reading and writing (which takes CAP_SYS_ADMIN).
func openSysfsConfig(path string) (pciConfigSpace, error) {
	return os.OpenFile(path, os.O_RDWR, 0)
}

// Data Object Exchange registers and values (PCIe 6.0 sec. 6.30, 7.9.24).
const (
	doeControl     = 0x08
	doeStatus      = 0x0c
	doeWriteMbox   = 0x10
	doeReadMbox    = 0x14
	doeControlAbrt = 1 << 0
	doeControlGo   = 1 << 31
	doeStatusBusy  = 1 << 0
	doeStatusError = 1 << 2
	doeStatusReady = 1 << 31

	doeVendorPCISIG  = 0x0001
	doeTypeDiscovery = 0x00
	doeTypeCMASPDM   = 0x01

	doeHeaderDW    = 2
	doeMaxLengthDW = 1 << 18

	doePollInterval = 5 * time.Millisecond
	doeTimeout      = time.Second
)

// doeMailbox is one DOE capability of a device.
type doeMailbox struct {
	config pciConfigSpace
	offset int64
}

func (m *doeMailbox) read32(reg int64) (uint32, error) {
	var b [4]byte
	if _, err := m.config.ReadAt(b[:], m.offset+reg); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

func (m *doeMailbox) write32(reg int64, v uint32) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	_, err := m.config.WriteAt(b[:], m.offset+reg)
	return err
}

// poll reads the DOE status every doePollInterval until done reports true
// or fails, ctx ends or the DOE timeout passes.
func (m *doeMailbox) poll(ctx context.Context, done func(uint32) (bool, error)) error {
	deadline := time.Now().Add(doeTimeout)
	for {
		status, err := m.read32(doeStatus)
		if err != nil {
			return err
		}
		if ok, err := done(status); ok || err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return &MessageError{Msg: "DOE mailbox timed out"}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(doePollInterval):
		}
	}
}

// waitStatus polls the DOE status until done reports true, the mailbox
// reports an error, or the DOE timeout passes.
func (m *doeMailbox) waitStatus(ctx context.Context, done func(uint32) bool) error {
	return m.poll(ctx, func(status uint32) (bool, error) {
		if status&doeStatusError != 0 {
			return false, &MessageError{Msg: "DOE mailbox reported an error"}
		}
		return done(status), nil
	})
}

// abort aborts the mailbox's exchange and waits, within the DOE timeout,
// until the mailbox is idle: not busy, no error and no response left. The
// end of ctx does not cut the wait short, as the abort has to complete
// for the next exchange to start clean.
func (m *doeMailbox) abort(ctx context.Context) error {
	if err := m.write32(doeControl, doeControlAbrt); err != nil {
		return &WrappedError{Msg: "failed to abort the DOE mailbox", Err: err}
	}
	err := m.poll(context.WithoutCancel(ctx), func(status uint32) (bool, error) {
		return status&(doeStatusBusy|doeStatusError|doeStatusReady) == 0, nil
	})
	if err != nil {
		return &WrappedError{Msg: "the DOE mailbox abort did not complete", Err: err}
	}
	return nil
}

// checkResponseStatus checks the mailbox status while a response object
// is read: an error is a failure; so is Ready clear when more DWs are
// due (a truncated object) or Ready still set after the declared length
// (an overlong object).
func (m *doeMailbox) checkResponseStatus(more bool) error {
	status, err := m.read32(doeStatus)
	if err != nil {
		return err
	}
	switch {
	case status&doeStatusError != 0:
		return &MessageError{Msg: "DOE mailbox reported an error while its response was read"}
	case more && status&doeStatusReady == 0:
		return &MessageError{Msg: "DOE response object is shorter than its declared length"}
	case !more && status&doeStatusReady != 0:
		return &MessageError{Msg: "DOE response object is longer than its declared length"}
	}
	return nil
}

// exchange sends one data object of vendor and type and returns the
// response object's payload (padded to a whole number of DWs). It checks
// the mailbox status before every response DW it reads and after the
// last (checkResponseStatus). Every failure on the mailbox aborts it, so
// the next exchange starts clean; an abort that does not complete is
// reported with the failure.
func (m *doeMailbox) exchange(ctx context.Context, vendor uint16, typ uint8, payload []byte) (resp []byte, err error) {
	words := (len(payload) + 3) / 4
	length := doeHeaderDW + words
	if length > doeMaxLengthDW {
		return nil, &MessageError{Msg: "DOE request too large"}
	}
	padded := make([]byte, words*4)
	copy(padded, payload)
	out := []uint32{uint32(vendor) | uint32(typ)<<16, uint32(length % doeMaxLengthDW)}
	for i := 0; i < words; i++ {
		out = append(out, binary.LittleEndian.Uint32(padded[i*4:]))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, m.abort(ctx))
		}
	}()
	if err := m.waitStatus(ctx, func(s uint32) bool { return s&doeStatusBusy == 0 }); err != nil {
		return nil, err
	}
	for _, dw := range out {
		if err := m.write32(doeWriteMbox, dw); err != nil {
			return nil, err
		}
	}
	if err := m.write32(doeControl, doeControlGo); err != nil {
		return nil, err
	}
	if err := m.waitStatus(ctx, func(s uint32) bool { return s&doeStatusReady != 0 }); err != nil {
		return nil, err
	}
	next := func() (uint32, error) {
		if err := m.checkResponseStatus(true); err != nil {
			return 0, err
		}
		dw, err := m.read32(doeReadMbox)
		if err != nil {
			return 0, err
		}
		return dw, m.write32(doeReadMbox, 0)
	}
	header, err := next()
	if err != nil {
		return nil, err
	}
	lengthDW, err := next()
	if err != nil {
		return nil, err
	}
	n := int(lengthDW % doeMaxLengthDW)
	if lengthDW%doeMaxLengthDW == 0 {
		n = doeMaxLengthDW
	}
	if header&0xffff != uint32(vendor) || (header>>16)&0xff != uint32(typ) || n < doeHeaderDW {
		return nil, &MessageError{Msg: "DOE response does not answer the request (header " + strconv.FormatUint(uint64(header), 16) + ")"}
	}
	resp = make([]byte, 0, (n-doeHeaderDW)*4)
	for i := doeHeaderDW; i < n; i++ {
		dw, err := next()
		if err != nil {
			return nil, err
		}
		resp = binary.LittleEndian.AppendUint32(resp, dw)
	}
	if err := m.checkResponseStatus(false); err != nil {
		return nil, err
	}
	return resp, nil
}

// supportsSPDM runs DOE discovery on the mailbox and reports whether it
// offers the CMA/SPDM protocol.
func (m *doeMailbox) supportsSPDM(ctx context.Context) (bool, error) {
	index := uint8(0)
	for range 256 {
		resp, err := m.exchange(ctx, doeVendorPCISIG, doeTypeDiscovery, []byte{index, 0, 0, 0})
		if err != nil {
			return false, &WrappedError{Msg: "DOE discovery failed", Err: err}
		}
		if len(resp) < 4 {
			return false, &MessageError{Msg: "DOE discovery response too short"}
		}
		dw := binary.LittleEndian.Uint32(resp)
		if dw&0xffff == uint32(doeVendorPCISIG) && (dw>>16)&0xff == uint32(doeTypeCMASPDM) {
			return true, nil
		}
		index = uint8(dw >> 24)
		if index == 0 {
			return false, nil
		}
	}
	return false, &MessageError{Msg: "DOE discovery does not end"}
}

// SPDM request and response codes and capability flags (DSP0274).
const (
	spdmGetVersion          = 0x84
	spdmVersion             = 0x04
	spdmGetCapabilities     = 0xe1
	spdmCapabilities        = 0x61
	spdmNegotiateAlgorithms = 0xe3
	spdmAlgorithms          = 0x63
	spdmGetDigests          = 0x81
	spdmDigests             = 0x01
	spdmGetCertificate      = 0x82
	spdmCertificate         = 0x02
	spdmGetMeasurements     = 0xe0
	spdmMeasurements        = 0x60
	spdmError               = 0x7f

	spdmCapCert          = 1 << 1
	spdmCapMeasMask      = 3 << 3
	spdmCapMeasSigned    = 2 << 3
	spdmMeasAllBlocks    = 0xff
	spdmMeasSignatureReq = 0x01
	spdmNonceSize        = 32
	spdmCertChunk        = 0x400
	spdmMaxMessage       = 0x10000

	// spdmAlgorithmsMinLength is the length of an ALGORITHMS response
	// without algorithm structure tables.
	spdmAlgorithmsMinLength = 36

	// The algorithms offered: RSASSA and RSAPSS 2048/3072/4096 and ECDSA
	// P-256/P-384/P-521; SHA-256/384/512.
	spdmOfferedAsym = 0x1ff
	spdmOfferedHash = 0x07
)

// spdmVersions are the SPDM versions this requester speaks, newest first.
var spdmVersions = []byte{0x12, 0x11}

// errSPDMNoReport marks an SPDM responder that has no signed measurement
// report: the device has no report support.
var errSPDMNoReport = errors.New("SPDM responder has no signed measurements")

// spdmRequester collects a signed measurement report over one transport.
type spdmRequester struct {
	send func(ctx context.Context, req []byte) ([]byte, error)

	version  byte
	vca      []byte
	baseAsym uint32
	baseHash uint32
	measHash uint32
	hashSize int
	sigSize  int
}

// call sends req and checks the response is code at the negotiated
// version (VERSION answers at 1.0).
func (r *spdmRequester) call(ctx context.Context, req []byte, code byte) ([]byte, error) {
	resp, err := r.send(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(resp) < 4 {
		return nil, &MessageError{Msg: "SPDM response too short"}
	}
	if resp[1] == spdmError {
		return nil, &MessageError{Msg: "SPDM error 0x" + hex.EncodeToString(resp[2:3]) + " to request 0x" + hex.EncodeToString(req[1:2])}
	}
	if resp[1] != code || resp[0] != req[0] {
		return nil, &MessageError{Msg: "unexpected SPDM response 0x" + hex.EncodeToString(resp[:2]) + " to request 0x" + hex.EncodeToString(req[:2])}
	}
	return resp, nil
}

// need checks a response holds n bytes and returns it trimmed to them
// (the transport pads a message to a whole number of DWs).
func need(resp []byte, n int, what string) ([]byte, error) {
	if n < 0 || len(resp) < n {
		return nil, &MessageError{Msg: "SPDM " + what + " response truncated"}
	}
	return resp[:n], nil
}

func spdmHashSize(algo uint32) int {
	switch algo {
	case 1 << 0:
		return 32
	case 1 << 1:
		return 48
	case 1 << 2:
		return 64
	}
	return 0
}

func spdmSignatureSize(algo uint32) int {
	switch algo {
	case 1 << 0, 1 << 1:
		return 256
	case 1 << 2, 1 << 3:
		return 384
	case 1 << 4:
		return 64
	case 1 << 5, 1 << 6:
		return 512
	case 1 << 7:
		return 96
	case 1 << 8:
		return 132
	}
	return 0
}

// negotiate runs GET_VERSION, GET_CAPABILITIES and NEGOTIATE_ALGORITHMS.
// A responder without signed measurements returns errSPDMNoReport.
func (r *spdmRequester) negotiate(ctx context.Context) error {
	req := []byte{0x10, spdmGetVersion, 0, 0}
	resp, err := r.call(ctx, req, spdmVersion)
	if err != nil {
		return err
	}
	if _, err = need(resp, 6, "VERSION"); err != nil {
		return err
	}
	if resp, err = need(resp, 6+2*int(resp[5]), "VERSION"); err != nil {
		return err
	}
	offered := map[byte]bool{}
	for i := 6; i < len(resp); i += 2 {
		offered[byte(binary.LittleEndian.Uint16(resp[i:])>>8)] = true
	}
	for _, v := range spdmVersions {
		if offered[v] {
			r.version = v
			break
		}
	}
	if r.version == 0 {
		return &SentinelCauseError{Sentinel: ErrGPUReportUnavailable, Cause: &MessageError{Msg: "the device speaks no SPDM version this host does (1.1, 1.2)"}}
	}
	r.vca = append(append(r.vca, req...), resp...)

	req = []byte{r.version, spdmGetCapabilities, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	capLen := 12
	if r.version >= 0x12 {
		req = binary.LittleEndian.AppendUint32(req, spdmMaxMessage)
		req = binary.LittleEndian.AppendUint32(req, spdmMaxMessage)
		capLen = 20
	}
	if resp, err = r.call(ctx, req, spdmCapabilities); err != nil {
		return err
	}
	if resp, err = need(resp, capLen, "CAPABILITIES"); err != nil {
		return err
	}
	r.vca = append(append(r.vca, req...), resp...)
	flags := binary.LittleEndian.Uint32(resp[8:])
	if flags&spdmCapMeasMask != spdmCapMeasSigned {
		return errSPDMNoReport
	}
	if flags&spdmCapCert == 0 {
		return &SentinelCauseError{Sentinel: ErrGPUReportUnavailable, Cause: &MessageError{Msg: "the device signs measurements and serves no certificate"}}
	}

	req = []byte{r.version, spdmNegotiateAlgorithms, 0, 0}
	req = binary.LittleEndian.AppendUint16(req, 32)
	req = append(req, 0x01, 0) // DMTF measurement specification
	req = binary.LittleEndian.AppendUint32(req, spdmOfferedAsym)
	req = binary.LittleEndian.AppendUint32(req, spdmOfferedHash)
	req = append(req, make([]byte, 16)...)
	if resp, err = r.call(ctx, req, spdmAlgorithms); err != nil {
		return err
	}
	if _, err = need(resp, spdmAlgorithmsMinLength, "ALGORITHMS"); err != nil {
		return err
	}
	declared := int(binary.LittleEndian.Uint16(resp[4:]))
	if declared < spdmAlgorithmsMinLength {
		return &MessageError{Msg: "SPDM ALGORITHMS response declares " + strconv.Itoa(declared) + " bytes, under " + strconv.Itoa(spdmAlgorithmsMinLength)}
	}
	if resp, err = need(resp, declared, "ALGORITHMS"); err != nil {
		return err
	}
	r.vca = append(append(r.vca, req...), resp...)
	r.measHash = binary.LittleEndian.Uint32(resp[8:])
	r.baseAsym = binary.LittleEndian.Uint32(resp[12:])
	r.baseHash = binary.LittleEndian.Uint32(resp[16:])
	r.hashSize, r.sigSize = spdmHashSize(r.baseHash), spdmSignatureSize(r.baseAsym)
	if r.hashSize == 0 || r.sigSize == 0 {
		return &MessageError{Msg: "SPDM responder selected no offered algorithm"}
	}
	return nil
}

// certificate returns the lowest provisioned slot and its chain.
func (r *spdmRequester) certificate(ctx context.Context) (uint8, []byte, error) {
	resp, err := r.call(ctx, []byte{r.version, spdmGetDigests, 0, 0}, spdmDigests)
	if err != nil {
		return 0, nil, err
	}
	mask := resp[3]
	if mask == 0 {
		return 0, nil, &SentinelCauseError{Sentinel: ErrGPUReportUnavailable, Cause: &MessageError{Msg: "the device has no provisioned certificate slot"}}
	}
	if _, err := need(resp, 4+bits.OnesCount8(mask)*r.hashSize, "DIGESTS"); err != nil {
		return 0, nil, err
	}
	slot := uint8(bits.TrailingZeros8(mask))
	var chain []byte
	for range spdmMaxMessage / 4 {
		req := []byte{r.version, spdmGetCertificate, slot, 0}
		req = binary.LittleEndian.AppendUint16(req, uint16(len(chain)))
		req = binary.LittleEndian.AppendUint16(req, spdmCertChunk)
		resp, err := r.call(ctx, req, spdmCertificate)
		if err != nil {
			return 0, nil, err
		}
		if _, err = need(resp, 8, "CERTIFICATE"); err != nil {
			return 0, nil, err
		}
		portion := int(binary.LittleEndian.Uint16(resp[4:]))
		remainder := binary.LittleEndian.Uint16(resp[6:])
		if resp, err = need(resp, 8+portion, "CERTIFICATE"); err != nil {
			return 0, nil, err
		}
		chain = append(chain, resp[8:]...)
		if remainder == 0 {
			return slot, chain, nil
		}
		if portion == 0 || len(chain)+int(remainder) > 0xffff {
			return 0, nil, &MessageError{Msg: "SPDM certificate chain does not end"}
		}
	}
	return 0, nil, &MessageError{Msg: "SPDM certificate chain does not end"}
}

// collect runs the exchange and returns the device's signed measurement
// report bound to nonce.
func (r *spdmRequester) collect(ctx context.Context, nonce []byte) (*spdmEvidence, error) {
	if len(nonce) != spdmNonceSize {
		return nil, &MessageError{Msg: "SPDM nonce must be " + strconv.Itoa(spdmNonceSize) + " bytes"}
	}
	if err := r.negotiate(ctx); err != nil {
		return nil, err
	}
	slot, chain, err := r.certificate(ctx)
	if err != nil {
		return nil, err
	}
	req := []byte{r.version, spdmGetMeasurements, spdmMeasSignatureReq, spdmMeasAllBlocks}
	req = append(append(req, nonce...), slot)
	resp, err := r.call(ctx, req, spdmMeasurements)
	if err != nil {
		return nil, err
	}
	if _, err = need(resp, 8, "MEASUREMENTS"); err != nil {
		return nil, err
	}
	record := int(resp[5]) | int(resp[6])<<8 | int(resp[7])<<16
	opaqueAt := 8 + record + spdmNonceSize
	if _, err = need(resp, opaqueAt+2, "MEASUREMENTS"); err != nil {
		return nil, err
	}
	total := opaqueAt + 2 + int(binary.LittleEndian.Uint16(resp[opaqueAt:])) + r.sigSize
	if resp, err = need(resp, total, "MEASUREMENTS"); err != nil {
		return nil, err
	}
	evidence := &spdmEvidence{
		Version:              strconv.Itoa(int(r.version>>4)) + "." + strconv.Itoa(int(r.version&0x0f)),
		Slot:                 slot,
		BaseAsymAlgo:         r.baseAsym,
		BaseHashAlgo:         r.baseHash,
		MeasurementHashAlgo:  r.measHash,
		VCA:                  r.vca,
		MeasurementsRequest:  req,
		MeasurementsResponse: resp,
		CertificateChain:     chain,
	}
	if err := verifySPDMEvidence(r.version, evidence); err != nil {
		return nil, &WrappedError{Msg: "the SPDM measurement report does not verify", Err: err}
	}
	return evidence, nil
}

// spdmMeasurementsContext is the signing context an SPDM 1.2 responder
// binds a MEASUREMENTS signature to (DSP0274 sec. 15).
const spdmMeasurementsContext = "responder-measurements signing"

// spdmSigningPrefixSize is the length of the SPDM 1.2 signing prefix: the
// version string four times, zero padding and the signing context.
const spdmSigningPrefixSize = 100

// spdmAsymKey is the leaf key a BaseAsymAlgo selection takes: an RSA key
// of rsaBits (PSS or PKCS #1 v1.5 signatures) or an ECDSA key on curve.
type spdmAsymKey struct {
	rsaBits int
	pss     bool
	curve   elliptic.Curve
}

func spdmAsymKeyOf(algo uint32) (spdmAsymKey, bool) {
	switch algo {
	case 1 << 0:
		return spdmAsymKey{rsaBits: 2048}, true
	case 1 << 1:
		return spdmAsymKey{rsaBits: 2048, pss: true}, true
	case 1 << 2:
		return spdmAsymKey{rsaBits: 3072}, true
	case 1 << 3:
		return spdmAsymKey{rsaBits: 3072, pss: true}, true
	case 1 << 4:
		return spdmAsymKey{curve: elliptic.P256()}, true
	case 1 << 5:
		return spdmAsymKey{rsaBits: 4096}, true
	case 1 << 6:
		return spdmAsymKey{rsaBits: 4096, pss: true}, true
	case 1 << 7:
		return spdmAsymKey{curve: elliptic.P384()}, true
	case 1 << 8:
		return spdmAsymKey{curve: elliptic.P521()}, true
	}
	return spdmAsymKey{}, false
}

func spdmHashOf(algo uint32) crypto.Hash {
	switch algo {
	case 1 << 0:
		return crypto.SHA256
	case 1 << 1:
		return crypto.SHA384
	case 1 << 2:
		return crypto.SHA512
	}
	return 0
}

func spdmDigest(h crypto.Hash, data []byte) []byte {
	d := h.New()
	d.Write(data)
	return d.Sum(nil)
}

// verifySPDMEvidence checks that the measurement report in evidence is
// signed by the leaf of its certificate chain:
//
//   - the chain is a uint16 length (little endian, the chain's own), two
//     reserved bytes, the root hash and DER certificates, each signed by
//     the one before it, which must be authorized to issue it; a
//     self-signed first certificate hashes to the root hash; the leaf's
//     key fits BaseAsymAlgo;
//   - the signature covers L1, the GET_MEASUREMENTS request and the
//     MEASUREMENTS response less its signature, preceded at SPDM 1.2 by
//     VCA. SPDM 1.1 signs hash(L1); 1.2 signs hash(M), M being the signing
//     prefix and hash(L1).
//
// Whether the chain's root is the vendor's is not decided here: the
// verifier of the report holds the vendor's root certificate and checks
// it. A refusal never matches ErrGPUReportUnsupported.
func verifySPDMEvidence(version byte, evidence *spdmEvidence) error {
	h := spdmHashOf(evidence.BaseHashAlgo)
	key, ok := spdmAsymKeyOf(evidence.BaseAsymAlgo)
	sigSize := spdmSignatureSize(evidence.BaseAsymAlgo)
	if h == 0 || !ok || sigSize == 0 {
		return &MessageError{Msg: "SPDM evidence selects an algorithm this host does not verify"}
	}
	leaf, err := spdmChainLeaf(evidence.CertificateChain, h)
	if err != nil {
		return err
	}
	resp := evidence.MeasurementsResponse
	if len(resp) < sigSize {
		return &MessageError{Msg: "SPDM MEASUREMENTS response is shorter than its signature"}
	}
	split := len(resp) - sigSize
	var l1 []byte
	if version >= 0x12 {
		l1 = append(l1, evidence.VCA...)
	}
	l1 = append(append(l1, evidence.MeasurementsRequest...), resp[:split]...)
	digest := spdmDigest(h, l1)
	if version >= 0x12 {
		digest = spdmDigest(h, append(spdmSigningPrefix(version), digest...))
	}
	return spdmVerifySignature(leaf.PublicKey, key, h, digest, resp[split:])
}

// spdmSigningPrefix is the SPDM 1.2 combined signing prefix of a
// MEASUREMENTS signature: "dmtf-spdm-v<major>.<minor>.*" four times, zero
// bytes and the signing context, spdmSigningPrefixSize bytes in all.
func spdmSigningPrefix(version byte) []byte {
	tag := "dmtf-spdm-v" + strconv.Itoa(int(version>>4)) + "." + strconv.Itoa(int(version&0x0f)) + ".*"
	prefix := make([]byte, 0, spdmSigningPrefixSize)
	for range 4 {
		prefix = append(prefix, tag...)
	}
	prefix = append(prefix, make([]byte, spdmSigningPrefixSize-len(prefix)-len(spdmMeasurementsContext))...)
	return append(prefix, spdmMeasurementsContext...)
}

// spdmChainLeaf checks an SPDM certificate chain and returns its leaf.
func spdmChainLeaf(chain []byte, h crypto.Hash) (*x509.Certificate, error) {
	header := 4 + h.Size()
	if len(chain) < header {
		return nil, &MessageError{Msg: "SPDM certificate chain is shorter than its header"}
	}
	if declared := int(binary.LittleEndian.Uint16(chain)); declared != len(chain) {
		return nil, &MessageError{Msg: "SPDM certificate chain declares " + strconv.Itoa(declared) + " bytes and holds " + strconv.Itoa(len(chain))}
	}
	certs, err := x509.ParseCertificates(chain[header:])
	if err != nil {
		return nil, &WrappedError{Msg: "SPDM certificate chain does not parse", Err: err}
	}
	if len(certs) == 0 {
		return nil, &MessageError{Msg: "SPDM certificate chain holds no certificate"}
	}
	for i := 1; i < len(certs); i++ {
		if err := spdmCheckIssuer(certs, i-1); err != nil {
			return nil, &WrappedError{Msg: "SPDM certificate " + strconv.Itoa(i) + " is not issued by the one before it", Err: err}
		}
	}
	first := certs[0]
	if bytes.Equal(first.RawIssuer, first.RawSubject) && first.CheckSignature(first.SignatureAlgorithm, first.RawTBSCertificate, first.Signature) == nil {
		if !bytes.Equal(spdmDigest(h, first.Raw), chain[4:header]) {
			return nil, &MessageError{Msg: "SPDM certificate chain's root hash is not the digest of its root certificate"}
		}
	}
	return certs[len(certs)-1], nil
}

// spdmCheckIssuer checks that certs[i] signed certs[i+1] and was authorized
// to: it is a CA, its key usage (if it states one) allows signing
// certificates, and no more intermediates follow it than its path length
// constraint allows (RFC 5280 sec. 6.1.4; the last certificate and
// self-issued ones do not count).
func spdmCheckIssuer(certs []*x509.Certificate, i int) error {
	issuer := certs[i]
	if !issuer.BasicConstraintsValid || !issuer.IsCA {
		return &MessageError{Msg: "the issuer is not a certificate authority"}
	}
	if err := certs[i+1].CheckSignatureFrom(issuer); err != nil {
		return err
	}
	if issuer.MaxPathLen < 0 {
		return nil
	}
	below := 0
	for _, c := range certs[i+1 : len(certs)-1] {
		if !bytes.Equal(c.RawIssuer, c.RawSubject) {
			below++
		}
	}
	if below > issuer.MaxPathLen {
		return &MessageError{Msg: "the issuer's path length constraint is exceeded"}
	}
	return nil
}

// spdmVerifySignature checks sig over digest with the leaf key pub, which
// must be of the kind and size key names.
func spdmVerifySignature(pub any, key spdmAsymKey, h crypto.Hash, digest, sig []byte) error {
	if key.curve != nil {
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != key.curve {
			return &MessageError{Msg: "SPDM leaf key is not an ECDSA " + key.curve.Params().Name + " key"}
		}
		half := len(sig) / 2
		r, s := new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:])
		if !ecdsa.Verify(ec, digest, r, s) {
			return &MessageError{Msg: "SPDM measurement signature does not verify"}
		}
		return nil
	}
	rk, ok := pub.(*rsa.PublicKey)
	if !ok || rk.N.BitLen() != key.rsaBits {
		return &MessageError{Msg: "SPDM leaf key is not an RSA " + strconv.Itoa(key.rsaBits) + " key"}
	}
	var err error
	if key.pss {
		err = rsa.VerifyPSS(rk, h, digest, sig, &rsa.PSSOptions{SaltLength: h.Size(), Hash: h})
	} else {
		err = rsa.VerifyPKCS1v15(rk, h, digest, sig)
	}
	if err != nil {
		return &WrappedError{Msg: "SPDM measurement signature does not verify", Err: err}
	}
	return nil
}
