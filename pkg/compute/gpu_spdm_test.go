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
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/bits"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// fakeDOEDevice is a device's configuration space with one DOE mailbox at
// offset, answering discovery from protocols and CMA/SPDM from spdm.
type fakeDOEDevice struct {
	mu        sync.Mutex
	offset    int64
	protocols []uint32
	spdm      func(req []byte) []byte
	errStatus bool
	out       []uint32
	in        []uint32
	closed    bool

	// lengthDelta is added to the length a response object declares, so
	// it declares more (truncated) or fewer (overlong) DWs than it holds.
	lengthDelta int
	// errAfter sets the Error status once that many response DWs have
	// been read (0: never); an abort clears it.
	errAfter int
	reads    int
	midError bool
}

func (d *fakeDOEDevice) ReadAt(p []byte, off int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var v uint32
	switch off - d.offset {
	case doeStatus:
		if len(d.in) > 0 {
			v |= doeStatusReady
		}
		if d.errStatus || d.midError {
			v |= doeStatusError
		}
	case doeReadMbox:
		if len(d.in) > 0 {
			v = d.in[0]
		}
	}
	binary.LittleEndian.PutUint32(p, v)
	return len(p), nil
}

func (d *fakeDOEDevice) WriteAt(p []byte, off int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := binary.LittleEndian.Uint32(p)
	switch off - d.offset {
	case doeWriteMbox:
		d.out = append(d.out, v)
	case doeReadMbox:
		if len(d.in) > 0 {
			d.in = d.in[1:]
		}
		d.reads++
		if d.errAfter > 0 && d.reads == d.errAfter {
			d.midError = true
		}
	case doeControl:
		if v&doeControlAbrt != 0 {
			d.out, d.in, d.midError = nil, nil, false
		}
		if v&doeControlGo != 0 {
			d.respond()
		}
	}
	return len(p), nil
}

func (d *fakeDOEDevice) Close() error {
	d.closed = true
	return nil
}

func (d *fakeDOEDevice) respond() {
	header := d.out[0]
	payload := make([]byte, 0, 4*len(d.out))
	for _, dw := range d.out[2:] {
		payload = binary.LittleEndian.AppendUint32(payload, dw)
	}
	d.out = nil
	var resp []byte
	switch {
	case header == doeVendorPCISIG|doeTypeDiscovery<<16:
		index := int(payload[0])
		entry := d.protocols[index]
		if index+1 < len(d.protocols) {
			entry |= uint32(index+1) << 24
		}
		resp = binary.LittleEndian.AppendUint32(nil, entry)
	case header == doeVendorPCISIG|doeTypeCMASPDM<<16 && d.spdm != nil:
		resp = d.spdm(payload)
	default:
		return
	}
	for len(resp)%4 != 0 {
		resp = append(resp, 0)
	}
	// A response object queues behind any DWs not read, as a mailbox
	// that is not aborted keeps them.
	d.in = append(d.in, header, uint32(doeHeaderDW+len(resp)/4+d.lengthDelta))
	for i := 0; i < len(resp); i += 4 {
		d.in = append(d.in, binary.LittleEndian.Uint32(resp[i:]))
	}
}

// fakeSPDMResponder answers an SPDM requester the way a GPU's responder
// does, signing with ECDSA P-384 over SHA-384.
type fakeSPDMResponder struct {
	versions []uint16
	flags    uint32
	slotMask byte
	chain    []byte
	record   []byte
	errorOn  byte
	nonce    []byte
}

const (
	fakeSPDMAsym = 1 << 7
	fakeSPDMHash = 1 << 1
)

func newFakeSPDMResponder() *fakeSPDMResponder {
	return &fakeSPDMResponder{
		versions: []uint16{0x1000, 0x1100, 0x1200},
		flags:    spdmCapCert | spdmCapMeasSigned,
		slotMask: 0x06,
		chain:    bytes.Repeat([]byte("certificate chain "), 200),
		record:   []byte("measurement block: firmware digest"),
	}
}

func (r *fakeSPDMResponder) handle(req []byte) []byte {
	v := req[0]
	if req[1] == r.errorOn {
		return []byte{v, spdmError, 0x01, 0}
	}
	switch req[1] {
	case spdmGetVersion:
		resp := []byte{0x10, spdmVersion, 0, 0, 0, byte(len(r.versions))}
		for _, e := range r.versions {
			resp = binary.LittleEndian.AppendUint16(resp, e)
		}
		return resp
	case spdmGetCapabilities:
		resp := []byte{v, spdmCapabilities, 0, 0, 0, 0, 0, 0}
		resp = binary.LittleEndian.AppendUint32(resp, r.flags)
		if v >= 0x12 {
			resp = binary.LittleEndian.AppendUint32(resp, spdmMaxMessage)
			resp = binary.LittleEndian.AppendUint32(resp, spdmMaxMessage)
		}
		return resp
	case spdmNegotiateAlgorithms:
		resp := []byte{v, spdmAlgorithms, 0, 0}
		resp = binary.LittleEndian.AppendUint16(resp, 36)
		resp = append(resp, 0x01, 0)
		resp = binary.LittleEndian.AppendUint32(resp, 1<<2)
		resp = binary.LittleEndian.AppendUint32(resp, fakeSPDMAsym)
		resp = binary.LittleEndian.AppendUint32(resp, fakeSPDMHash)
		return append(resp, make([]byte, 16)...)
	case spdmGetDigests:
		resp := []byte{v, spdmDigests, 0, r.slotMask}
		return append(resp, make([]byte, 48*bits.OnesCount8(r.slotMask))...)
	case spdmGetCertificate:
		offset := int(binary.LittleEndian.Uint16(req[4:]))
		end := min(offset+int(binary.LittleEndian.Uint16(req[6:])), len(r.chain))
		resp := []byte{v, spdmCertificate, req[2], 0}
		resp = binary.LittleEndian.AppendUint16(resp, uint16(end-offset))
		resp = binary.LittleEndian.AppendUint16(resp, uint16(len(r.chain)-end))
		return append(resp, r.chain[offset:end]...)
	case spdmGetMeasurements:
		r.nonce = bytes.Clone(req[4 : 4+spdmNonceSize])
		resp := []byte{v, spdmMeasurements, 0, 0, 1, byte(len(r.record)), 0, 0}
		resp = append(resp, r.record...)
		resp = append(resp, bytes.Repeat([]byte{0xab}, spdmNonceSize)...)
		resp = append(resp, 3, 0, 'o', 'p', 'q')
		return append(resp, bytes.Repeat([]byte{0x5a}, 96)...)
	}
	return []byte{v, spdmError, 0x07, 0}
}

// doeGPU is a fake GPU with a DOE mailbox (after an AER capability) and
// the configuration space opener that reaches it.
func doeGPU(address string, device *fakeDOEDevice) (fakePCIDevice, func(string) (pciConfigSpace, error)) {
	gpu := gpuDevice(address)
	gpu.config = pciConfig(0x0001, pciExtCapIDDOE)
	device.offset = pciExtCapOffset + 0x40
	return gpu, func(string) (pciConfigSpace, error) { return device, nil }
}

func spdmDevice(responder *fakeSPDMResponder) *fakeDOEDevice {
	return &fakeDOEDevice{
		protocols: []uint32{doeVendorPCISIG, doeVendorPCISIG | doeTypeCMASPDM<<16},
		spdm:      responder.handle,
	}
}

func TestPCIGPUAttestor_CollectsSPDMReport(t *testing.T) {
	for name, tc := range map[string]struct {
		versions []uint16
		want     string
	}{
		"SPDM 1.2": {versions: []uint16{0x1000, 0x1100, 0x1200, 0x1300}, want: "1.2"},
		"SPDM 1.1": {versions: []uint16{0x1000, 0x1100}, want: "1.1"},
	} {
		t.Run(name, func(t *testing.T) {
			responder := newFakeSPDMResponder()
			responder.versions = tc.versions
			device := spdmDevice(responder)
			gpu, open := doeGPU("0000:01:00.0", device)
			root, _ := fakeSysfs(t, gpu)
			attestor := &PCIGPUAttestor{SysfsRoot: root, openConfig: open}
			nonce := bytes.Repeat([]byte{0x11}, gpuNonceSize)

			report, err := attestor.Report(context.Background(), GPUInventory{Address: "0000:01:00.0"}, nonce)
			require.NoError(t, err)

			assert.Equal(t, GPUReportFormatSPDM, report.Format)
			assert.Equal(t, nonce, report.Nonce)
			assert.Equal(t, nonce, responder.nonce, "the device signs over the report's nonce")
			assert.True(t, device.closed, "the configuration space is closed after collection")
			var evidence SPDMEvidence
			require.NoError(t, json.Unmarshal(report.Evidence, &evidence))
			assert.Equal(t, tc.want, evidence.Version)
			assert.Equal(t, uint8(1), evidence.Slot, "the lowest provisioned slot signs")
			assert.Equal(t, uint32(fakeSPDMAsym), evidence.BaseAsymAlgo)
			assert.Equal(t, uint32(fakeSPDMHash), evidence.BaseHashAlgo)
			assert.Equal(t, responder.chain, evidence.CertificateChain, "the whole chain, read in chunks")
			assert.Equal(t, []byte{0x10, spdmGetVersion, 0, 0}, evidence.VCA[:4])
			assert.Equal(t, nonce, evidence.MeasurementsRequest[4:4+spdmNonceSize])
			assert.Len(t, evidence.MeasurementsResponse, 8+len(responder.record)+spdmNonceSize+2+3+96, "the response, less the mailbox padding")
		})
	}
}

func TestPCIGPUAttestor_ReportSupportFromDeviceProtocol(t *testing.T) {
	noSPDM := &fakeDOEDevice{protocols: []uint32{doeVendorPCISIG, 0x1234 | 0x05<<16}}
	noMeas := newFakeSPDMResponder()
	noMeas.flags = spdmCapCert
	unsigned := newFakeSPDMResponder()
	unsigned.flags = spdmCapCert | 1<<3
	v10 := newFakeSPDMResponder()
	v10.versions = []uint16{0x1000}
	noCert := newFakeSPDMResponder()
	noCert.flags = spdmCapMeasSigned
	noSlot := newFakeSPDMResponder()
	noSlot.slotMask = 0
	refused := newFakeSPDMResponder()
	refused.errorOn = spdmGetMeasurements
	for name, tc := range map[string]struct {
		device *fakeDOEDevice
		want   error
	}{
		"mailbox without SPDM":        {device: noSPDM, want: ErrGPUReportUnsupported},
		"SPDM without measurements":   {device: spdmDevice(noMeas), want: ErrGPUReportUnsupported},
		"SPDM unsigned measurements":  {device: spdmDevice(unsigned), want: ErrGPUReportUnsupported},
		"no common SPDM version":      {device: spdmDevice(v10), want: ErrGPUReportUnavailable},
		"signed without certificates": {device: spdmDevice(noCert), want: ErrGPUReportUnavailable},
		"no provisioned slot":         {device: spdmDevice(noSlot), want: ErrGPUReportUnavailable},
		"measurements refused":        {device: spdmDevice(refused)},
		"mailbox error":               {device: &fakeDOEDevice{errStatus: true}},
	} {
		t.Run(name, func(t *testing.T) {
			gpu, open := doeGPU("0000:01:00.0", tc.device)
			root, _ := fakeSysfs(t, gpu)
			attestor := &PCIGPUAttestor{SysfsRoot: root, openConfig: open}

			report, err := attestor.Report(context.Background(), GPUInventory{Address: "0000:01:00.0"}, make([]byte, gpuNonceSize))

			assert.Nil(t, report)
			require.Error(t, err)
			if tc.want != nil {
				assert.ErrorIs(t, err, tc.want)
			}
			if tc.want != ErrGPUReportUnsupported {
				assert.NotErrorIs(t, err, ErrGPUReportUnsupported, "a device with a report is never recorded unsupported")
			}
		})
	}
}

func TestPCIGPUAttestor_OpenFailureIsUnavailable(t *testing.T) {
	gpu, _ := doeGPU("0000:01:00.0", &fakeDOEDevice{})
	root, _ := fakeSysfs(t, gpu)
	denied := errors.New("permission denied")
	attestor := &PCIGPUAttestor{SysfsRoot: root, openConfig: func(string) (pciConfigSpace, error) { return nil, denied }}

	_, err := attestor.Report(context.Background(), GPUInventory{Address: "0000:01:00.0"}, make([]byte, gpuNonceSize))

	assert.ErrorIs(t, err, ErrGPUReportUnavailable)
	assert.ErrorIs(t, err, denied)
}

// TestCreateWithSpec_DefaultAttestorCollectsSPDMReport proves the
// orchestrator's default attestor puts a GPU's signed report in the unit's
// manifest.
func TestCreateWithSpec_DefaultAttestorCollectsSPDMReport(t *testing.T) {
	responder := newFakeSPDMResponder()
	gpu, open := doeGPU("0000:01:00.0", spdmDevice(responder))
	orch := newGPUOrchestrator(t, gpu)
	orch.gpuAttestor = nil
	orch.openGPUConfig = open

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"01:00.0"}})
	require.NoError(t, err)

	require.Len(t, inst.GPUs, 1)
	assert.Equal(t, GPUReportCollected, inst.GPUs[0].ReportStatus)
	require.NotNil(t, inst.GPUs[0].Report)
	assert.Equal(t, GPUReportFormatSPDM, inst.GPUs[0].Report.Format)
	assert.Equal(t, responder.nonce, inst.GPUs[0].Report.Nonce)
}

func TestSPDMNegotiate_RefusesMalformedAlgorithmsLength(t *testing.T) {
	for name, declared := range map[string]uint16{
		"zero":                  0,
		"four":                  4,
		"one under the minimum": 35,
		"larger than received":  37,
		"far larger than sent":  0xffff,
	} {
		t.Run(name, func(t *testing.T) {
			responder := newFakeSPDMResponder()
			requester := &spdmRequester{send: func(_ context.Context, req []byte) ([]byte, error) {
				resp := responder.handle(req)
				if req[1] == spdmNegotiateAlgorithms {
					binary.LittleEndian.PutUint16(resp[4:], declared)
				}
				return resp, nil
			}}

			var err error
			require.NotPanics(t, func() { err = requester.negotiate(context.Background()) })

			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrGPUReportUnsupported)
		})
	}
}

func TestDOEExchange_RefusesTruncatedAndOverlongObjects(t *testing.T) {
	for name, tc := range map[string]struct {
		lengthDelta int
		errAfter    int
	}{
		"truncated object":             {lengthDelta: 2},
		"overlong object":              {lengthDelta: -1},
		"error while the object reads": {errAfter: 2},
	} {
		t.Run(name, func(t *testing.T) {
			device := &fakeDOEDevice{
				protocols:   []uint32{doeVendorPCISIG, doeVendorPCISIG | doeTypeCMASPDM<<16},
				lengthDelta: tc.lengthDelta,
				errAfter:    tc.errAfter,
			}
			mailbox := &doeMailbox{config: device}

			_, err := mailbox.exchange(context.Background(), doeVendorPCISIG, doeTypeDiscovery, []byte{0, 0, 0, 0})
			require.Error(t, err)

			device.lengthDelta, device.errAfter = 0, 0
			resp, err := mailbox.exchange(context.Background(), doeVendorPCISIG, doeTypeDiscovery, []byte{1, 0, 0, 0})
			require.NoError(t, err, "the next exchange on the mailbox starts clean")
			assert.Equal(t, binary.LittleEndian.AppendUint32(nil, doeVendorPCISIG|doeTypeCMASPDM<<16), resp)
		})
	}
}

// twoMailboxDevice is a configuration space with two DOE mailboxes, 0x40
// apart after an AER capability, each answered by its own fake device.
type twoMailboxDevice struct {
	first, second *fakeDOEDevice
	closed        bool
}

func (d *twoMailboxDevice) target(off int64) *fakeDOEDevice {
	if off >= d.second.offset {
		return d.second
	}
	return d.first
}

func (d *twoMailboxDevice) ReadAt(p []byte, off int64) (int, error) {
	return d.target(off).ReadAt(p, off)
}

func (d *twoMailboxDevice) WriteAt(p []byte, off int64) (int, error) {
	return d.target(off).WriteAt(p, off)
}

func (d *twoMailboxDevice) Close() error {
	d.closed = true
	return nil
}

func TestPCIGPUAttestor_ContinuesPastAResponderWithoutReports(t *testing.T) {
	unsigned := newFakeSPDMResponder()
	unsigned.flags = spdmCapCert
	for name, tc := range map[string]struct {
		second  *fakeSPDMResponder
		collect bool
	}{
		"the second mailbox has reports": {second: newFakeSPDMResponder(), collect: true},
		"neither mailbox has reports":    {second: unsigned},
	} {
		t.Run(name, func(t *testing.T) {
			first := newFakeSPDMResponder()
			first.flags = spdmCapCert
			device := &twoMailboxDevice{first: spdmDevice(first), second: spdmDevice(tc.second)}
			device.first.offset = pciExtCapOffset + 0x40
			device.second.offset = pciExtCapOffset + 0x80
			gpu := gpuDevice("0000:01:00.0")
			gpu.config = pciConfig(0x0001, pciExtCapIDDOE, pciExtCapIDDOE)
			root, _ := fakeSysfs(t, gpu)
			attestor := &PCIGPUAttestor{SysfsRoot: root, openConfig: func(string) (pciConfigSpace, error) { return device, nil }}
			nonce := bytes.Repeat([]byte{0x22}, gpuNonceSize)

			report, err := attestor.Report(context.Background(), GPUInventory{Address: "0000:01:00.0"}, nonce)

			assert.True(t, device.closed)
			if !tc.collect {
				assert.Nil(t, report)
				assert.ErrorIs(t, err, ErrGPUReportUnsupported, "unsupported only after every mailbox")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, nonce, tc.second.nonce, "the second mailbox's responder signs")
			assert.Nil(t, first.nonce)
			assert.Equal(t, nonce, report.Nonce)
		})
	}
}
