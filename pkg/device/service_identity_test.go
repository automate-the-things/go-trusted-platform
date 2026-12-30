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

package device

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// identityFields names the enrolled identity besides the serial.
var identityFields = []struct {
	name  string
	value func(*entities.Device) *string
}{
	{"ek_cert", func(d *entities.Device) *string { return &d.EKCert }},
	{"attest_cert", func(d *entities.Device) *string { return &d.AttestCert }},
	{"idevid_cert", func(d *entities.Device) *string { return &d.IDevIDCert }},
	{"attest_pub", func(d *entities.Device) *string { return &d.AttestPub }},
	{"signing_pub", func(d *entities.Device) *string { return &d.SigningPub }},
}

// enrolledBoundDevice is a device whose whole identity is recorded and whose
// network port an activation has confirmed.
func enrolledBoundDevice(t *testing.T) (*entities.Device, Registration) {
	t.Helper()
	reg := fullRegistration(t)
	dev := &entities.Device{ID: 501, NetworkPortID: "tap-501"}
	reg.apply(dev, time.Now().UTC())
	return dev, reg
}

// ordinaryWrites are the two writes that carry a request's fields.
func ordinaryWrites(service *Service) map[string]func(context.Context, *entities.Device) error {
	return map[string]func(context.Context, *entities.Device) error{
		"create": service.Create, "update": service.Update,
	}
}

// TestService_BoundDeviceKeepsItsAttestationIdentity: a request that names
// another value for any part of the enrolled identity is refused with the
// record unchanged, one that omits or repeats the identity keeps it.
func TestService_BoundDeviceKeepsItsAttestationIdentity(t *testing.T) {
	service, err := NewService(testServiceDatastore(t))
	require.NoError(t, err)
	ctx := context.Background()
	dev, _ := enrolledBoundDevice(t)
	require.NoError(t, service.Save(ctx, dev))

	for verb, write := range ordinaryWrites(service) {
		before, err := service.Get(ctx, dev.ID)
		require.NoError(t, err)
		for _, field := range identityFields {
			t.Run(verb+", another "+field.name, func(t *testing.T) {
				request := &entities.Device{ID: dev.ID, Serial: dev.Serial, Model: "new"}
				*field.value(request) = "other"
				err := write(ctx, request)
				assert.Equal(t, boundIdentityError{deviceID: dev.ID, field: field.name, networkPortID: "tap-501"}, err)
				after, err := service.Get(ctx, dev.ID)
				require.NoError(t, err)
				assert.Equal(t, before, after)
			})
		}
		for name, repeated := range map[string]bool{"omitted": false, "repeated": true} {
			t.Run(verb+", identity "+name, func(t *testing.T) {
				request := &entities.Device{ID: dev.ID, Serial: dev.Serial, Model: verb + name}
				for _, field := range identityFields {
					if repeated {
						*field.value(request) = *field.value(before)
					}
				}
				require.NoError(t, write(ctx, request))
				after, err := service.Get(ctx, dev.ID)
				require.NoError(t, err)
				assert.Equal(t, verb+name, after.Model)
				for _, field := range identityFields {
					assert.Equal(t, *field.value(before), *field.value(after), field.name)
				}
			})
		}
	}
}

// TestService_AttestationIdentityIsAddedByEnrollmentOnly: a request adds no
// attestation value to a bound record that lacks it, the enrollment write does.
func TestService_AttestationIdentityIsAddedByEnrollmentOnly(t *testing.T) {
	service, err := NewService(testServiceDatastore(t))
	require.NoError(t, err)
	ctx := context.Background()
	bare := &entities.Device{ID: 502, Serial: "SN-502", EKCert: "ek-502", NetworkPortID: "tap-502"}
	require.NoError(t, service.Save(ctx, bare))

	for _, field := range identityFields {
		if field.name == "ek_cert" {
			continue
		}
		for verb, write := range ordinaryWrites(service) {
			request := &entities.Device{ID: 502, Serial: "SN-502"}
			*field.value(request) = "first"
			assert.Equal(t, boundIdentityError{deviceID: 502, field: field.name, networkPortID: "tap-502"},
				write(ctx, request), verb)
			stored, err := service.Get(ctx, 502)
			require.NoError(t, err)
			assert.Empty(t, *field.value(stored), verb+" "+field.name)
		}
		enrolled := &entities.Device{ID: 502}
		*field.value(enrolled) = "first"
		require.NoError(t, service.updateEnrolled(ctx, enrolled))
		stored, err := service.Get(ctx, 502)
		require.NoError(t, err)
		assert.Equal(t, "first", *field.value(stored), field.name)
	}
}

// TestService_UnboundDeviceIdentityIsEditable: the identity is held only while
// the record has a network port.
func TestService_UnboundDeviceIdentityIsEditable(t *testing.T) {
	service, err := NewService(testServiceDatastore(t))
	require.NoError(t, err)
	ctx := context.Background()
	dev, _ := enrolledBoundDevice(t)
	dev.NetworkPortID = ""
	require.NoError(t, service.Save(ctx, dev))

	for _, field := range identityFields {
		request := &entities.Device{ID: dev.ID}
		*field.value(request) = "other"
		require.NoError(t, service.Update(ctx, request))
		stored, err := service.Get(ctx, dev.ID)
		require.NoError(t, err)
		assert.Equal(t, "other", *field.value(stored), field.name)
	}
}

// TestService_BoundDeviceCertificatesCompareByDER: the line endings of a
// certificate's text do not make it another certificate.
func TestService_BoundDeviceCertificatesCompareByDER(t *testing.T) {
	service, err := NewService(testServiceDatastore(t))
	require.NoError(t, err)
	ctx := context.Background()
	other := EncodeCertificatePEM(selfSignedTestCert(t, "other"))
	crlf := func(text string) string { return strings.ReplaceAll(text, "\n", "\r\n") }

	for _, storedCRLF := range []bool{false, true} {
		dev, _ := enrolledBoundDevice(t)
		if storedCRLF {
			dev.EKCert, dev.AttestCert, dev.IDevIDCert = crlf(dev.EKCert), crlf(dev.AttestCert), crlf(dev.IDevIDCert)
		}
		require.NoError(t, service.Save(ctx, dev))
		for verb, write := range ordinaryWrites(service) {
			for _, field := range identityFields[:3] {
				stored := *field.value(dev)
				given := crlf(stored)
				if storedCRLF {
					given = strings.ReplaceAll(stored, "\r\n", "\n")
				}
				require.NotEqual(t, stored, given)

				request := &entities.Device{ID: dev.ID, Serial: dev.Serial}
				*field.value(request) = given
				require.NoError(t, write(ctx, request), verb+" "+field.name)
				after, err := service.Get(ctx, dev.ID)
				require.NoError(t, err)
				assert.Equal(t, stored, *field.value(after), "the stored encoding stays")

				request = &entities.Device{ID: dev.ID, Serial: dev.Serial}
				*field.value(request) = other
				assert.Equal(t, boundIdentityError{deviceID: dev.ID, field: field.name, networkPortID: "tap-501"},
					write(ctx, request), verb+" "+field.name)
			}
		}
	}
}

// TestSameCertificates covers values that are not one plain certificate.
func TestSameCertificates(t *testing.T) {
	first := EncodeCertificatePEM(selfSignedTestCert(t, "first"))
	second := EncodeCertificatePEM(selfSignedTestCert(t, "second"))
	key := strings.ReplaceAll(first, "CERTIFICATE", "PUBLIC KEY")

	assert.True(t, sameCertificates(first+second, first+"\r\n"+second))
	assert.False(t, sameCertificates(first+second, first), "a chain is not its first certificate")
	assert.False(t, sameCertificates(first+second, second+first))
	assert.False(t, sameCertificates(first, first+"trailing"), "a value that does not decode is compared as text")
	assert.True(t, sameCertificates("ek-403", " ek-403\n"))
	assert.False(t, sameCertificates("ek-403", "ek-404"))
	assert.False(t, sameCertificates("", first))
	assert.False(t, sameCertificates(first, key), "another block type is no certificate")
}

// TestRegister_RenewsTheAttestationIdentityOfABoundDevice: an enrollment for
// the serial of a device with a network port records the new attestation
// identity and keeps the port; one that proves another EK is refused.
func TestRegister_RenewsTheAttestationIdentityOfABoundDevice(t *testing.T) {
	service, err := NewService(testServiceDatastore(t))
	require.NoError(t, err)
	ctx := context.Background()
	dev, first := enrolledBoundDevice(t)
	require.NoError(t, service.Save(ctx, dev))

	renewed := fullRegistration(t)
	renewed.EKCertPEM = first.EKCertPEM
	renewed.AttestPub, renewed.SigningPub = []byte{0x00, 0x23, 0x03}, []byte{0x00, 0x23, 0x04}
	result, err := Register(ctx, service, renewed, time.Now().UTC())
	require.NoError(t, err)
	assert.False(t, result.Created)

	stored, err := service.Get(ctx, dev.ID)
	require.NoError(t, err)
	assert.Equal(t, renewed.AttestCertPEM, stored.AttestCert)
	assert.Equal(t, renewed.IDevIDCertPEM, stored.IDevIDCert)
	assert.Equal(t, hex.EncodeToString(renewed.AttestPub), stored.AttestPub)
	assert.Equal(t, hex.EncodeToString(renewed.SigningPub), stored.SigningPub)
	assert.Equal(t, first.EKCertPEM, stored.EKCert)
	assert.Equal(t, "tap-501", stored.NetworkPortID)

	_, err = Register(ctx, service, fullRegistration(t), time.Now().UTC())
	var identityErr boundIdentityError
	require.ErrorAs(t, err, &identityErr)
	assert.Equal(t, "ek_cert", identityErr.field)
	after, err := service.Get(ctx, dev.ID)
	require.NoError(t, err)
	assert.Equal(t, stored, after)
}

// suspendingDevices suspends the device after the recorder has read it.
type suspendingDevices struct{ *Service }

func (d suspendingDevices) Get(ctx context.Context, id uint64) (*entities.Device, error) {
	read, err := d.Service.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	newer := *read
	newer.State, newer.StateReason = entities.DeviceStateSuspended, "operator"
	return read, d.Save(ctx, &newer)
}

// TestAttestCertRecorder_RecordsOntoABoundDevice: the recorder writes the
// verified certificate onto a record with a network port, and only that: a
// state change since the read stays.
func TestAttestCertRecorder_RecordsOntoABoundDevice(t *testing.T) {
	f := newRecorderFixture(t)
	f.device.NetworkPortID, f.device.State = "tap-42", entities.DeviceStateActivated
	require.NoError(t, f.devices.Save(f.ctx, f.device))
	cert := f.ca.issue(t, "SuperMicro X10-SN0042", "Test Org", &f.iak.PublicKey, restrictedPolicies)
	f.ca.store["SuperMicro X10-SN0042"] = certPEM(cert)
	recorder, err := NewAttestCertRecorder(suspendingDevices{f.devices}, f.ca,
		WithAttestCertClock(func() time.Time { return attestCertTestNow }))
	require.NoError(t, err)

	rec, err := recorder.Record(f.ctx, f.device.ID, AttestCertRecordOptions{})
	require.NoError(t, err)
	assert.True(t, rec.Changed)
	stored := f.stored(t)
	assert.Equal(t, string(certPEM(cert)), stored.AttestCert)
	assert.Equal(t, "tap-42", stored.NetworkPortID)
	assert.Equal(t, entities.DeviceStateSuspended, stored.State)
	assert.Equal(t, "operator", stored.StateReason)
}
