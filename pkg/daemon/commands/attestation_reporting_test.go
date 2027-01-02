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

package commands

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/reporting"
	attestationsvc "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/service"
	attestationstore "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/store"
	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// fakeDevices is a minimal device.DeviceService for the wiring adapters.
type fakeDevices struct {
	byID    map[uint64]*entities.Device
	getErr  error
	pageErr error
}

func (f *fakeDevices) Create(context.Context, *entities.Device) error { return nil }
func (f *fakeDevices) Save(context.Context, *entities.Device) error   { return nil }
func (f *fakeDevices) Delete(context.Context, *entities.Device) error { return nil }
func (f *fakeDevices) Update(context.Context, *entities.Device) error { return nil }
func (f *fakeDevices) Count(context.Context) (int, error)             { return len(f.byID), nil }
func (f *fakeDevices) Get(_ context.Context, id uint64) (*entities.Device, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	d, ok := f.byID[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return d, nil
}
func (f *fakeDevices) FindBySerial(_ context.Context, serial string) (*entities.Device, error) {
	for _, d := range f.byID {
		if d.Serial == serial {
			return d, nil
		}
	}
	return nil, errors.New("not found")
}
func (f *fakeDevices) FindByHostname(_ context.Context, host string) (*entities.Device, error) {
	for _, d := range f.byID {
		if d.Hostname == host {
			return d, nil
		}
	}
	return nil, errors.New("not found")
}
func (f *fakeDevices) Page(_ context.Context, q datastore.PageQuery) (datastore.PageResult[*entities.Device], error) {
	if f.pageErr != nil {
		return datastore.PageResult[*entities.Device]{}, f.pageErr
	}
	all := make([]*entities.Device, 0, len(f.byID))
	for id := uint64(1); id <= 10_000 && len(all) < len(f.byID); id++ {
		if d, ok := f.byID[id]; ok {
			all = append(all, d)
		}
	}
	start := (q.Page - 1) * q.PageSize
	if start > len(all) {
		start = len(all)
	}
	end := start + q.PageSize
	if end > len(all) {
		end = len(all)
	}
	return datastore.PageResult[*entities.Device]{Entities: all[start:end], Page: q.Page, PageSize: q.PageSize, Total: len(all)}, nil
}

type fakeProfiles struct {
	profile *entities.DeviceProfile
	err     error
}

func (f *fakeProfiles) FindProfileForDevice(context.Context, *entities.Device) (*entities.DeviceProfile, error) {
	return f.profile, f.err
}

func TestDeviceRecordsAdapter(t *testing.T) {
	devices := &fakeDevices{byID: map[uint64]*entities.Device{
		42: {ID: 42, Serial: "SN-42", Model: "X10", Hostname: "host-05-compute-01", LastHeartbeatAddr: "198.51.100.143:5"},
	}}
	a := &deviceRecordsAdapter{devices: devices, profiles: &fakeProfiles{profile: &entities.DeviceProfile{TLSServerName: "compute.example.internal"}}}
	rec, err := a.AddressRecord(context.Background(), " 42 ")
	require.NoError(t, err)
	assert.Equal(t, "host-05-compute-01", rec.Hostname)
	assert.Equal(t, "198.51.100.143:5", rec.HeartbeatAddr)
	assert.Equal(t, "compute.example.internal", rec.TLSServerName)

	_, err = a.AddressRecord(context.Background(), "not-a-number")
	var badID ErrCollectorDeviceID
	require.ErrorAs(t, err, &badID)
	assert.Contains(t, badID.Error(), "not-a-number")

	_, err = a.AddressRecord(context.Background(), "7")
	require.Error(t, err)

	// A profile lookup failure leaves the name empty rather than failing
	// the record: the FQDN is still a valid expectation.
	a = &deviceRecordsAdapter{devices: devices, profiles: &fakeProfiles{err: errors.New("no profile")}}
	rec, err = a.AddressRecord(context.Background(), "42")
	require.NoError(t, err)
	assert.Empty(t, rec.TLSServerName)
	a = &deviceRecordsAdapter{devices: devices}
	rec, err = a.AddressRecord(context.Background(), "42")
	require.NoError(t, err)
	assert.Empty(t, rec.TLSServerName)
}

func TestAttestableDevices_FiltersAndPages(t *testing.T) {
	byID := map[uint64]*entities.Device{}
	for i := uint64(1); i <= attestablePageSize+3; i++ {
		byID[i] = &entities.Device{ID: i, AttestPub: "pub", State: entities.DeviceStateActivated}
	}
	byID[2].AttestPub = ""                             // no anchor: skipped
	byID[7].AttestPub, byID[7].AttestCert = "", "cert" // certificate-only enrollment: kept
	byID[3].State = entities.DeviceStateRevoked        // revoked: skipped
	byID[4].State = entities.DeviceStateSuspended      // suspended: skipped
	byID[5].State = entities.DeviceStateQuarantined    // quarantined: kept
	byID[6].State = entities.DeviceStateRegistered     // registered: kept
	lister := &attestableDevices{devices: &fakeDevices{byID: byID}}
	ids, err := lister.AttestableDevices(context.Background())
	require.NoError(t, err)
	assert.Len(t, ids, attestablePageSize+3-3)
	assert.NotContains(t, ids, "2")
	assert.NotContains(t, ids, "3")
	assert.NotContains(t, ids, "4")
	assert.Contains(t, ids, "5")
	assert.Contains(t, ids, "6")
	assert.Contains(t, ids, "7", "a device enrolled with an attestation certificate but no bare key is attestable")
	assert.Contains(t, ids, "203")

	_, err = (&attestableDevices{devices: &fakeDevices{pageErr: errors.New("store down")}}).AttestableDevices(context.Background())
	require.Error(t, err)
	assert.False(t, attestable(nil))
}

func TestAttestedPeersAdapter(t *testing.T) {
	devices := &fakeDevices{byID: map[uint64]*entities.Device{
		1: {ID: 1, Hostname: "node-01", Serial: "SN-1"},
		2: {ID: 2, Hostname: "node-02.example.internal", Serial: "SN-2"},
		3: {ID: 3, Hostname: "node-03", Serial: "SN-3"},
	}}
	cache := reporting.NewCache(time.Hour)
	cache.Store(&reporting.Report{DeviceID: "1", Verified: true, CollectedAt: time.Now()})
	cache.Store(&reporting.Report{DeviceID: "2", Verified: false, CollectedAt: time.Now()})
	cache.Store(&reporting.Report{DeviceID: "3", Verified: true, CollectedAt: time.Now().Add(-2 * time.Hour)})
	a := &attestedPeersAdapter{devices: devices, reports: cache}

	att, ok := a.PeerAttestation([]string{"node-01.example.internal"})
	require.True(t, ok, "the bare IDevID label is matched from the FQDN")
	assert.True(t, att.Verified)
	assert.True(t, att.Fresh)

	att, ok = a.PeerAttestation([]string{"node-02.example.internal"})
	require.True(t, ok)
	assert.False(t, att.Verified)

	att, ok = a.PeerAttestation([]string{"sn-3"})
	assert.False(t, ok, "serial lookup is exact")
	att, ok = a.PeerAttestation([]string{"SN-3"})
	require.True(t, ok)
	assert.True(t, att.Verified)
	assert.False(t, att.Fresh)

	_, ok = a.PeerAttestation([]string{"unknown.example.internal"})
	assert.False(t, ok)
	_, ok = a.PeerAttestation(nil)
	assert.False(t, ok)

	// A known device with no report is "unknown", not "failed".
	devices.byID[9] = &entities.Device{ID: 9, Hostname: "node-09"}
	_, ok = a.PeerAttestation([]string{"node-09"})
	assert.False(t, ok)
}

func TestCollectorIdentityName(t *testing.T) {
	a := &app.App{}
	assert.Equal(t, "default", collectorIdentityName(a, nil))
	assert.Equal(t, "internal", collectorIdentityName(a, &config.CollectorConfig{Identity: " internal "}))
	a.WebServices = []*v1.Config{{Name: "public"}}
	assert.Equal(t, "public", collectorIdentityName(a, &config.CollectorConfig{}))
	assert.Nil(t, collectorPCRs(nil))
	assert.Equal(t, []int{0, 7}, collectorPCRs(&config.CollectorConfig{PCRs: []int{0, 7}}))
}

func TestCollectorTLSDialer_FailsClosedWithoutIdentity(t *testing.T) {
	_, err := collectorTLSDialer(&app.App{}, nil, quietLogger())
	var ident ErrCollectorIdentity
	require.ErrorAs(t, err, &ident)
	assert.Contains(t, ident.Error(), "certificate authority")
}

func TestCollectorAnchors_OperatorBundleThenPlatformAnchor(t *testing.T) {
	root := selfSignedCA(t, "root-ca.compute.example.io", true)
	bundle := writeCallerBundle(t, root)
	src, err := collectorAnchors(&app.App{}, &config.CollectorConfig{CAFile: bundle}, quietLogger())
	require.NoError(t, err)
	pool, err := src(context.Background(), reporting.Endpoint{Address: "192.0.2.1:9443"})
	require.NoError(t, err)
	require.NotNil(t, pool)
	assert.Len(t, pool.Subjects(), 1) //nolint:staticcheck // enumeration is the assertion

	_, err = collectorAnchors(&app.App{}, &config.CollectorConfig{CAFile: filepath.Join(t.TempDir(), "missing.pem")}, quietLogger())
	var ident ErrCollectorIdentity
	require.ErrorAs(t, err, &ident, "an unusable configured bundle is an error, never a fall-through")
	assert.Contains(t, ident.Error(), "missing.pem")

	_, err = collectorAnchors(&app.App{}, nil, quietLogger())
	require.ErrorAs(t, err, &ident, "no bundle and no TPM identity: fail closed")
	assert.Contains(t, ident.Error(), "collector.ca-file")
}

// TestCollectorAnchors_PlatformAnchorWithoutConfiguration is the control
// plane's case, which failed every 15 minutes with `trust: class "internal"
// is not configured`: with no collector.ca-file, a node's certificate is
// verified against the platform anchor — here the CA that issued the control
// plane's own IDevID — with no trust configuration at all.
func TestCollectorAnchors_PlatformAnchorWithoutConfiguration(t *testing.T) {
	platformRoot, platformKey := controlPlaneTestRoot(t)
	nodeCert := issueCollectorIdentity(t, platformRoot, platformKey, "host-05.example.internal")
	idevid := issueCollectorIdentity(t, platformRoot, platformKey, "cp.example.internal")
	a := &app.App{
		TPM: &collectorAnchorTPM{idevid: idevid},
		CA:  &collectorAnchorCA{root: platformRoot},
	}

	src, err := collectorAnchors(a, nil, quietLogger())
	require.NoError(t, err)
	pool, err := src(context.Background(), reporting.Endpoint{Address: "192.0.2.5:9443"})
	require.NoError(t, err)
	_, err = nodeCert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	assert.NoError(t, err, "a platform-issued node certificate must verify against the collector's anchor")
}

// collectorAnchorTPM serves the node's IDevID certificate.
type collectorAnchorTPM struct {
	xkmssdk.TrustedPlatformModule
	idevid *x509.Certificate
}

func (f *collectorAnchorTPM) IDevIDCertificate() (*x509.Certificate, error) { return f.idevid, nil }

// collectorAnchorCA resolves every certificate to the platform root.
type collectorAnchorCA struct {
	quicbaasca.CACertificateAuthority
	root *x509.Certificate
}

func (f *collectorAnchorCA) RootCertificate(*x509.Certificate) (*x509.Certificate, error) {
	return f.root, nil
}

func TestInitReportingCollector_OffOrUnbuildable(t *testing.T) {
	assert.Nil(t, initReportingCollector(context.Background(), quietLogger(), nil, nil, nil, nil))
	a := &app.App{}
	cfg := &daemon.Config{}
	assert.Nil(t, initReportingCollector(context.Background(), quietLogger(), a, cfg, nil, nil), "disabled by default")
	a.AttestationConfig.Reporting = &config.ReportingConfig{Enabled: true}
	assert.Nil(t, initReportingCollector(context.Background(), quietLogger(), a, cfg, nil, nil), "no device service")
	cfg.DeviceService = &fakeDevices{}
	assert.Nil(t, initReportingCollector(context.Background(), quietLogger(), a, cfg, nil, nil), "no CA: no identity, no collector")
}

// TestDeviceRecordsAdapter_ResolvesTheBoundProfile is the collector half of
// the #463 round trip over the real ProfileService: a device whose profile
// has no match rules — the installer-created shape — gets the profile's
// tls_server_name only once the profile is bound to the device's EK
// identity, and a rule-based profile still resolves for an unbound device.
// Dropping the bound branch from FindProfileForDevice must fail this test.
func TestDeviceRecordsAdapter_ResolvesTheBoundProfile(t *testing.T) {
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	profiles, err := device.NewProfileService(device.NewDatastore(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	certPEM := reportingTestEKCertPEM(t)
	dev := &entities.Device{ID: 970392025956353, Serial: "host-05-compute-01", Model: "SuperMicro X10", EKCert: certPEM}
	devices := &fakeDevices{byID: map[uint64]*entities.Device{dev.ID: dev, 2: {ID: 2, Serial: "host-01-edge-01", Model: "SuperMicro X10"}}}
	require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{ID: 4631, Name: "host-05", Role: entities.DeviceRoleWorker, TLSServerName: "compute.example.internal"}))
	a := &deviceRecordsAdapter{devices: devices, profiles: profiles}

	rec, err := a.AddressRecord(ctx, "970392025956353")
	require.NoError(t, err)
	assert.Empty(t, rec.TLSServerName, "before the assign no profile is bound to or matches the device")

	ekSerial, err := entities.EKSerialFromCertPEM(certPEM)
	require.NoError(t, err)
	require.NoError(t, profiles.AssignToDeviceWithEK(ctx, 4631, ekSerial, "", certPEM))

	rec, err = a.AddressRecord(ctx, "970392025956353")
	require.NoError(t, err)
	assert.Equal(t, "compute.example.internal", rec.TLSServerName, "the bound profile's name reaches the collector")

	require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{ID: 4632, Name: "gateways", Role: entities.DeviceRoleGateway, TLSServerName: "gw.example.internal",
		MatchRules: &entities.ProfileMatchRules{SerialPrefix: "HOST-01"}}))
	rec, err = a.AddressRecord(ctx, "2")
	require.NoError(t, err)
	assert.Equal(t, "gw.example.internal", rec.TLSServerName, "an unbound device still resolves through the match rules")
}

// reportingTestEKCertPEM returns a self-signed certificate standing in for a
// device's EK certificate.
func reportingTestEKCertPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(4630001), Subject: pkix.Name{CommonName: "ek"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// bufferLogger returns a platform logger whose records land in the returned
// buffer, so a test can assert which branch a void wiring helper took.
func bufferLogger() (*logging.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return logging.NewLogger(logging.LevelTrace, &buf), &buf
}

// dialerCA is the collector's platform CA: the anchor CA of the reporting
// tests plus the client certificate the dialer presents.
type dialerCA struct {
	collectorAnchorCA
	leaf    *x509.Certificate
	certErr error
}

func (c *dialerCA) TLSCertificate(context.Context, *xkmssdk.KeyAttributes) (tls.Certificate, error) {
	if c.certErr != nil {
		return tls.Certificate{}, c.certErr
	}
	return tls.Certificate{Certificate: [][]byte{c.leaf.Raw}}, nil
}

func (c *dialerCA) TrustedIntermediate() (*x509.Certificate, error) { return nil, nil }

// collectorApp is a control plane whose collector identity can be built: a
// TPM IDevID and a CA for the platform anchor, and a key for "default".
func collectorApp(t *testing.T, certErr error) *app.App {
	t.Helper()
	root, key := controlPlaneTestRoot(t)
	a := &app.App{
		TPM: &collectorAnchorTPM{idevid: issueCollectorIdentity(t, root, key, "cp.example.internal")},
		CA: &dialerCA{
			collectorAnchorCA: collectorAnchorCA{root: root},
			leaf:              issueCollectorIdentity(t, root, key, "collector.example.internal"),
			certErr:           certErr,
		},
		WebServiceKeyAttributes: map[string]*xkmssdk.KeyAttributes{"default": {}},
	}
	a.AttestationConfig.Reporting = &config.ReportingConfig{Enabled: true}
	return a
}

func TestCollectorTLSDialer_BuildsTheClientConfig(t *testing.T) {
	dial, err := collectorTLSDialer(collectorApp(t, nil), nil, quietLogger())
	require.NoError(t, err)

	cfg, err := dial(context.Background(), reporting.Endpoint{Address: "192.0.2.5:9443", ServerName: "host-05.example.internal"})
	require.NoError(t, err)
	assert.Equal(t, "host-05.example.internal", cfg.ServerName)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
	assert.NotNil(t, cfg.RootCAs, "the node certificate must be verified against the platform anchor")
	require.Len(t, cfg.Certificates, 1)
}

func TestCollectorTLSDialer_FailsClosed(t *testing.T) {
	t.Run("no key for the identity", func(t *testing.T) {
		a := collectorApp(t, nil)
		a.WebServiceKeyAttributes = nil
		_, err := collectorTLSDialer(a, &config.CollectorConfig{Identity: "collector"}, quietLogger())
		var ident ErrCollectorIdentity
		require.ErrorAs(t, err, &ident)
		assert.Contains(t, ident.Error(), `"collector"`)
	})
	t.Run("no anchor source", func(t *testing.T) {
		a := collectorApp(t, nil)
		a.TPM = nil
		_, err := collectorTLSDialer(a, nil, quietLogger())
		var ident ErrCollectorIdentity
		require.ErrorAs(t, err, &ident)
	})
	t.Run("client certificate unavailable", func(t *testing.T) {
		dial, err := collectorTLSDialer(collectorApp(t, &MessageError{Msg: "key sealed"}), nil, quietLogger())
		require.NoError(t, err)
		_, err = dial(context.Background(), reporting.Endpoint{Address: "192.0.2.5:9443"})
		var ident ErrCollectorIdentity
		require.ErrorAs(t, err, &ident)
		assert.Contains(t, ident.Error(), "key sealed")
	})
}

func TestInitReportingCollector_StartsAndStops(t *testing.T) {
	a := collectorApp(t, nil)
	// No device is enrolled, so no cycle ever resolves a profile: the profile
	// service only has to exist for the verifier to be built.
	cfg := &daemon.Config{
		DeviceService:        &fakeDevices{byID: map[uint64]*entities.Device{}},
		DeviceProfileService: struct{ device.DeviceProfileService }{},
	}

	var logs bytes.Buffer
	rep := initReportingCollector(context.Background(), slog.New(slog.NewTextHandler(&logs, nil)), a, cfg, nil, nil)
	require.NotNil(t, rep, "an enabled collector with an identity must start: %s", logs.String())
	t.Cleanup(rep.Stop)
	require.NotNil(t, rep.Handles)
	assert.NotNil(t, rep.Handles.Reports)
	assert.NotNil(t, rep.Handles.Refresher)
	require.NotNil(t, rep.Rest)
	assert.NotNil(t, rep.Rest.Reports)
	assert.NotNil(t, rep.AttestedPeers)

	// The REST surface keeps the collector's cache and refresher whichever
	// caller policy it ends up with.
	out := withCollectorSurface(quietLogger(), nil, rep, nil, nil)
	assert.Equal(t, rep.Rest.Reports, out.Reports)
	assert.Equal(t, rep.Rest.Refresher, out.Refresher)
	assert.Nil(t, out.Policy, "no app and no prior surface: no caller policy")

	prior := initCallerPolicyWithPeers(quietLogger(), &app.App{}, nil, nil)
	require.NotNil(t, prior)
	kept := withCollectorSurface(quietLogger(), prior, rep, nil, nil)
	assert.Equal(t, prior.Clock, kept.Clock, "without an app the prior surface's clock is kept")
	assert.Equal(t, prior.Policy, kept.Policy)

	rebuilt := withCollectorSurface(quietLogger(), nil, rep, &app.App{}, nil)
	assert.Equal(t, rep.Rest.Reports, rebuilt.Reports)
}

func TestInitReportingCollector_NoIdentityNoCollector(t *testing.T) {
	a := collectorApp(t, nil)
	a.WebServiceKeyAttributes = map[string]*xkmssdk.KeyAttributes{}
	cfg := &daemon.Config{DeviceService: &fakeDevices{}, DeviceProfileService: struct{ device.DeviceProfileService }{}}
	var logs bytes.Buffer
	assert.Nil(t, initReportingCollector(context.Background(), slog.New(slog.NewTextHandler(&logs, nil)), a, cfg, nil, nil))
	assert.Contains(t, logs.String(), "collector identity unavailable")
}

// reportingConfigWithProfiles is the daemon config an enabled collector
// needs: a device service with no enrolled device, and a profile service.
func reportingConfigWithProfiles() *daemon.Config {
	return &daemon.Config{
		DeviceService:        &fakeDevices{byID: map[uint64]*entities.Device{}},
		DeviceProfileService: struct{ device.DeviceProfileService }{},
	}
}

func TestInitReportingCollector_RefusesToStart(t *testing.T) {
	tests := []struct {
		name    string
		cfg     func() *daemon.Config
		port    int
		wantLog []string
	}{
		{
			name:    "no profile service, no verifier",
			cfg:     func() *daemon.Config { return &daemon.Config{DeviceService: &fakeDevices{}} },
			wantLog: []string{"verifier unavailable", daemon.ErrServiceNotAvailable{Service: "device_profile"}.Error()},
		},
		{
			name:    "a port outside 1..65535, no address resolver",
			cfg:     reportingConfigWithProfiles,
			port:    70000,
			wantLog: []string{"address resolver unavailable", reporting.ErrInvalidPort{Port: 70000}.Error()},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := collectorApp(t, nil)
			a.AttestationConfig.Reporting.Collector = &config.CollectorConfig{Port: tt.port}
			var logs bytes.Buffer
			rep := initReportingCollector(context.Background(), slog.New(slog.NewTextHandler(&logs, nil)), a, tt.cfg(), nil, nil)
			assert.Nil(t, rep)
			for _, want := range tt.wantLog {
				assert.Contains(t, logs.String(), want)
			}
			assert.NotContains(t, logs.String(), "collector started")
		})
	}
}

// fileStoreService builds a real attestation service on a file store rooted
// at root, and returns its report store.
func fileStoreService(t *testing.T, root string) (*attestationsvc.Service, reporting.Store) {
	t.Helper()
	store, err := attestationstore.NewFileStore(root)
	require.NoError(t, err)
	svc := attestationsvc.NewService(store)
	st, ok := svc.Store().(reporting.Store)
	require.True(t, ok, "the attestation file store persists reports")
	return svc, st
}

func TestInitReportingCollector_ServesPersistedReports(t *testing.T) {
	svc, st := fileStoreService(t, t.TempDir())
	at := time.Now().Add(-time.Minute)
	require.NoError(t, st.PutReport(&reporting.Report{
		DeviceID: "42", Serial: "SN-42", Verified: true, Status: "verified",
		AttestedAt: at, CollectedAt: at,
	}))

	// The control plane's own endpoint rides along: it must not stop the start.
	self := &controlPlaneSelfDevice{DeviceID: "1", Endpoint: reporting.SelfEndpoint{DeviceID: "1"}}
	var logs bytes.Buffer
	rep := initReportingCollector(context.Background(), slog.New(slog.NewTextHandler(&logs, nil)),
		collectorApp(t, nil), reportingConfigWithProfiles(), &attestationServices{Service: svc}, self)
	require.NotNil(t, rep, "collector must start: %s", logs.String())
	t.Cleanup(rep.Stop)

	got, ok := rep.Handles.Reports.Report("42")
	require.True(t, ok, "the report persisted before startup is served")
	assert.Equal(t, "SN-42", got.Serial)
	assert.True(t, got.Verified)
	assert.Contains(t, logs.String(), "persisted_reports=1")
}

func TestInitReportingCollector_UnreadableStoreStartsEmpty(t *testing.T) {
	root := t.TempDir()
	svc, _ := fileStoreService(t, root)
	// The reports directory is a regular file, so loading it fails.
	require.NoError(t, os.WriteFile(filepath.Join(root, "reports"), []byte("x"), 0o600))

	var logs bytes.Buffer
	rep := initReportingCollector(context.Background(), slog.New(slog.NewTextHandler(&logs, nil)),
		collectorApp(t, nil), reportingConfigWithProfiles(), &attestationServices{Service: svc}, nil)
	require.NotNil(t, rep, "an unreadable store must not stop the collector: %s", logs.String())
	t.Cleanup(rep.Stop)

	assert.Contains(t, logs.String(), "persisted reports unavailable")
	assert.Contains(t, logs.String(), "could not load persisted reports")
	assert.Empty(t, rep.Handles.Reports.Reports())
	assert.Contains(t, logs.String(), "persisted_reports=0")
}
