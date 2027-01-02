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

package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
)

// startReloadableHeartbeat starts the reporter of an App whose file identity
// a configuration file states, against a server that refuses every report, so
// that each tick builds the client again. It returns the App, the path of the
// configuration file, the channel that makes the reporter report, and the
// number of reports that came with the file identity.
func startReloadableHeartbeat(t *testing.T) (*App, string, chan<- time.Time, *atomic.Int32) {
	t.Helper()
	dir := t.TempDir()
	cert, certFile, keyFile := writeSelfSignedPair(t, dir, "client")
	reports := &atomic.Int32{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 1 && r.TLS.PeerCertificates[0].Equal(cert) {
			reports.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	caFile := filepath.Join(dir, "server.crt")
	require.NoError(t, os.WriteFile(caFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))

	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil,
		"heartbeat:\n  enabled: true\n  ca-file: %s\n  cert-file: %s\n  key-file: %s\n", caFile, certFile, keyFile), 0o600))
	viper.SetConfigFile(path)
	a := &App{
		Logger: logging.DefaultLogger(),
		ACMEConfig: &trustedca.ACMEConfig{
			Client: &trustedca.ACMEClientYAMLConfig{DirectoryURL: server.URL + "/api/v1/acme/directory"},
		},
	}
	_, err := config.ReloadFromDisk(a)
	require.NoError(t, err)
	require.Equal(t, certFile, a.HeartbeatConfig.CertFile)

	ticks, stopped := make(chan time.Time), make(chan struct{})
	restore := newHeartbeatTicker
	newHeartbeatTicker = func(time.Duration) (<-chan time.Time, func()) {
		return ticks, func() { close(stopped) }
	}
	err = a.StartDeviceHeartbeat(context.Background())
	newHeartbeatTicker = restore
	require.NoError(t, err)
	t.Cleanup(func() {
		a.StopDeviceHeartbeat()
		<-stopped
	})
	return a, path, ticks, reports
}

// A reload that removes the file identity does not reach a running reporter:
// it goes on with the identity it was started with.
func TestStartDeviceHeartbeat_KeepsItsSettingsOverAReload(t *testing.T) {
	a, path, ticks, reports := startReloadableHeartbeat(t)
	ticks <- time.Time{}
	require.NoError(t, os.WriteFile(path, []byte("heartbeat:\n  enabled: true\n"), 0o600))
	_, err := config.ReloadFromDisk(a)
	require.NoError(t, err)
	require.Empty(t, a.HeartbeatConfig.CertFile)
	require.Empty(t, a.HeartbeatConfig.KeyFile)

	// The reporter takes a tick only when it is done with the one before, so
	// two reports are over once it takes the third.
	ticks <- time.Time{}
	ticks <- time.Time{}
	assert.GreaterOrEqual(t, reports.Load(), int32(2))
}

// A reload writes the App's settings while the reporter builds its client.
// The race detector reports this test when the reporter reads the same ones.
func TestStartDeviceHeartbeat_ReadsNoSettingAReloadWrites(t *testing.T) {
	a, _, ticks, reports := startReloadableHeartbeat(t)
	ticks <- time.Time{}
	// What the decoder of a reload does for settings the file dropped, with
	// nothing in between that would order it after the reporter's reads.
	a.HeartbeatConfig.CertFile = ""
	a.HeartbeatConfig.KeyFile = ""
	a.HeartbeatConfig.CAFile = ""
	ticks <- time.Time{}
	ticks <- time.Time{}
	assert.GreaterOrEqual(t, reports.Load(), int32(2))
}

// describedTPM is an enrolled TPM as far as building a client goes: it reads
// certificates and has a policy digest, and no key signs. Like the TPM of
// go-xkms it reads the running settings of its App, which a reload writes.
type describedTPM struct {
	xkmssdk.TrustedPlatformModule
	app *App
	nv  map[tpm2.TPMHandle][]byte
}

func (d *describedTPM) IDevIDCertificate() (*x509.Certificate, error) {
	idevid := d.app.TPMConfig.IDevID
	if idevid == nil {
		return nil, errors.New("no IDevID is configured")
	}
	if idevid.CertHandle != 0 {
		return x509.ParseCertificate(d.nv[tpm2.TPMHandle(idevid.CertHandle)])
	}
	attrs, err := xkmssdk.IDevIDAttributesFromConfig(*idevid)
	if err != nil {
		return nil, err
	}
	return d.app.TPMCertStore.Get(attrs)
}

func (d *describedTPM) NVRead(attrs *xkmssdk.KeyAttributes, _ uint16) ([]byte, error) {
	der, ok := d.nv[attrs.TPMAttributes.Handle]
	if !ok {
		return nil, errors.New("the NV index is not defined")
	}
	return der, nil
}

func (d *describedTPM) PlatformPolicyDigest() (tpm2.TPM2BDigest, error) {
	return tpm2.TPM2BDigest{Buffer: []byte{byte(d.app.TPMConfig.PlatformPCR)}}, nil
}

// describedKeyStore is the platform key store of a describedTPM.
type describedKeyStore struct{ xkmssdk.PlatformKeyStorer }

func (describedKeyStore) Backend() xkmssdk.TPMKeyBackend { return nil }

// describedApp is an App with a describedTPM whose certificate store holds the
// certificate of device-01, the identity of its settings. It returns the store
// and the certificate of another device, which the store does not hold.
func describedApp(t *testing.T) (*App, *fakeTPMCertStore, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer, store := newTestIssuer(t), newFakeTPMCertStore()
	store.certs["device-01"] = issuer.issueClient(t, activationSerial, &key.PublicKey)
	a := &App{
		Logger:          logging.DefaultLogger(),
		TPMConfig:       *simulatedIDevIDConfig(),
		TPMCertStore:    store,
		CA:              &anchorCA{},
		PlatformKS:      describedKeyStore{},
		HeartbeatConfig: &HeartbeatConfig{Enabled: true},
	}
	a.TPM = &describedTPM{app: a, nv: map[tpm2.TPMHandle][]byte{}}
	return a, store, issuer.issueClient(t, "device-02", &key.PublicKey)
}

// The IDevID identity is described by the settings the reporter was started
// with too, those in the key's own section included.
func TestNewHeartbeatClient_KeepsTheIDevIDSettings(t *testing.T) {
	a, _, _ := describedApp(t)
	a.TPMConfig.IDevID.ECCConfig = &xkmssdk.ECCConfig{Curve: elliptic.P256().Params().Name}

	settings := a.heartbeatSettings()
	require.Equal(t, a.TPMConfig.IDevID, settings.idevid)
	assert.NotSame(t, a.TPMConfig.IDevID, settings.idevid)
	assert.NotSame(t, a.TPMConfig.IDevID.RSAConfig, settings.idevid.RSAConfig)
	assert.NotSame(t, a.TPMConfig.IDevID.ECCConfig, settings.idevid.ECCConfig)

	a.TPMConfig.IDevID = nil
	client, err := a.newHeartbeatClient(settings, "https://127.0.0.1:1")
	require.NoError(t, err)
	require.NoError(t, client.Close())
}

// The certificate and the key of the reporter are of one identity: the one of
// the settings it was started with, whatever a reload makes the running ones.
func TestNewHeartbeatClient_CertificateAndKeyAreOfOneIdentity(t *testing.T) {
	const url = "https://127.0.0.1:1"
	other := func(a *App) { a.TPMConfig.IDevID.CN = "device-02" }

	t.Run("the running settings name another identity", func(t *testing.T) {
		a, _, _ := describedApp(t)
		settings := a.heartbeatSettings()
		other(a)
		client, err := a.newHeartbeatClient(settings, url)
		require.NoError(t, err)
		require.NoError(t, client.Close())
	})
	t.Run("only the other identity has a certificate", func(t *testing.T) {
		a, store, otherCert := describedApp(t)
		settings := a.heartbeatSettings()
		store.certs = map[string]*x509.Certificate{"device-02": otherCert}
		other(a)
		_, err := a.newHeartbeatClient(settings, url)
		assert.ErrorIs(t, err, xkmssdk.ErrTPMStoreCertNotFound)
	})
	t.Run("the certificate is in an NV index", func(t *testing.T) {
		const index = 0x01C90011
		a, store, otherCert := describedApp(t)
		a.TPM.(*describedTPM).nv[index] = store.certs["device-01"].Raw
		a.TPMConfig.IDevID.CertHandle = index
		settings := a.heartbeatSettings()
		store.certs = map[string]*x509.Certificate{"device-02": otherCert}
		a.TPMConfig.IDevID.CertHandle = 0
		other(a)
		cert, err := a.idevidCertificateOf(settings.idevid)
		require.NoError(t, err)
		assert.Equal(t, activationSerial, cert.Subject.CommonName)
		client, err := a.newHeartbeatClient(settings, url)
		require.NoError(t, err)
		require.NoError(t, client.Close())

		delete(a.TPM.(*describedTPM).nv, index)
		_, err = a.newHeartbeatClient(settings, url)
		assert.ErrorContains(t, err, "the NV index is not defined")
	})
	t.Run("there is no certificate store", func(t *testing.T) {
		a, _, _ := describedApp(t)
		a.TPMCertStore = nil
		_, err := a.newHeartbeatClient(a.heartbeatSettings(), url)
		assert.ErrorIs(t, err, ErrTPMCertStoreNotConfigured)
	})
	t.Run("no identity is configured", func(t *testing.T) {
		a, _, _ := describedApp(t)
		a.TPMConfig.IDevID = nil
		_, err := a.newHeartbeatClient(a.heartbeatSettings(), url)
		assert.ErrorIs(t, err, provisioning.ErrMissingCertificate)
	})
}

// A reload writes the IDevID and PCR settings while the reporter copies its own
// and builds its client. The race detector reports a read beside
// config.ReadLive.
func TestNewHeartbeatClient_RacesTheReload(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "config.yaml")
	viper.SetConfigFile(path)
	a, _, _ := describedApp(t)
	started := a.heartbeatSettings()

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			client, err := a.newHeartbeatClient(started, "https://127.0.0.1:1")
			if assert.NoError(t, err) {
				assert.NoError(t, client.Close())
			}
			_ = a.heartbeatSettings()
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	for range 20 {
		for _, content := range []string{
			"tpm:\n  platform-pcr: 15\n  idevid:\n    cn: device-02\n    cert-handle: 1\n",
			"tpm:\n  platform-pcr: 16\n",
		} {
			assert.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			_, err := config.ReloadFromDisk(a)
			assert.NoError(t, err)
		}
	}
	close(stop)
	<-done
	assert.Equal(t, "device-01", a.TPMConfig.IDevID.CN)
}
