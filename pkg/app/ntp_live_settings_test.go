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
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ntp"
)

const (
	ntpSettingsWithPort = `hostname: cp-one
domain: one.example.test
ntp:
  enabled: true
  mode: both
  consume:
    upstream:
      - address: 203.0.113.1
  serve:
    listen-networks: [203.0.113.0/24]
    nts:
      enabled: true
      cert-uri: kms://platform/ntp/nts-cert
      key-uri: kms://platform/ntp/nts-key
      server-names: [time.one.example.test]
      port: 14460
`
	ntpSettingsWithoutPort = `hostname: cp-two
domain: two.example.test
ntp:
  enabled: true
  mode: serve
  serve:
    nts:
      enabled: true
      cert-uri: kms://platform/ntp/nts-cert
      key-uri: kms://platform/ntp/nts-key
      server-names: [time.two.example.test]
`
)

// reloadingApp is an App loaded from a file, and what writes the file and
// reloads it.
func reloadingApp(t *testing.T, content string) (*App, func(content string)) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "config.yaml")
	viper.SetConfigFile(path)
	app := testApp(nil)
	reload := func(content string) {
		assert.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		_, err := config.ReloadFromDisk(app)
		assert.NoError(t, err)
	}
	reload(content)
	require.False(t, t.Failed())
	return app, reload
}

// startedNTPService starts the time service of app and returns it. What would
// configure chrony on the host is a fake.
func startedNTPService(t *testing.T, app *App) *ntp.Service {
	t.Helper()
	original := newNTPService
	t.Cleanup(func() { newNTPService = original })
	newNTPService = func(settings *ntp.Config, _ *slog.Logger) (ntpService, *ntp.Service, error) {
		service, err := ntp.NewService(settings)
		return &fakeNTPService{}, service, err
	}
	require.NoError(t, app.StartNTP(context.Background()))
	require.NotNil(t, app.NTPService)
	return app.NTPService
}

// Certificate renewal and the API read the ntp section while a reload writes
// it. With go test -race each read beside config.ReadLive is reported; each
// reader also has the names of one file, never of two.
func TestApp_NTPSettingsReaders_RaceTheReload(t *testing.T) {
	app, reload := reloadingApp(t, ntpSettingsWithPort)
	service := startedNTPService(t, app)

	one := []string{"cp-one.one.example.test", "time.one.example.test"}
	two := []string{"cp-two.two.example.test", "time.two.example.test"}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	reader := func(read func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				read()
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	reader(func() {
		assert.Contains(t, []string{ntsKEInspectHost + ":14460", ntsKEInspectHost + ":4460"}, app.ntsKEDialAddress())
	})
	reader(func() {
		names := app.ntsExpectedHostnames()
		if names[0] == one[0] {
			assert.Equal(t, one, names)
			return
		}
		assert.Equal(t, two, names)
	})
	reader(func() { _, _ = app.ntsCertificateNames() })
	reader(func() {
		key, cert, ok := app.ntsKMSPaths()
		assert.Equal(t, []any{"platform/ntp/nts-key", "platform/ntp/nts-cert", true}, []any{key, cert, ok})
	})
	reader(func() { app.CheckNTSServeNames(context.Background()) })
	reader(func() { assert.Contains(t, []ntp.Mode{ntp.ModeBoth, ntp.ModeServe}, service.Mode()) })
	reader(func() { _ = service.Config().NTSServerNames() })

	for range 20 {
		reload(ntpSettingsWithoutPort)
		reload(ntpSettingsWithPort)
	}
	close(stop)
	wg.Wait()
}

// The running service and renewal follow a reload that leaves the port out.
func TestApp_NTPSettings_FollowTheReload(t *testing.T) {
	app, reload := reloadingApp(t, ntpSettingsWithPort)
	service := startedNTPService(t, app)
	assert.Equal(t, ntsKEInspectHost+":14460", app.ntsKEDialAddress())
	assert.Equal(t, ntp.ModeBoth, service.Mode())
	settings := app.ntpSettings()

	reload(ntpSettingsWithoutPort)
	assert.Equal(t, ntsKEInspectHost+":4460", app.ntsKEDialAddress())
	assert.Equal(t, ntp.ModeServe, service.Mode())
	assert.Equal(t, 14460, settings.Serve.NTS.Port, "a copy taken before stays as it was")
}
