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

package ntp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fullConfig() *Config {
	return &Config{
		Enabled: true,
		Mode:    ModeBoth,
		Consume: &ConsumeConfig{
			Upstream:    []UpstreamSource{{Address: "203.0.113.1"}},
			StartupGate: &StartupGate{BlockUntilSynced: true, Timeout: time.Minute},
		},
		Serve: &ServeConfig{
			ListenNetworks: []string{"203.0.113.0/24"},
			NTS:            &NTSConfig{Enabled: true, CertURI: "kms://ntp/cert", KeyURI: "kms://ntp/key", ServerNames: []string{"time.example.test"}, Port: 14460},
		},
		RTC: &RTCConfig{WriteBack: true},
	}
}

func TestConfigClone_SharesNothing(t *testing.T) {
	original := fullConfig()
	clone := original.Clone()
	require.Equal(t, original, clone)

	original.Mode = ModeConsume
	original.Consume.Upstream[0].Address = "changed"
	original.Consume.StartupGate.BlockUntilSynced = false
	original.Serve.ListenNetworks[0] = "changed"
	original.Serve.NTS.Port = 0
	original.Serve.NTS.ServerNames[0] = "changed"
	original.RTC.WriteBack = false
	assert.Equal(t, fullConfig(), clone)

	assert.Nil(t, (*Config)(nil).Clone())
	assert.Equal(t, &Config{}, (&Config{}).Clone())
}

// An operation takes the settings once: a change while it runs does not give it
// the names of one state and the allow list of another.
func TestService_FollowSettings(t *testing.T) {
	svc := newTestService(t, fullConfig(), &fakeController{}, newFakeRunner(nil), newMemFS())
	now := fullConfig()
	calls := 0
	svc.FollowSettings(func() *Config {
		calls++
		return now
	})

	now = &Config{Enabled: true, Mode: ModeConsume}
	assert.Equal(t, ModeConsume, svc.Mode())
	assert.Same(t, now, svc.Config())

	now = fullConfig()
	calls = 0
	findings := svc.CheckServeNames(context.Background(), resolverFunc(func() []netip.Addr {
		now = nil
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	}))
	assert.Empty(t, findings)
	assert.Equal(t, 1, calls)

	_, err := svc.Status(context.Background())
	assert.ErrorIs(t, err, ErrDisabled{})
}

// A restart that failed is tried again, although the files are unchanged by then,
// and it uses the mode of the settings of the last update.
func TestService_RetriesAFailedRestartWithTheSettingsOfTheUpdate(t *testing.T) {
	var log bytes.Buffer
	runner := newFakeRunner(map[string]fakeResponse{
		"status":  {Output: "started"},
		"restart": {Err: errors.New("refused")},
	})
	svc := newTestService(t, fullConfig(), &fakeController{}, runner, newMemFS())
	WithLogger(slog.New(slog.NewTextHandler(&log, nil)))(svc)
	consume := func(mode Mode) *Config {
		return &Config{Enabled: true, Mode: mode, Consume: &ConsumeConfig{Upstream: []UpstreamSource{{Address: "203.0.113.1"}}}}
	}
	now := consume(ModeConsume)
	svc.FollowSettings(func() *Config { return now })

	var failed ErrServiceCommandFailed
	require.ErrorAs(t, svc.Apply(context.Background()), &failed)
	assert.Equal(t, "restart", failed.Action)

	now = consume(ModeBoth)
	now.Serve = &ServeConfig{ListenNetworks: []string{"203.0.113.0/24"}}
	require.ErrorAs(t, svc.Apply(context.Background()), &failed)

	// The files are those of the update now, so only the restart is left.
	delete(runner.responses, "restart")
	runner.calls = nil
	require.NoError(t, svc.Apply(context.Background()))
	_, restarted := runner.callFor("restart")
	assert.True(t, restarted, "the restart that was due did not happen")
	assert.Contains(t, log.String(), "mode="+string(ModeBoth))
	assert.NotContains(t, log.String(), "mode="+string(ModeConsume))

	runner.calls = nil
	require.NoError(t, svc.Apply(context.Background()))
	_, restarted = runner.callFor("restart")
	assert.False(t, restarted, "chronyd was restarted again with nothing due")
}

type resolverFunc func() []netip.Addr

func (f resolverFunc) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f(), nil
}
