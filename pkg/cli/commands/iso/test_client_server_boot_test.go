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

package iso

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The software TPM is running when the Secure Boot keys are enrolled, so a
// failed enrolment stops it on every leg.
func TestClientServer_EnrolmentFailureStopsTheTPM(t *testing.T) {
	legs := map[string]func(flags *clientServerFlags){
		"server only":       func(flags *clientServerFlags) { flags.serverOnly = true },
		"background server": func(*clientServerFlags) {},
		"client only": func(flags *clientServerFlags) {
			flags.clientOnly = true
			csServerCABundlePath = filepath.Join(flags.clientWorkDir, "ca-bundle.pem") // already fetched
		},
		"user network": func(flags *clientServerFlags) { flags.userNetwork, flags.serverOnly = true, true },
	}
	for name, setLeg := range legs {
		t.Run(name, func(t *testing.T) {
			withFirmware(t)
			withCSFake(t).exists = name == "client only"
			withPipelineFake(t)
			cmds := withCommandFake(t)
			if name == "user network" {
				cmds.errs["nc"] = errHost // the host ports are free
			}
			vms := withInstallingVMs(t)
			vms.enroller.enrollErr = errHost
			flags := csFlagsFor(t)
			flags.skipInstall, flags.secureBoot = true, true
			setLeg(flags)
			for _, disk := range []string{flags.serverDisk, flags.clientDisk} {
				require.NoError(t, os.WriteFile(disk, []byte("disk"), 0o600))
			}
			for _, dir := range []string{flags.serverWorkDir, flags.clientWorkDir} {
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "secure-boot-keys"), 0o700))
			}

			err := runClientServerTest(getTestFlags(), flags)

			require.ErrorIs(t, err, errHost)
			assert.Equal(t, 1, vms.enroller.enrolls)
			assert.Empty(t, vms.modes, "no VM is started")
			assert.Equal(t, 1, vms.tpmStops, "the TPM is stopped")
		})
	}
}

// The fixed boot wait comes on top of the timeout: a server has the whole
// timeout to get ready after it.
func TestWaitForCSServerReadyUserNetwork_BootWaitIsNotPartOfTheTimeout(t *testing.T) {
	const bootWait, timeout = time.Minute, 30 * time.Second
	logger := createTestLogger(false)
	flags := &clientServerFlags{serverHostPort: 18443}

	run := func(t *testing.T, readyAfter time.Duration) (time.Duration, error) {
		withCSFake(t)
		cmds := withCommandFake(t)
		withStatusFake(t)
		csMinBootTime, csReadyPollInterval = bootWait, time.Second
		started := time.Now()
		cmds.decide = func([]string) error {
			if time.Since(started) < readyAfter {
				return errHost
			}
			return nil
		}
		err := waitForCSServerReadyUserNetwork(context.Background(), logger, flags, timeout)
		return time.Since(started), err
	}

	t.Run("ready within the timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			took, err := run(t, bootWait+timeout/2)
			require.NoError(t, err)
			assert.Equal(t, bootWait+timeout/2, took)
		})
	})
	t.Run("never ready", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			took, err := run(t, time.Hour)
			require.ErrorContains(t, err, "did not become ready within 30s")
			assert.Equal(t, bootWait+timeout, took)
		})
	})
}
