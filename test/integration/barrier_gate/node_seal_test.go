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

//go:build integration

package barrier_gate

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/pkg/initmarker"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// swtpmProvisionPath gives a software TPM an EK and its certificate.
const swtpmProvisionPath = "../../../build/docker/devcontainer/swtpm-provision.sh"

// nodeStart bounds one start of the daemon, as the warm-boot test does.
const nodeStart = 90 * time.Second

// goldenPCRs are the registers the shipped templates measure into the platform
// policy. The suite's own configuration measures none, and the seal refuses a
// policy without a measurement.
var goldenPCRs = []uint{7, 9}

// TestNodeSeal_TPMAsksNobody starts a daemon whose configuration has no
// barrier section beside a software TPM that holds the platform storage key.
// The first start and a restart reach production with no gate, and the node
// records that the TPM seals it. Once the platform register holds another
// measurement the node does not open, and the start ends without asking for a
// secret in the TPM's place.
func TestNodeSeal_TPMAsksNobody(t *testing.T) {
	ctx := t.Context()
	socket := startTPM(t, ctx)
	createPlatformSRK(t, socket)
	h := newNodeHarness(t, socket)

	for range 2 {
		require.NoError(t, h.startUngated())
		requireProductionWithoutGate(t, ctx, h)
		require.NoError(t, h.Stop())
	}

	record, err := initmarker.Read(h.nodeDir())
	require.NoError(t, err)
	require.NotNil(t, record)
	assert.Equal(t, barrier.SealStrategyTPM2, record.BarrierStrategy)

	extendPlatformRegister(t, socket)
	require.NoError(t, h.startUngated())
	requireStartRefused(t, ctx, h)
	daemonLog, err := os.ReadFile(filepath.Join(h.cfg.DataDir, "platformd.log"))
	require.NoError(t, err)
	assert.Contains(t, string(daemonLog), (&quicbaas.ErrSealTPMUnusable{}).Error())
}

// TestNodeSeal_KeylessTPMWaitsForTheOperator starts a daemon whose
// configuration has no barrier section beside a TPM that holds no platform
// storage key, which cannot seal the node; platformd itself does not start
// with no TPM at all. The first start waits for /init and a restart for
// /unseal, with no production transport bound: the platform has given the TPM
// its key by then, and the recorded strategy holds. The operator's secret
// reaches no log and no file.
func TestNodeSeal_KeylessTPMWaitsForTheOperator(t *testing.T) {
	ctx := t.Context()
	h := newNodeHarness(t, startTPM(t, ctx))
	cfg := h.Config()
	secret := rand.Text()

	require.NoError(t, h.Start(ctx))
	require.NoError(t, h.WaitGateReady(ctx, rest.PlatformStateUninitialized, nodeStart))
	require.NoError(t, h.AssertRemoteTransportsRefused(ctx))
	resp, err := postInitJSON(ctx, cfg, &rest.BarrierInitRequest{
		SOPIN:    cfg.SOPin,
		UserPIN:  secret,
		Hostname: "cp.test",
		SANs:     []string{"cp.test", "127.0.0.1"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, resp.CeremonyID)
	require.NoError(t, h.WaitGateGone(ctx, nodeStart))
	require.NoError(t, h.WaitProductionRESTReady(ctx, nodeStart))

	require.NoError(t, h.Restart(ctx))
	require.NoError(t, h.WaitGateReady(ctx, rest.PlatformStateSealed, nodeStart))
	require.NoError(t, h.AssertRemoteTransportsRefused(ctx))

	_, err = postUnsealJSON(ctx, cfg, &rest.BarrierUnsealRequest{Secret: rand.Text()})
	var refused *ErrGateRequestFailed
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusForbidden, refused.Status)
	require.NoError(t, h.AssertRemoteTransportsRefused(ctx), "a wrong secret opens nothing")

	unsealed, err := postUnsealJSON(ctx, cfg, &rest.BarrierUnsealRequest{Secret: secret})
	require.NoError(t, err)
	assert.False(t, unsealed.Sealed)
	require.NoError(t, h.WaitGateGone(ctx, nodeStart))
	require.NoError(t, h.WaitProductionRESTReady(ctx, nodeStart))
	require.NoError(t, h.Stop())

	record, err := initmarker.Read(h.nodeDir())
	require.NoError(t, err)
	require.NotNil(t, record)
	assert.Equal(t, barrier.SealStrategyPassphrase, record.BarrierStrategy)
	requireNotOnDisk(t, cfg.DataDir, secret)
}

// newNodeHarness returns a harness with a data directory of its own, whose
// configuration is the suite's without its barrier section and with tpmDevice
// as the TPM.
func newNodeHarness(t *testing.T, tpmDevice string) *Harness {
	t.Helper()
	cfg := DefaultHarnessConfig()
	// Not t.TempDir: its path is too long for a Unix socket's.
	dir, err := os.MkdirTemp("", "node-seal-")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })

	config := readConfig(t, cfg.ConfigPath)
	delete(config, "barrier")
	config["platform-dir"] = dir
	config["config-dir"] = filepath.Join(dir, "etc")
	config["log-dir"] = filepath.Join(dir, "log")
	config["ca-dir"] = filepath.Join(dir, "ca")
	section(t, config, "quicbaas")["data-dir"] = filepath.Join(dir, "quicbaas")
	section(t, config, "vtpm")["base-dir"] = filepath.Join(dir, "vtpm")
	tpm := section(t, config, "tpm")
	tpm["device"] = tpmDevice
	tpm["golden-pcrs"] = goldenPCRs
	raw, err := yaml.Marshal(config)
	require.NoError(t, err)

	cfg.DataDir = dir
	cfg.SocketPath = filepath.Join(dir, "platformd.sock")
	cfg.ConfigPath = filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfg.ConfigPath, raw, 0o600))

	h := NewHarness(cfg)
	t.Cleanup(func() {
		assert.NoError(t, h.Stop())
		if t.Failed() {
			logTail(t, filepath.Join(dir, "platformd.log"))
			logs, err := filepath.Glob(filepath.Join(dir, "log", "*.log"))
			assert.NoError(t, err)
			for _, log := range logs {
				logTail(t, log)
			}
		}
	})
	return h
}

// requireProductionWithoutGate waits until production REST binds and fails as
// soon as the gate answers on the way there.
func requireProductionWithoutGate(t *testing.T, ctx context.Context, h *Harness) {
	t.Helper()
	deadline, cancel := context.WithTimeout(ctx, nodeStart)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if body, err := h.FetchGateHealth(deadline); err == nil {
			require.FailNow(t, "the start waits for an operator", "gate state %q", body.State)
		}
		if dialExpectingAccept(deadline, h.cfg.productionRESTAddr()) == nil {
			return
		}
		select {
		case <-deadline.Done():
			require.FailNow(t, "production REST never bound")
		case <-ticker.C:
		}
	}
}

// requireStartRefused waits until the daemon ends and fails as soon as the gate
// or production REST answers on the way there.
func requireStartRefused(t *testing.T, ctx context.Context, h *Harness) {
	t.Helper()
	deadline, cancel := context.WithTimeout(ctx, nodeStart)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if body, err := h.FetchGateHealth(deadline); err == nil {
			require.FailNow(t, "the start waits for an operator", "gate state %q", body.State)
		}
		require.Error(t, dialExpectingAccept(deadline, h.cfg.productionRESTAddr()), "production REST is bound")
		select {
		case <-h.exited:
			return
		case <-deadline.Done():
			require.FailNow(t, "the daemon did not end")
		case <-ticker.C:
		}
	}
}

// startTPM starts a software TPM as it leaves its manufacturer, with an EK and
// its certificate, and returns its socket.
func startTPM(t *testing.T, ctx context.Context) string {
	t.Helper()
	state, err := os.MkdirTemp("", "node-tpm-")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(state)) })
	out, err := exec.CommandContext(ctx, "bash", "-c",
		`source "$1" && provision_swtpm_state "$2"`, "swtpm-provision", swtpmProvisionPath, state).CombinedOutput()
	require.NoError(t, err, "provision the TPM: %s", out)

	socket := filepath.Join(state, "swtpm.sock")
	swtpm := exec.Command("swtpm", "socket", "--tpm2",
		"--tpmstate", "dir="+state,
		"--server", "type=unixio,path="+socket,
		"--ctrl", "type=unixio,path="+socket+".ctrl",
		"--flags", "startup-clear,not-need-init",
	)
	require.NoError(t, swtpm.Start())
	t.Cleanup(func() {
		assert.NoError(t, swtpm.Process.Kill())
		_ = swtpm.Wait()
	})
	require.Eventually(t, func() bool {
		_, err := os.Stat(socket)
		return err == nil
	}, 10*time.Second, 50*time.Millisecond, "the TPM's socket")

	return socket
}

// createPlatformSRK creates the platform storage key the way first boot does,
// under the platform policy.
func createPlatformSRK(t *testing.T, socket string) {
	t.Helper()
	withTPM(t, socket, func(tpm xkmssdk.TrustedPlatformModule, backend xkmssdk.TPMKeyBackend) {
		require.NoError(t, tpm.CreatePlatformPolicy())
		store, err := platform.NewPlatformKeyStore(tpm, backend, tpm.Config().PlatformSRK)
		require.ErrorIs(t, err, platform.ErrXKMSNotInitialized)
		require.NoError(t, store.InitializeWithDefaults())
	})
}

// extendPlatformRegister adds a measurement to the platform policy's register,
// as another boot chain would.
func extendPlatformRegister(t *testing.T, socket string) {
	t.Helper()
	withTPM(t, socket, func(tpm xkmssdk.TrustedPlatformModule, _ xkmssdk.TPMKeyBackend) {
		cfg := tpm.Config()
		require.NoError(t, tpm.ExtendPCR(int(cfg.PlatformPCR), cfg.PlatformPCRBank, []byte("another boot chain")))
	})
}

// withTPM opens the TPM at socket with the suite's own TPM configuration for
// the duration of use.
func withTPM(t *testing.T, socket string, use func(xkmssdk.TrustedPlatformModule, xkmssdk.TPMKeyBackend)) {
	t.Helper()
	raw, err := os.ReadFile(DefaultHarnessConfig().ConfigPath)
	require.NoError(t, err)
	var config struct {
		TPM *xkmssdk.TPMConfig `yaml:"tpm"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &config))
	require.NotNil(t, config.TPM)
	config.TPM.Device = socket
	config.TPM.GoldenPCRs = goldenPCRs
	config.TPM.PlatformSRK.CN = "platform"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	storage, err := xkmssdk.NewFileStorageBackend(t.TempDir())
	require.NoError(t, err)
	backend := xkmssdk.NewFileBackend(logger, storage)
	tpm, err := xkmssdk.NewTPM2(&xkmssdk.TPMParams{Backend: backend, Config: config.TPM, Logger: logger})
	require.NoError(t, err)
	defer func() { assert.NoError(t, tpm.Close()) }()
	use(tpm, backend)
}

func readConfig(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var config map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &config))
	return config
}

func section(t *testing.T, config map[string]any, name string) map[string]any {
	t.Helper()
	found, ok := config[name].(map[string]any)
	require.True(t, ok, "the suite's config has no %s section", name)
	return found
}

// requireNotOnDisk fails when a file under dir, the daemon's logs included,
// holds secret.
func requireNotOnDisk(t *testing.T, dir, secret string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		assert.NotContains(t, string(raw), secret, "%s holds the operator's secret", path)
		return nil
	}))
}

// logTail prints the end of a log for a failed test.
func logTail(t *testing.T, path string) {
	t.Helper()
	const shown = 8 << 10
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Logf("read %s: %v", path, err)
		return
	}
	t.Logf("the end of %s:\n%s", path, raw[max(0, len(raw)-shown):])
}
