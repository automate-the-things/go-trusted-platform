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
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmsrk"
)

// harnessSSRKHandle is tpm.ssrk.handle in test/integration/config.yaml.
const harnessSSRKHandle = tpm2.TPMHandle(0x81000001)

// ssrkName reads the object Name the TPM holds at the SSRK handle.
func ssrkName(t *testing.T, tpm transport.TPM) []byte {
	t.Helper()
	pub, err := tpm2.ReadPublic{ObjectHandle: harnessSSRKHandle}.Execute(tpm)
	require.NoError(t, err, "the SSRK is persisted at its configured handle")
	return pub.Name.Buffer
}

// The integration daemon's TPM holds its EK from swtpm_setup, so InitTPM
// never runs a full Provision. Its first start must still leave the SSRK
// every seal, SRK info and vTPM call reads.
func TestEnsureSSRK_FreshTPMCreatesSSRK(t *testing.T) {
	sim := newHarnessSwtpmState(t)
	_, err := tpm2.ReadPublic{ObjectHandle: harnessSSRKHandle}.Execute(sim)
	require.ErrorIs(t, err, tpm2.TPMRCHandle, "the harness TPM starts without an SSRK")

	a, err := harnessStart(t, sim, t.TempDir(), harnessSOPIN)
	require.NoError(t, err)

	ssrkName(t, sim)
	attrs, err := a.TPM.SSRKAttributes()
	require.NoError(t, err)
	require.Equal(t, harnessSSRKHandle, attrs.TPMAttributes.Handle)
	require.True(t, hierarchyAuthState(t, sim).OwnerAuthSet, "ownership is still taken after the SSRK exists")
	require.NoError(t, ownerAuthorizes(t, sim, harnessSOPIN))
}

// A restart on a provisioned TPM keeps the SSRK it created: same Name, no
// second persist.
func TestEnsureSSRK_ProvisionedTPMKeepsSSRK(t *testing.T) {
	sim := newHarnessSwtpmState(t)
	dir := t.TempDir()
	_, err := harnessStart(t, sim, dir, harnessSOPIN)
	require.NoError(t, err)
	before := ssrkName(t, sim)

	counting := newCountingTPM(sim)
	a, err := harnessStart(t, counting, dir, harnessSOPIN)
	require.NoError(t, err)
	require.Zero(t, counting.counts[tpm2.TPMCCEvictControl], "nothing is persisted on a restart")
	require.Equal(t, before, ssrkName(t, sim))
	_, err = a.TPM.SSRKAttributes()
	require.NoError(t, err)
}

// An SSRK that cannot be created stops the start with SSRKCreateError, and
// ownership is not taken.
func TestEnsureSSRK_CreateFault(t *testing.T) {
	sim := newHarnessSwtpmState(t)
	counting := newCountingTPM(sim)
	counting.failCC = tpm2.TPMCCCreatePrimary

	_, err := harnessStart(t, counting, t.TempDir(), harnessSOPIN)
	var createErr *SSRKCreateError
	require.ErrorAs(t, err, &createErr)
	require.Equal(t, uint32(harnessSSRKHandle), createErr.Handle)
	require.ErrorIs(t, err, errInjectedTPMFault)
	require.False(t, hierarchyAuthState(t, sim).OwnerAuthSet)
}

// A read failure other than an empty handle is reported, not taken for a
// missing SSRK.
func TestEnsureSSRK_ProbeFault(t *testing.T) {
	sim := newHarnessSwtpmState(t)
	counting := newCountingTPM(sim)
	a, err := harnessStart(t, counting, t.TempDir(), harnessSOPIN)
	require.NoError(t, err)
	before := ssrkName(t, sim)

	counting.failCC = tpm2.TPMCCReadPublic
	err = a.ensureSSRK()
	var probeErr *SSRKProbeError
	require.ErrorAs(t, err, &probeErr)
	require.ErrorIs(t, err, errInjectedTPMFault)
	counting.failCC = 0
	require.Equal(t, before, ssrkName(t, sim))
}

func TestEnsureSSRK_NoSSRKConfigured(t *testing.T) {
	a := &App{}
	require.NoError(t, a.ensureSSRK(), "no tpm.ssrk means nothing to create")
	a.TPMConfig.SSRK = &xkmssdk.SRKConfig{}
	require.NoError(t, a.ensureSSRK(), "a zero handle means nothing to create")
}

// recordingTPM forwards commands to a TPM and keeps a copy of each.
type recordingTPM struct {
	tpm      transport.TPM
	commands [][]byte
}

func (r *recordingTPM) Send(cmd []byte) ([]byte, error) {
	r.commands = append(r.commands, append([]byte(nil), cmd...))
	return r.tpm.Send(cmd)
}

// ccOf returns the command code: the last field of the 10-byte command header
// (TPM 2.0 Part 1 section 18.2).
func ccOf(cmd []byte) tpm2.TPMCC {
	return tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
}

// firstSession returns the handle and the attributes of the first session of a
// command that has a single handle. The authorization area follows the handle:
// its size, the session handle, a sized nonce and the attributes (TPM 2.0
// Part 1 section 18.6).
func firstSession(t *testing.T, cmd []byte) (uint32, byte) {
	t.Helper()
	require.Equal(t, uint16(tpm2.TPMSTSessions), binary.BigEndian.Uint16(cmd[:2]), "the command carries a session")
	const session = 10 + 4 + 4
	nonce := int(binary.BigEndian.Uint16(cmd[session+4:]))
	return binary.BigEndian.Uint32(cmd[session:]), cmd[session+4+2+nonce]
}

// The Shared SRK's password and the owner auth never cross the TPM bus in the
// clear, whatever tpm.encrypt-sessions said: every session that creates and
// persists the key is salted, and the key's sensitive area is encrypted.
func TestSSRKCreation_SessionIsEncrypted(t *testing.T) {
	const (
		soPIN        = "owner-pin-2735"
		ssrkPassword = "ssrk-password-2735"
		decrypt      = 0x20 // TPMA_SESSION: the first command parameter is encrypted
	)
	for name, create := range map[string]func(*App) error{
		"platform start": (*App).ensureSSRK,
		"CreateSRK request": func(a *App) error {
			_, err := tpmsrk.Create(a.TPM)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recordingTPM{tpm: newHarnessSwtpmState(t)}
			a, err := harnessStart(t, rec, t.TempDir(), soPIN)
			require.NoError(t, err)
			a.TPMConfig.SSRK.HierarchyAuth = literalSecret(soPIN)
			a.TPMConfig.SSRK.Password = literalSecret(ssrkPassword)
			_, err = tpmsrk.Delete(a.TPM, uint32(harnessSSRKHandle))
			require.NoError(t, err)

			rec.commands = nil
			require.NoError(t, create(a))
			ssrkName(t, rec.tpm)

			seen := map[tpm2.TPMCC]int{}
			for _, cmd := range rec.commands {
				cc := ccOf(cmd)
				seen[cc]++
				require.False(t, bytes.Contains(cmd, []byte(ssrkPassword)), "command %v carries the SSRK password in the clear", cc)
				require.False(t, bytes.Contains(cmd, []byte(soPIN)), "command %v carries the owner auth in the clear", cc)
				switch cc {
				case tpm2.TPMCCStartAuthSession:
					require.NotEqual(t, uint32(tpm2.TPMRHNull), binary.BigEndian.Uint32(cmd[10:]), "the session is not salted")
				case tpm2.TPMCCCreatePrimary:
					if binary.BigEndian.Uint32(cmd[10:]) != uint32(tpm2.TPMRHOwner) {
						continue
					}
					seen[0]++ // the SSRK itself, a primary of the owner hierarchy
					handle, attrs := firstSession(t, cmd)
					require.NotEqual(t, uint32(tpm2.TPMRSPW), handle, "the owner auth is sent as a password")
					require.NotZero(t, attrs&decrypt, "the sensitive area is not encrypted")
				}
			}
			require.NotZero(t, seen[tpm2.TPMCCStartAuthSession])
			require.Equal(t, 1, seen[0])
			require.Equal(t, 1, seen[tpm2.TPMCCEvictControl])
		})
	}
}
