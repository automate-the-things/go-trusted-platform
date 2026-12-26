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
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeAppraiser records the appraisal request and returns a scripted verdict.
type fakeAppraiser struct {
	err         error
	calls       int
	destination string
	spec        MigrationSpec
}

func (a *fakeAppraiser) AppraiseDestination(_ context.Context, destination string, spec *MigrationSpec) error {
	a.calls++
	a.destination = destination
	a.spec = *spec
	return a.err
}

// vtpmMigrateTestOrchestrator is migrateTestOrchestrator with a vTPM guest.
func vtpmMigrateTestOrchestrator(t *testing.T) (*QEMUOrchestrator, *fakeCoordinator, *fakeMigrateSession) {
	t.Helper()
	orch, coord, _, session := migrateTestOrchestrator(t, false)
	orch.instances["vm1"].instance.Config.TPMEnabled = true
	return orch, coord, session
}

// assertVTPMGuestUntouched checks that a refused migration neither contacted
// the destination nor paused or retired the source guest.
func assertVTPMGuestUntouched(t *testing.T, orch *QEMUOrchestrator, coord *fakeCoordinator, session *fakeMigrateSession) {
	t.Helper()
	assert.False(t, coord.prepared, "the destination must never be contacted for a refused vTPM guest")
	assert.False(t, coord.finalized)
	assert.False(t, session.paused, "a refused migration must not pause the guest")
	_, err := orch.Get(context.Background(), "vm1")
	assert.NoError(t, err, "the source keeps the guest")
}

func TestMigrateVM_VTPMRefusedWithoutAppraiser(t *testing.T) {
	orch, coord, session := vtpmMigrateTestOrchestrator(t)
	require.Nil(t, orch.config.MigrationAppraiser)

	_, err := orch.MigrateVM(context.Background(), "vm1", "dest.example:10443", MigrateOptions{})
	require.ErrorIs(t, err, ErrMigrationDestinationNotAppraised)
	assertVTPMGuestUntouched(t, orch, coord, session)
}

func TestMigrateVM_VTPMLowerClassRefusedBeforeDestinationContact(t *testing.T) {
	orch, coord, session := vtpmMigrateTestOrchestrator(t)
	appraiser := &fakeAppraiser{err: ErrMigrationDestinationClassLower}
	orch.config.MigrationAppraiser = appraiser

	_, err := orch.MigrateVM(context.Background(), "vm1", "dest.example:10443", MigrateOptions{})
	require.ErrorIs(t, err, ErrMigrationDestinationClassLower)
	assert.NotErrorIs(t, err, ErrMigrationDestinationNotAppraised, "a lower class is an appraisal result, not a missing one")
	assert.Equal(t, 1, appraiser.calls)
	assert.Equal(t, "dest.example:10443", appraiser.destination)
	assert.Equal(t, "vm1", appraiser.spec.InstanceID)
	assertVTPMGuestUntouched(t, orch, coord, session)
}

// An appraiser that cannot reach a verdict leaves the destination unappraised.
func TestMigrateVM_VTPMAppraiserFailureIsNotAppraised(t *testing.T) {
	orch, coord, session := vtpmMigrateTestOrchestrator(t)
	cause := errors.New("appraisal service unreachable")
	orch.config.MigrationAppraiser = &fakeAppraiser{err: cause}

	_, err := orch.MigrateVM(context.Background(), "vm1", "dest.example:10443", MigrateOptions{})
	require.ErrorIs(t, err, ErrMigrationDestinationNotAppraised)
	assert.ErrorIs(t, err, cause)
	assertVTPMGuestUntouched(t, orch, coord, session)
}

func TestMigrateVM_VTPMAppraisedRefusedWithoutStateSource(t *testing.T) {
	orch, coord, session := vtpmMigrateTestOrchestrator(t)
	appraiser := &fakeAppraiser{}
	orch.config.MigrationAppraiser = appraiser

	_, err := orch.MigrateVM(context.Background(), "vm1", "dest.example:10443", MigrateOptions{})
	require.ErrorIs(t, err, ErrMigrationVTPMUnsupported)
	assert.Equal(t, 1, appraiser.calls)
	assertVTPMGuestUntouched(t, orch, coord, session)
}
