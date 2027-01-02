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
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errCov964Session = &MessageError{Msg: "fake migration session failure"}

var errCov964Finalize = &MessageError{Msg: "fake destination finalize failure"}

func TestCov964_RealMigrateSessionNeedsAConnectedMonitor(t *testing.T) {
	ctx := context.Background()
	logger := logging.DefaultLogger()
	mon := qemu.NewMonitor(filepath.Join(shortSocketDir(t), "qmp.sock"), time.Second, logger)
	session := &realMigrateSession{mon: mon, mgr: qemu.NewMigrationManager(mon, logger)}

	tests := []struct {
		name string
		call func() error
	}{
		{"Pause", func() error { return session.Pause(ctx) }},
		{"Resume", func() error { return session.Resume(ctx) }},
		{"ObjectAdd", func() error {
			return session.ObjectAdd(ctx, "tls-creds-x509", "migtls", map[string]interface{}{"endpoint": "client"})
		}},
		{"SetParameters", func() error { return session.SetParameters(ctx, &qemu.MigrationParams{TLSCreds: "migtls"}) }},
		{"SetCapabilities", func() error { return session.SetCapabilities(ctx, []string{"x-ignore-shared"}) }},
		{"Migrate", func() error { return session.Migrate(ctx, "tcp:127.0.0.1:4444") }},
		{"Status", func() error {
			status, err := session.Status(ctx)
			assert.Nil(t, status)
			return err
		}},
		{"Cancel", func() error { return session.Cancel(ctx) }},
		{"Quit", func() error { return session.Quit(ctx) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorIs(t, tt.call(), qemu.ErrMonitorNotConnected{})
		})
	}
}

// cov964Session is a migration session whose rollback and teardown calls can
// fail, so a test can prove those failures never decide the migration outcome.
type cov964Session struct {
	*fakeMigrateSession
	cancelErr error
	resumeErr error
	quitErr   error
}

func (s *cov964Session) Cancel(ctx context.Context) error {
	s.cancelled = true
	return s.cancelErr
}

func (s *cov964Session) Resume(ctx context.Context) error {
	s.resumed = true
	return s.resumeErr
}

func (s *cov964Session) Quit(ctx context.Context) error {
	s.quit = true
	return s.quitErr
}

// cov964Coordinator is a destination whose Finalize can fail. It records every
// Finalize call through the embedded fake.
type cov964Coordinator struct {
	*fakeCoordinator
	failFinalize  error
	finalizeCalls int
}

func (c *cov964Coordinator) Finalize(ctx context.Context, destination string, spec MigrationSpec, streamErr error) error {
	c.finalizeCalls++
	if err := c.fakeCoordinator.Finalize(ctx, destination, spec, streamErr); err != nil {
		return err
	}
	return c.failFinalize
}

// cov964Migration wires a running "vm1" for a cold migration with a session
// and destination that can fail where the shared fakes cannot.
func cov964Migration(t *testing.T) (*QEMUOrchestrator, *cov964Session, *cov964Coordinator) {
	t.Helper()
	orch, coord, _, fake := migrateTestOrchestrator(t, false)
	sess := &cov964Session{fakeMigrateSession: fake}
	dest := &cov964Coordinator{fakeCoordinator: coord}
	orch.config.MigrationCoordinator = dest

	prev := vmMigrationSessionFor
	vmMigrationSessionFor = func(ctx context.Context, o *QEMUOrchestrator, inst *qemuInstance) (MigrationSession, error) {
		return sess, nil
	}
	t.Cleanup(func() { vmMigrationSessionFor = prev })
	return orch, sess, dest
}

func TestCov964_MigrateVMFailureKeepsTheSource(t *testing.T) {
	cases := []struct {
		name        string
		setup       func(*cov964Session, *cov964Coordinator)
		wantMsg     string
		wantPaused  bool
		wantResumed bool
	}{
		{
			name:    "set parameters fails",
			setup:   func(s *cov964Session, _ *cov964Coordinator) { s.failAt = "SetParameters" },
			wantMsg: "migrate-set-parameters failed",
		},
		{
			name:    "pause fails",
			setup:   func(s *cov964Session, _ *cov964Coordinator) { s.failAt = "Pause" },
			wantMsg: "pause for cold migration failed",
		},
		{
			name: "set capabilities fails and every rollback step fails",
			setup: func(s *cov964Session, c *cov964Coordinator) {
				s.failAt = "SetCapabilities"
				s.cancelErr = errCov964Rollback
				s.resumeErr = errCov964Rollback
				c.failFinalize = errCov964Rollback
			},
			wantMsg:     "migrate-set-capabilities failed",
			wantPaused:  true,
			wantResumed: true,
		},
		{
			name:        "status query fails",
			setup:       func(s *cov964Session, _ *cov964Coordinator) { s.failAt = "Status" },
			wantMsg:     "query-migrate failed",
			wantPaused:  true,
			wantResumed: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orch, sess, dest := cov964Migration(t)
			tc.setup(sess, dest)

			_, err := migrateOnFakeClock(t, orch, MigrateOptions{})
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrMigrationFailed)
			cov964WrappedMsg(t, err, tc.wantMsg)

			assert.Equal(t, tc.wantPaused, sess.paused)
			assert.Equal(t, tc.wantResumed, sess.resumed)
			assert.False(t, sess.quit, "a failed migration must not quit the source")
			assert.Equal(t, 1, dest.finalizeCalls, "the destination receiver is aborted once")
			assert.Error(t, dest.finalizeErr, "the abort carries the failure")

			_, getErr := orch.Get(context.Background(), "vm1")
			assert.NoError(t, getErr, "the source VM survives")
		})
	}
}

func TestCov964_MigrateVMSessionUnavailable(t *testing.T) {
	orch, _, dest := cov964Migration(t)
	vmMigrationSessionFor = func(ctx context.Context, o *QEMUOrchestrator, inst *qemuInstance) (MigrationSession, error) {
		return nil, errCov964Session
	}

	_, err := orch.MigrateVM(context.Background(), "vm1", "dest.example:10443", MigrateOptions{})
	assert.Same(t, errCov964Session, err, "the session error is returned unwrapped")
	assert.Same(t, errCov964Session, dest.finalizeErr, "the destination learns why it was aborted")
}

func TestCov964_MigrateVMDestinationFinalizeFails(t *testing.T) {
	orch, sess, dest := cov964Migration(t)
	dest.failFinalize = errCov964Finalize

	_, err := migrateOnFakeClock(t, orch, MigrateOptions{})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrMigrationFailed)
	assert.ErrorIs(t, err, errCov964Finalize)
	cov964WrappedMsg(t, err, "destination finalize failed")
	assert.NoError(t, dest.finalizeErr, "finalize reported a successful stream")
	assert.False(t, sess.quit, "the source is kept when the destination did not take the guest")

	_, getErr := orch.Get(context.Background(), "vm1")
	assert.NoError(t, getErr)
}

func TestCov964_MigrateVMSourceQuitFailureStillRetires(t *testing.T) {
	orch, sess, _ := cov964Migration(t)
	sess.quitErr = errCov964Rollback
	orch.mu.RLock()
	workDir := orch.instances["vm1"].instance.Config.WorkDir
	orch.mu.RUnlock()

	result, err := migrateOnFakeClock(t, orch, MigrateOptions{})
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.True(t, sess.quit)

	_, getErr := orch.Get(context.Background(), "vm1")
	assert.ErrorIs(t, getErr, ErrInstanceNotFound)
	assert.NoDirExists(t, workDir, "the retired VM's work directory is removed")
}

func TestCov964_MigrateVMDeadlineCancelsTheStream(t *testing.T) {
	orch, sess, dest := cov964Migration(t)
	sess.statusResult = qemu.MigrationStatusActive

	var err error
	synctest.Test(t, func(*testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err = orch.MigrateVM(ctx, "vm1", "dest.example:10443", MigrateOptions{})
	})
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.True(t, sess.cancelled, "the stuck stream is cancelled")
	assert.True(t, sess.resumed, "the cold-paused guest is resumed")
	assert.ErrorIs(t, dest.finalizeErr, ErrMigrationFailed)
}

func TestCov964_MigrateVMUnknownInstance(t *testing.T) {
	orch, _, dest := cov964Migration(t)

	_, err := orch.MigrateVM(context.Background(), "ghost", "dest.example:10443", MigrateOptions{})
	assert.ErrorIs(t, err, ErrInstanceNotFound)
	assert.False(t, dest.prepared, "the destination is never contacted")

	orch.retireMigratedInstance("ghost", MigrateModeCold)
	_, getErr := orch.Get(context.Background(), "vm1")
	assert.NoError(t, getErr, "retiring an unknown VM leaves the others alone")
}
