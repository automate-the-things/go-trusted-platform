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

package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/reporting"
)

// The daemon hands the attestation store to the reporting cache through a
// reporting.Store type assertion, so a DAO store that is not one would drop
// every persisted verdict once shared storage is configured.
func TestDAOStore_ReportsSharedAcrossInstances(t *testing.T) {
	mock := newDAOTestMock(t)
	a := newDAOTestStore(t, mock)
	b := newDAOTestStore(t, mock)

	var st Store = a
	rs, ok := st.(reporting.Store)
	require.True(t, ok, "DAOStore must implement reporting.Store")

	require.NoError(t, rs.PutReport(&reporting.Report{DeviceID: "dev-b", Verified: true, CollectedAt: daoTestHour(1)}))
	require.NoError(t, rs.PutReport(&reporting.Report{DeviceID: "dev-a", Status: "failed", CollectedAt: daoTestHour(1)}))
	// A second report for the same device replaces the first.
	require.NoError(t, rs.PutReport(&reporting.Report{DeviceID: "dev-a", Verified: true, Status: "verified", CollectedAt: daoTestHour(2)}))

	got, err := b.Reports()
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "dev-a", got[0].DeviceID)
	assert.Equal(t, "verified", got[0].Status)
	assert.True(t, got[0].CollectedAt.Equal(daoTestHour(2)))
	assert.Equal(t, "dev-b", got[1].DeviceID)
	assert.True(t, got[1].Verified)
}

func TestDAOStore_ReportsEmpty(t *testing.T) {
	s := newDAOTestStore(t, newDAOTestMock(t))
	got, err := s.Reports()
	require.NoError(t, err)
	assert.Empty(t, got)
}

// A node switching to shared storage keeps its last verdicts: the one-time
// import carries the node-local report files into the DAO store, and a
// second import changes nothing.
func TestImportFileStore_ImportsReportsIdempotent(t *testing.T) {
	fs := newTestStore(t)
	require.NoError(t, fs.PutReport(&reporting.Report{DeviceID: "dev-b", Verified: true, Status: "verified", CollectedAt: daoTestHour(1)}))
	require.NoError(t, fs.PutReport(&reporting.Report{DeviceID: "dev-a", Status: "failed", CollectedAt: daoTestHour(2)}))
	mock := newDAOTestMock(t)
	ds := newDAOTestStore(t, mock)

	res, err := ImportFileStore(context.Background(), fs, ds)
	require.NoError(t, err)
	assert.Equal(t, 2, res.Reports)

	want, err := fs.Reports()
	require.NoError(t, err)
	got, err := ds.Reports()
	require.NoError(t, err)
	require.Len(t, got, len(want))
	for i := range want {
		assert.Equal(t, want[i].DeviceID, got[i].DeviceID)
		assert.Equal(t, want[i].Status, got[i].Status)
		assert.Equal(t, want[i].Verified, got[i].Verified)
		assert.True(t, want[i].CollectedAt.Equal(got[i].CollectedAt))
	}

	snap := mock.GetAllData(entityTypeAttestationReport)
	res2, err := ImportFileStore(context.Background(), fs, ds)
	require.NoError(t, err)
	assert.Equal(t, res, res2)
	assert.Equal(t, snap, mock.GetAllData(entityTypeAttestationReport), "second import changed the report records")
}

// The daemon runs the import at every start on shared storage, and the
// node-local files are no longer written once the node serves the DAO
// store. A restart must not put a node's old file report over a newer one
// another node collected into the shared store.
func TestImportFileStore_KeepsNewerSharedReport(t *testing.T) {
	fs := newTestStore(t)
	require.NoError(t, fs.PutReport(&reporting.Report{DeviceID: "dev-a", Verified: true, Status: "verified", CollectedAt: daoTestHour(1)}))
	require.NoError(t, fs.PutReport(&reporting.Report{DeviceID: "dev-b", Verified: true, Status: "verified", CollectedAt: daoTestHour(5)}))
	mock := newDAOTestMock(t)
	ds := newDAOTestStore(t, mock)
	// dev-a: the shared store already holds a newer verdict (another node).
	require.NoError(t, ds.PutReport(&reporting.Report{DeviceID: "dev-a", Status: "failed", CollectedAt: daoTestHour(3)}))
	// dev-b: the shared store holds an older verdict; the file one is newer.
	require.NoError(t, ds.PutReport(&reporting.Report{DeviceID: "dev-b", Status: "failed", CollectedAt: daoTestHour(2)}))

	res, err := ImportFileStore(context.Background(), fs, ds)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Reports, "only the newer file report is imported")
	assert.Equal(t, 1, res.ReportsKept, "the newer shared report is kept")

	got, err := ds.Reports()
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "dev-a", got[0].DeviceID)
	assert.Equal(t, "failed", got[0].Status, "an old file report replaced a newer shared one")
	assert.True(t, got[0].CollectedAt.Equal(daoTestHour(3)))
	assert.Equal(t, "dev-b", got[1].DeviceID)
	assert.Equal(t, "verified", got[1].Status)
	assert.True(t, got[1].CollectedAt.Equal(daoTestHour(5)))

	snap := mock.GetAllData(entityTypeAttestationReport)
	res2, err := ImportFileStore(context.Background(), fs, ds)
	require.NoError(t, err)
	assert.Equal(t, 1, res2.Reports, "an already-imported report still counts as imported")
	assert.Equal(t, 1, res2.ReportsKept)
	assert.Equal(t, snap, mock.GetAllData(entityTypeAttestationReport), "second import changed the report records")
}

// A malformed report file fails the import with its path, like a malformed
// manifest or event file, instead of silently dropping a device's verdict.
func TestImportFileStore_FailsOnMalformedReportFile(t *testing.T) {
	fs := newTestStore(t)
	require.NoError(t, fs.PutReport(&reporting.Report{DeviceID: "dev-a", CollectedAt: daoTestHour(1)}))
	bad := filepath.Join(fs.root, reportsDir, "dev-bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("{not json"), 0o600))

	_, err := ImportFileStore(context.Background(), fs, newDAOTestStore(t, newDAOTestMock(t)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), bad)
}

// The DAO store refuses the same report keys the file store does, so a
// device id never means one thing on a file-backed node and another on a
// DAO-backed one.
func TestDAOStore_PutReportRejectsBadKeys(t *testing.T) {
	s := newDAOTestStore(t, newDAOTestMock(t))
	require.Error(t, s.PutReport(nil))
	for _, id := range []string{"", "../x", "a/b", ".hidden", `a\b`} {
		err := s.PutReport(&reporting.Report{DeviceID: id})
		var bad ErrInvalidReportDeviceID
		require.ErrorAs(t, err, &bad, id)
	}
}
