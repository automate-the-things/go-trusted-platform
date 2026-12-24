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
