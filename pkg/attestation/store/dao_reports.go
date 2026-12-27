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
	"sort"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/reporting"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// AttestationReportEntity is the persisted most recent verdict for one
// device (reporting.Store), keyed by its device id.
type AttestationReportEntity struct {
	ID       uint64            `json:"id"`
	DeviceID string            `json:"device_id"`
	Report   *reporting.Report `json:"report"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *AttestationReportEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *AttestationReportEntity) SetEntityID(id uint64) { e.ID = id }

// PutReport implements reporting.Store: it replaces the device's stored
// report, so every node sharing the backend presents the same last verdict.
func (s *DAOStore) PutReport(r *reporting.Report) error {
	if r == nil {
		return errInvalidStoreConfig{Field: "report", Reason: "nil"}
	}
	if err := validReportDeviceID(r.DeviceID); err != nil {
		return err
	}
	return s.reports.Save(context.Background(), &AttestationReportEntity{
		ID:       attestationEntityID(r.DeviceID),
		DeviceID: r.DeviceID,
		Report:   r,
	})
}

// Reports implements reporting.Store, sorted by device id like the file
// store. A record that does not decode, or whose report does not carry its
// own device id, is skipped: one bad record must not make every other
// device "never collected".
func (s *DAOStore) Reports() ([]*reporting.Report, error) {
	var out []*reporting.Report
	add := func(e *AttestationReportEntity) {
		if e == nil || e.Report == nil || e.Report.DeviceID == "" || e.Report.DeviceID != e.DeviceID {
			return
		}
		out = append(out, e.Report)
	}
	err := daoSnapshot(context.Background(), s, s.reports.EntityType(), s.reports.ShardID(), s.reports.RequestTimeout(),
		func() *AttestationReportEntity { return &AttestationReportEntity{} }, nil, add)
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, nil
}

var _ reporting.Store = (*DAOStore)(nil)
