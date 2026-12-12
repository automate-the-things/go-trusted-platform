package store

import (
	"errors"
	"fmt"
)

// HostTenantFunc maps a host to the tenant that owns it. An empty tenant
// means the host is the platform's own. The mapping itself (enrolment
// record, IAM, inventory) is the caller's: the attestation records carry
// no tenant field, so the store reads it through this function.
type HostTenantFunc func(hostID string) (string, error)

// EventLister is the read side ListTenantEvents needs; every Store is one.
type EventLister interface {
	ListEvents(filter EventFilter) ([]*Event, error)
}

// ListTenantEvents returns the events filter selects on hosts owned by
// tenantID, newest first. filter.Limit counts only the tenant's events. A
// platform host's events reach no tenant; a platform-wide read uses
// Store.ListEvents. It works on any Store, so the FileStore and the DAOStore
// scope reads alike.
func ListTenantEvents(s EventLister, tenantID string, tenantOf HostTenantFunc, filter EventFilter) ([]*Event, error) {
	if tenantID == "" {
		return nil, errors.New("attestation store: tenant events read needs a tenant ID")
	}
	if tenantOf == nil {
		return nil, errors.New("attestation store: tenant events read needs a host-to-tenant map")
	}
	limit := filter.Limit
	filter.Limit = 0
	events, err := s.ListEvents(filter)
	if err != nil {
		return nil, err
	}
	owner := make(map[string]string)
	out := make([]*Event, 0, len(events))
	for _, e := range events {
		t, seen := owner[e.HostID]
		if !seen {
			t, err = tenantOf(e.HostID)
			if err != nil {
				return nil, fmt.Errorf("attestation store: tenant of host %q: %w", e.HostID, err)
			}
			owner[e.HostID] = t
		}
		if t == tenantID {
			out = append(out, e)
		}
	}
	return sortLimitEvents(out, limit), nil
}
