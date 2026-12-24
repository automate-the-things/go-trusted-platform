package store

import (
	"errors"
	"testing"
)

// daoTestTenants maps the hosts of daoTestEvents to two tenants; h4 has no
// tenant and belongs to the platform.
func daoTestTenants(hostID string) (string, error) {
	switch hostID {
	case "h1", "h3":
		return "tenant-a", nil
	case "h2":
		return "tenant-b", nil
	}
	return "", nil
}

func eventIDs(events []*Event) []string {
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.ID)
	}
	return out
}

func TestListTenantEvents_ExcludesOtherTenantsHosts(t *testing.T) {
	cases := []struct {
		name   string
		tenant string
		filter EventFilter
		want   []string
	}{
		{"tenant a every event", "tenant-a", EventFilter{}, []string{"e7", "e6", "e4", "e3", "e1"}},
		{"tenant b every event", "tenant-b", EventFilter{}, []string{"e8", "e5", "e2"}},
		{"limit applies after the tenant filter", "tenant-a", EventFilter{Limit: 2}, []string{"e7", "e6"}},
		{"since and until", "tenant-b", EventFilter{Since: daoTestHour(3), Until: daoTestHour(7)}, []string{"e5"}},
		{"kind", "tenant-a", EventFilter{Kind: EventKindEnrollSuccess}, []string{"e7", "e4", "e1"}},
		{"another tenant's host", "tenant-a", EventFilter{HostID: "h2"}, []string{}},
		{"own host", "tenant-b", EventFilter{HostID: "h2", Limit: 1}, []string{"e8"}},
		{"tenant with no hosts", "tenant-c", EventFilter{}, []string{}},
	}
	for name, s := range bothStores(t) {
		// A platform host's event reaches no tenant.
		if err := s.PutEvent(&Event{ID: "e9", Kind: EventKindEnrollSuccess, HostID: "h4", ManifestID: "m1", Timestamp: daoTestHour(9)}); err != nil {
			t.Fatalf("%s PutEvent e9: %v", name, err)
		}
		for _, tc := range cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				got, err := ListTenantEvents(s, tc.tenant, daoTestTenants, tc.filter)
				if err != nil {
					t.Fatalf("ListTenantEvents: %v", err)
				}
				ids := eventIDs(got)
				if len(ids) != len(tc.want) {
					t.Fatalf("got %v, want %v", ids, tc.want)
				}
				for i := range ids {
					if ids[i] != tc.want[i] {
						t.Fatalf("got %v, want %v", ids, tc.want)
					}
				}
			})
		}
	}
}

func TestListTenantEvents_Refusals(t *testing.T) {
	s := newTestStore(t)
	for _, e := range daoTestEvents() {
		if err := s.PutEvent(e); err != nil {
			t.Fatalf("PutEvent %s: %v", e.ID, err)
		}
	}
	if _, err := ListTenantEvents(s, "", daoTestTenants, EventFilter{}); err == nil {
		t.Fatal("an empty tenant read every event; want an error")
	}
	if _, err := ListTenantEvents(s, "tenant-a", nil, EventFilter{}); err == nil {
		t.Fatal("a nil host-to-tenant map read events; want an error")
	}
	boom := errors.New("tenant lookup down")
	failing := func(string) (string, error) { return "", boom }
	got, err := ListTenantEvents(s, "tenant-a", failing, EventFilter{})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the lookup error", err)
	}
	if got != nil {
		t.Fatalf("got %v events on a lookup error, want none", len(got))
	}
}
