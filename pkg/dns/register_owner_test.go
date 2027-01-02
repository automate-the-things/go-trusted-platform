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

package dns

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRegister_NewZoneHoldsEachAddressOnce: a registration that creates a zone
// stores one address record per owner name, also when the host is the name
// server or the zone itself.
func TestRegister_NewZoneHoldsEachAddressOnce(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		fqdn string
		want []string
	}{
		"a host":          {fqdn: "www.example.com", want: []string{"@", "ns1", "www"}},
		"the name server": {fqdn: "ns1.example.com", want: []string{"@", "ns1"}},
		"the bare domain": {fqdn: "example.com", want: []string{"@", "ns1"}},
	} {
		for kind, ip := range map[string]string{"A": "192.0.2.10", "AAAA": "2001:db8::10"} {
			t.Run(name+" "+kind, func(t *testing.T) {
				svc, err := NewService(&Params{
					TenantID: "platform",
					Config: &Config{
						AllowRegistration:         true,
						AllowInternalRegistration: true,
						AllowExternalRegistration: true,
					},
					Datastore: createTestDatastore(t),
				})
				require.NoError(t, err)

				_, err = svc.Register(ctx, tc.fqdn, ip)
				require.NoError(t, err)

				zone, err := svc.Zone(ctx, "example.com.")
				require.NoError(t, err)
				var owners []string
				for _, rec := range recordKinds[kind].records(&zone.RecordSet) {
					owners = append(owners, rec.name)
				}
				assert.Equal(t, tc.want, owners)
			})
		}
	}
}
