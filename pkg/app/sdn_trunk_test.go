package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
)

// TestCreateOVSBond_OneMemberAddsATrunkPort: a one-member bond that names
// type ovs and a bridge is added to the bridge as a plain trunk port under
// the member's name (OVS refuses a bond of one); every other one-member
// bond keeps the refusal.
func TestCreateOVSBond_OneMemberAddsATrunkPort(t *testing.T) {
	trunk := installer.BondConfig{
		Name:       "trunk0",
		Type:       installer.BondTypeOVS,
		Bridge:     "br-fabric",
		Interfaces: []string{"eth0"},
	}

	t.Run("trunk port, no bond", func(t *testing.T) {
		app := newDADTestApp(t)
		client := &fakeOVSClient{}
		app.ovsClient = client
		bond := trunk
		if err := app.createOVSBond(context.Background(), "br-fabric", &bond); err != nil {
			t.Fatalf("createOVSBond: %v", err)
		}
		if len(client.bonds) != 0 {
			t.Errorf("AddBond called for %v; a one-member trunk is not a bond", client.bonds)
		}
		if got := strings.Join(client.ports, ","); got != "br-fabric eth0" {
			t.Errorf("ports %q, want %q", got, "br-fabric eth0")
		}
	})

	t.Run("existing port is not an error", func(t *testing.T) {
		app := newDADTestApp(t)
		client := &fakeOVSClient{addPortErr: ovs.ErrPortExists}
		app.ovsClient = client
		bond := trunk
		if err := app.createOVSBond(context.Background(), "br-fabric", &bond); err != nil {
			t.Fatalf("createOVSBond with the port present: %v", err)
		}
	})

	t.Run("port failure is returned", func(t *testing.T) {
		app := newDADTestApp(t)
		client := &fakeOVSClient{addPortErr: errors.New("ovsdb down")}
		app.ovsClient = client
		bond := trunk
		if err := app.createOVSBond(context.Background(), "br-fabric", &bond); err == nil {
			t.Fatal("createOVSBond: want the AddPort error, got nil")
		}
	})

	refused := map[string]func(b *installer.BondConfig){
		"no type":   func(b *installer.BondConfig) { b.Type = "" },
		"no bridge": func(b *installer.BondConfig) { b.Bridge = "" },
	}
	for name, mutate := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			app := newDADTestApp(t)
			client := &fakeOVSClient{}
			app.ovsClient = client
			bond := trunk
			mutate(&bond)
			err := app.createOVSBond(context.Background(), "br-fabric", &bond)
			if err == nil || !strings.Contains(err.Error(), "needs at least 2 member interfaces") {
				t.Fatalf("createOVSBond: err %v, want the two-member refusal", err)
			}
			if len(client.ports) != 0 || len(client.bonds) != 0 {
				t.Errorf("refused bond touched OVS: ports %v bonds %v", client.ports, client.bonds)
			}
		})
	}
}

// TestZoneAddresses_OneMemberTrunkBond: a one-member trunk bond yields one
// tagged zone port per vlans entry on its bridge, as a two-member bond does,
// and never an address on the member itself.
func TestZoneAddresses_OneMemberTrunkBond(t *testing.T) {
	app := zoneAddressApp(t)
	app.NetworkConfig.Bonds[0].Interfaces = []string{"eth0"}

	got, err := app.zoneAddresses()
	if err != nil {
		t.Fatalf("zoneAddresses: %v", err)
	}
	want := []zoneAddress{
		{bridge: "br-fabric", port: "zone401", vlan: 401, addr: "10.4.1.10/24"},
		{bridge: "br-fabric", port: "zone406", vlan: 406, addr: "10.4.6.10/24"},
	}
	if len(got) != len(want) {
		t.Fatalf("zone addresses %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("zone address %d = %+v, want %+v", i, got[i], want[i])
		}
		if got[i].port == "eth0" {
			t.Errorf("zone address on the trunk member: %+v", got[i])
		}
	}
}
