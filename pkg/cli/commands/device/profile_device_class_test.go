package device

import (
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/spf13/cobra"
)

func TestProfileDeviceClassFlag_RoundTrip(t *testing.T) {
	var pf profileFlags
	cmd := &cobra.Command{Use: "create"}
	registerProfileFlags(cmd, &pf)
	if err := cmd.ParseFlags([]string{"--name", "mcu", "--device-class", "rp2350"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}

	created := newProfileCreateMessage(&pf, platformv1.DeviceRole_DEVICE_ROLE_UNSPECIFIED, "", nil)
	if created.GetDeviceClass() != "rp2350" {
		t.Fatalf("create message device_class = %q", created.GetDeviceClass())
	}

	output := buildProfileOutput(created)
	if output["device_class"] != "rp2350" {
		t.Fatalf("output = %v", output)
	}
	if _, present := buildProfileOutput(&platformv1.DeviceProfile{Id: 1, Name: "bare"})["device_class"]; present {
		t.Fatal("an absent device_class must be omitted")
	}

	fetched := &platformv1.DeviceProfile{Id: 7, Name: "mcu", DeviceClass: "rp2350"}
	if err := applyProfileUpdateFlags(fetched, &profileFlags{model: "m"}, "", nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fetched.GetDeviceClass() != "rp2350" {
		t.Fatal("an update without --device-class must keep the fetched class")
	}
	if err := applyProfileUpdateFlags(fetched, &profileFlags{deviceClass: "stm32h5"}, "", nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fetched.GetDeviceClass() != "stm32h5" {
		t.Fatalf("update flag not applied: %q", fetched.GetDeviceClass())
	}

	for _, sub := range newProfileCommand(nil).Commands() {
		if sub.Name() != "create" && sub.Name() != "update" {
			continue
		}
		if sub.Flags().Lookup("device-class") == nil {
			t.Errorf("%s missing flag --device-class", sub.Name())
		}
	}
}
