package commands

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
)

// withDisklessNBDBoot points the boot at a kernel command line and records
// the order of the overlay attach and the manager creation (the unlock
// chain starts with the manager).
func withDisklessNBDBoot(t *testing.T, cmdline string, dev string, attachErr error) (*[]string, **platforminitrd.Config) {
	t.Helper()
	withBootSeams(t)
	setFlag(t, &bootDevice, "")
	path := filepath.Join(t.TempDir(), "cmdline")
	if err := os.WriteFile(path, []byte(cmdline), 0o600); err != nil {
		t.Fatalf("write cmdline: %v", err)
	}
	setFlag(t, &procCmdlinePath, path)
	order := &[]string{}
	setFlag(t, &attachDisklessNBD, func(context.Context) (string, error) {
		*order = append(*order, "attach")
		return dev, attachErr
	})
	var got *platforminitrd.Config
	m := &fakeManager{unlockedWith: "tpm-pcr"}
	setFlag(t, &createManager, func(_ context.Context, _ *logging.Logger, config *platforminitrd.Config, _ string) (platforminitrd.Manager, error) {
		*order = append(*order, "unlock")
		got = config
		return m, nil
	})
	return order, &got
}

func TestBoot_DisklessNBD_AttachesBeforeUnlock(t *testing.T) {
	order, got := withDisklessNBDBoot(t, "quiet platform_boot_model=diskless-nbd console=ttyS0\n", "/dev/nbd0", nil)

	if err := runBoot(context.Background()); err != nil {
		t.Fatalf("runBoot: %v", err)
	}
	if len(*order) != 2 || (*order)[0] != "attach" || (*order)[1] != "unlock" {
		t.Fatalf("order = %v, want [attach unlock]", *order)
	}
	if *got == nil || (*got).RootDevice != "/dev/nbd0" {
		t.Fatalf("unlock chain root device = %+v, want /dev/nbd0", *got)
	}
}

func TestBoot_DisklessNBD_AttachFailureStopsBeforeUnlock(t *testing.T) {
	attachErr := errors.New("overlay down")
	order, _ := withDisklessNBDBoot(t, "platform_boot_model=diskless-nbd", "", attachErr)

	err := runBoot(context.Background())
	if !errors.Is(err, attachErr) {
		t.Fatalf("runBoot err = %v, want the attach error", err)
	}
	if len(*order) != 1 || (*order)[0] != "attach" {
		t.Fatalf("order = %v, want [attach] (no unlock without the root)", *order)
	}
}

func TestBoot_DisklessNBD_EmptyDeviceRefused(t *testing.T) {
	order, _ := withDisklessNBDBoot(t, "platform_boot_model=diskless-nbd", "", nil)

	if err := runBoot(context.Background()); err == nil {
		t.Fatal("runBoot accepted an attach that returned no device")
	}
	if len(*order) != 1 {
		t.Fatalf("order = %v, want [attach]", *order)
	}
}

func TestBoot_DisklessNBD_OtherModelsNeedDevice(t *testing.T) {
	for name, cmdline := range map[string]string{
		"no model":    "quiet console=ttyS0",
		"other model": "platform_boot_model=diskless",
	} {
		t.Run(name, func(t *testing.T) {
			order, _ := withDisklessNBDBoot(t, cmdline, "/dev/nbd0", nil)
			if err := runBoot(context.Background()); err == nil {
				t.Fatal("runBoot without --device succeeded off the diskless-nbd model")
			}
			if len(*order) != 0 {
				t.Fatalf("order = %v, want no attach and no unlock", *order)
			}
		})
	}
}

func TestBoot_DisklessNBD_DuplicateModelRefused(t *testing.T) {
	order, _ := withDisklessNBDBoot(t, "platform_boot_model=diskless-nbd platform_boot_model=diskless-nbd", "/dev/nbd0", nil)

	if err := runBoot(context.Background()); err == nil {
		t.Fatal("runBoot accepted platform_boot_model twice")
	}
	if len(*order) != 0 {
		t.Fatalf("order = %v, want no attach", *order)
	}
}

func TestBoot_DisklessNBD_ExplicitDeviceSkipsAttach(t *testing.T) {
	order, got := withDisklessNBDBoot(t, "platform_boot_model=diskless-nbd", "/dev/nbd0", nil)
	setFlag(t, &bootDevice, "/dev/vda2")

	if err := runBoot(context.Background()); err != nil {
		t.Fatalf("runBoot: %v", err)
	}
	if len(*order) != 1 || (*order)[0] != "unlock" || (*got).RootDevice != "/dev/vda2" {
		t.Fatalf("order = %v root = %q, want [unlock] on /dev/vda2", *order, (*got).RootDevice)
	}
}
