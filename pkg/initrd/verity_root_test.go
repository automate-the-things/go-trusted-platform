package initrd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// verityTableOf returns the device-mapper table of the one dmsetup create the
// recorder saw.
func verityTableOf(t *testing.T, rec *disklessRecorder) string {
	t.Helper()
	table := ""
	for _, call := range rec.calls {
		if rest, ok := strings.CutPrefix(call, "dmsetup create platform-root --readonly --table "); ok {
			if table != "" {
				t.Fatalf("two tables: %q and %q", table, rest)
			}
			table = rest
		}
	}
	if table == "" {
		t.Fatalf("no dm-verity table in %q", rec.calls)
	}
	return table
}

func TestMountDisklessRoot_TableUnchanged(t *testing.T) {
	rec := &disklessRecorder{}
	if _, err := MountDisklessRoot(context.Background(), testDisklessConfig(t, artifactServer(t, nil), rec)); err != nil {
		t.Fatalf("MountDisklessRoot: %v", err)
	}
	const want = "0 16 verity 1 /dev/loop10 /dev/loop11 4096 4096 2 0 sha256 " +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef " +
		"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 1 panic_on_corruption"
	if got := verityTableOf(t, rec); got != want {
		t.Fatalf("table = %q, want %q", got, want)
	}
}

// sysDisk is one block device of a test's /sys/block; without a serial number
// the attribute does not exist.
type sysDisk struct {
	name, serial string
	bytes        int
}

func writeSysDisk(t *testing.T, sysDir string, disk sysDisk) {
	t.Helper()
	dir := filepath.Join(sysDir, disk.name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "size"), []byte(strconv.Itoa(disk.bytes/512)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if disk.serial == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "serial"), []byte(disk.serial), 0o600); err != nil {
		t.Fatal(err)
	}
}

// testConfidentialConfig is a guest with the given disks and the parameters of
// the test image.
func testConfidentialConfig(t *testing.T, rec *disklessRecorder, disks ...sysDisk) ConfidentialRootConfig {
	t.Helper()
	workDir, sysDir := t.TempDir(), t.TempDir()
	for _, disk := range disks {
		writeSysDisk(t, sysDir, disk)
	}
	return ConfidentialRootConfig{
		Params: disklessroot.ConfidentialParams{
			Hash:       disklessroot.HashAlgorithm,
			RootHash:   testRootHash,
			Salt:       testSalt,
			RootFSSize: int64(len(testRootFS)),
			VeritySize: int64(len(testVerity)),
		},
		WorkDir:   workDir,
		RootMount: filepath.Join(workDir, "sysroot"),
		Runner:    rec.run,
		SysDir:    sysDir,
		DiskWait:  time.Millisecond,
	}
}

var (
	testRootDisk   = sysDisk{name: "vdc", serial: disklessroot.RootDiskSerial, bytes: len(testRootFS)}
	testVerityDisk = sysDisk{name: "vda", serial: disklessroot.VerityDiskSerial, bytes: len(testVerity)}
)

func TestMountConfidentialRoot_FindsDisksBySerial(t *testing.T) {
	rec := &disklessRecorder{}
	cfg := testConfidentialConfig(t, rec, testRootDisk, testVerityDisk,
		sysDisk{name: "loop0"}, sysDisk{name: "vdb", serial: "tp-root-old", bytes: len(testRootFS)})
	mount, err := MountConfidentialRoot(context.Background(), cfg)
	if err != nil {
		t.Fatalf("MountConfidentialRoot: %v", err)
	}
	if mount.DataDisk != "/dev/vdc" || mount.HashDisk != "/dev/vda" || mount.RootMount != cfg.RootMount {
		t.Fatalf("mount = %#v", mount)
	}
	overlay := filepath.Join(cfg.WorkDir, "overlay")
	want := []string{
		"dmsetup create platform-root --readonly --table " +
			"0 16 verity 1 /dev/vdc /dev/vda 4096 4096 2 0 sha256 " + testRootHash + " " + testSalt + " 1 panic_on_corruption",
		"mount -t squashfs -o ro /dev/mapper/platform-root " + mount.LowerDir,
		"mount -t tmpfs -o mode=755,size=25% tmpfs " + overlay,
		"mount -t overlay -o lowerdir=" + mount.LowerDir + ",upperdir=" + overlay + "/upper,workdir=" + overlay + "/work overlay " + cfg.RootMount,
	}
	if !slices.Equal(rec.calls, want) {
		t.Fatalf("commands:\n%s\nwant:\n%s", strings.Join(rec.calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestMountConfidentialRoot_WaitsForALateDisk(t *testing.T) {
	rec := &disklessRecorder{}
	cfg := testConfidentialConfig(t, rec, testRootDisk)
	cfg.DiskWait = time.Minute
	// The disk appears whole: its directory is renamed into place.
	staged := t.TempDir()
	writeSysDisk(t, staged, testVerityDisk)
	renamed := make(chan error, 1)
	timer := time.AfterFunc(20*time.Millisecond, func() {
		renamed <- os.Rename(filepath.Join(staged, testVerityDisk.name), filepath.Join(cfg.SysDir, testVerityDisk.name))
	})
	defer timer.Stop()
	if _, err := MountConfidentialRoot(context.Background(), cfg); err != nil {
		t.Fatalf("MountConfidentialRoot: %v", err)
	}
	if err := <-renamed; err != nil {
		t.Fatal(err)
	}
}

func TestMountConfidentialRoot_MissingDiskRefused(t *testing.T) {
	for _, tc := range []struct {
		present sysDisk
		missing string
	}{
		{testVerityDisk, disklessroot.RootDiskSerial},
		{testRootDisk, disklessroot.VerityDiskSerial},
	} {
		rec := &disklessRecorder{}
		_, err := MountConfidentialRoot(context.Background(), testConfidentialConfig(t, rec, tc.present))
		var missing *RootDiskMissingError
		if !errors.As(err, &missing) || missing.Serial != tc.missing {
			t.Errorf("error = %v, want %s missing", err, tc.missing)
		}
		if len(rec.calls) != 0 {
			t.Errorf("commands ran without %s: %q", tc.missing, rec.calls)
		}
	}
}

func TestMountConfidentialRoot_CancelledWaitEnds(t *testing.T) {
	cfg := testConfidentialConfig(t, &disklessRecorder{})
	cfg.DiskWait = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := MountConfidentialRoot(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestMountConfidentialRoot_TwoDisksWithOneSerialRefused(t *testing.T) {
	for _, twin := range []sysDisk{testRootDisk, testVerityDisk} {
		rec := &disklessRecorder{}
		second := twin
		second.name = "vdz"
		_, err := MountConfidentialRoot(context.Background(), testConfidentialConfig(t, rec, testRootDisk, testVerityDisk, second))
		var ambiguous *RootDiskAmbiguousError
		if !errors.As(err, &ambiguous) || ambiguous.Serial != twin.serial || ambiguous.Disks != [2]string{twin.name, "vdz"} {
			t.Errorf("error = %v, want two disks with %s refused", err, twin.serial)
		}
		if len(rec.calls) != 0 {
			t.Errorf("commands ran: %q", rec.calls)
		}
	}
}

func TestMountConfidentialRoot_SizeMismatchRefused(t *testing.T) {
	for _, wrong := range []sysDisk{testRootDisk, testVerityDisk} {
		for _, delta := range []int{-512, 512} {
			rec := &disklessRecorder{}
			cfg := testConfidentialConfig(t, rec, testRootDisk, testVerityDisk)
			resized := wrong
			resized.bytes += delta
			writeSysDisk(t, cfg.SysDir, resized)
			_, err := MountConfidentialRoot(context.Background(), cfg)
			var size *RootDiskSizeError
			if !errors.As(err, &size) || size.Serial != wrong.serial || size.Got != int64(resized.bytes) || size.Want != int64(wrong.bytes) {
				t.Errorf("error = %v, want the size of %s refused", err, wrong.serial)
			}
			if len(rec.calls) != 0 {
				t.Errorf("commands ran: %q", rec.calls)
			}
		}
	}
}

// TestMountConfidentialRoot_UnreadableDisksRefused: what sysfs does not say is
// an error, never a disk taken unchecked.
func TestMountConfidentialRoot_UnreadableDisksRefused(t *testing.T) {
	sizeOf := func(cfg ConfidentialRootConfig) string {
		return filepath.Join(cfg.SysDir, testVerityDisk.name, "size")
	}
	for name, tc := range map[string]struct {
		breakSys func(cfg *ConfidentialRootConfig) error
		want     error
	}{
		"no list of devices": {func(cfg *ConfidentialRootConfig) error {
			cfg.SysDir = filepath.Join(cfg.SysDir, "missing")
			return nil
		}, os.ErrNotExist},
		"no size": {func(cfg *ConfidentialRootConfig) error { return os.Remove(sizeOf(*cfg)) }, os.ErrNotExist},
		"a size that is no number": {func(cfg *ConfidentialRootConfig) error {
			return os.WriteFile(sizeOf(*cfg), []byte("many\n"), 0o600)
		}, strconv.ErrSyntax},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &disklessRecorder{}
			cfg := testConfidentialConfig(t, rec, testRootDisk, testVerityDisk)
			if err := tc.breakSys(&cfg); err != nil {
				t.Fatal(err)
			}
			if _, err := MountConfidentialRoot(context.Background(), cfg); !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if len(rec.calls) != 0 {
				t.Errorf("commands ran: %q", rec.calls)
			}
		})
	}
}

func TestMountConfidentialRoot_VerityFailureMountsNothing(t *testing.T) {
	rec := &disklessRecorder{fail: map[string]error{"dmsetup create": errors.New("refused")}}
	_, err := MountConfidentialRoot(context.Background(), testConfidentialConfig(t, rec, testRootDisk, testVerityDisk))
	var cmdErr *DisklessCommandError
	if !errors.As(err, &cmdErr) || len(rec.calls) != 1 {
		t.Fatalf("error = %v after %q, want one refused dmsetup", err, rec.calls)
	}
}
