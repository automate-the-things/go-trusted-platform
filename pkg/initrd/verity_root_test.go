package initrd

import (
	"context"
	"strings"
	"testing"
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
