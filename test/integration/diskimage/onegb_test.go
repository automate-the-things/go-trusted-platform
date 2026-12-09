//go:build integration

package diskimage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgdiskimage "github.com/jeremyhahn/go-trusted-platform/pkg/diskimage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu/harness"
)

const (
	// oneGBBootMemory is the Raspberry Pi 3B+'s RAM in MB: the guest memory
	// the 1 GB boot gives the QEMU stand-in (docs/plans/2614.md slice 6).
	oneGBBootMemory = 1024

	// computeDefaultMemory is the VM memory, in MB, a compute node gives a
	// guest when its template sets none: pkg/compute DefaultConfig's
	// DefaultMemory (default_memory, docs/compute/engineering.md §4). The
	// rpi4 compute template sets none, so a 3B+ compute node built from it
	// would offer this to its first VM.
	computeDefaultMemory = 4096
)

// oneGBPlatformdMilestones are the serial lines that show platformd up on
// the 1 GB guest: OpenRC starts the service, and the default runlevel
// finishes with it (platformd's own log goes to
// /var/log/trusted-platform/platformd.log, not the console).
var oneGBPlatformdMilestones = []string{
	"Linux version",
	"Starting platformd",
	"login:",
}

// oneGBFailures are serial lines that mean 1 GB did not hold the node.
var oneGBFailures = []string{
	"ERROR: platformd failed to start",
	"invoked oom-killer",
	"Out of memory",
	"Kernel panic",
}

// TestOneGBBoot boots the image on the QEMU stand-in with the 3B+'s 1 GB
// and asserts platformd comes up with no OOM kill. It measures platformd's
// footprint, not the board's KVM behaviour (docs/plans/2614.md, Risks). It
// does not decide the 3B+ template: whether the node can also host a VM of
// computeDefaultMemory is the open question its build notes record.
func TestOneGBBoot(t *testing.T) {
	in := requireInputs(t)
	workDir := filepath.Join(in.workDir, "onegb")
	serialLog := filepath.Join(workDir, "boot.log")

	ctx, cancel := context.WithTimeout(context.Background(), firstBootTimeout)
	defer cancel()
	result, err := pkgdiskimage.Boot(ctx, pkgdiskimage.BootOptions{
		Image:     in.image,
		Firmware:  in.uboot,
		WorkDir:   workDir,
		SerialLog: serialLog,
		Expect:    oneGBPlatformdMilestones[len(oneGBPlatformdMilestones)-1],
		Memory:    oneGBBootMemory,
		Logger:    logging.DefaultLogger(),
	})
	if err != nil {
		t.Fatalf("1 GB boot: %v\n%s\n%s", err, harness.MissingMilestone(serialLog, oneGBPlatformdMilestones), bootLogReport(serialLog))
	}
	require.True(t, result.Expected)
	for _, m := range oneGBPlatformdMilestones {
		found, err := harness.SerialContains(serialLog, m)
		require.NoError(t, err)
		assert.True(t, found, "milestone %q missing from the 1 GB boot", m)
	}
	for _, bad := range oneGBFailures {
		found, err := harness.SerialContains(serialLog, bad)
		require.NoError(t, err)
		assert.False(t, found, "the 1 GB boot printed %q", bad)
	}
	if t.Failed() {
		t.Logf("1 GB boot serial log (%s):\n%s", serialLog, bootLogReport(serialLog))
	}
	t.Logf("guest memory %d MB; the compute default VM memory is %d MB", oneGBBootMemory, computeDefaultMemory)
}
