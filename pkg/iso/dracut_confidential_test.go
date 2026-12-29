package iso

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// confidentialCmdline is the command line of a confidential guest.
const confidentialCmdline = "platform_boot_model=confidential platform_verity_hash=sha256 platform_roothash=1111 ro console=ttyS0"

// newConfidentialNode is a guest whose host offers it everything a confidential
// boot must not use: a linked interface with a DHCP server, a partition with
// an installer's settings and an unlocked-looking LUKS mapping. embedded is
// the command line in its initramfs. platform-initrd mounts the root when
// opens is true.
func newConfidentialNode(t *testing.T, cmdline, embedded string, opens bool) *hookNode {
	t.Helper()
	node := newHookNode(t, cmdline)
	node.write("etc/kernel/cmdline", embedded+"\n", 0o600)
	node.iface("eth0", "02:00:00:00:00:01", true)
	node.lease("eth0", "from-the-host")
	node.write("dev/mapper/cryptroot", "", 0o600)
	result := "exit 1\n"
	if opens {
		result = `: > "$NODE/mounted"` + "\n"
	}
	node.write("usr/bin/platform-initrd", "#!/bin/sh\n"+`echo "platform-initrd $*" >> "$NODE/calls"`+"\n"+result, 0o700)
	return node
}

func TestConfidentialRoot_HookUsesNoNetworkAndNoLocalPartition(t *testing.T) {
	for name, tc := range map[string]struct {
		cmdline, embedded string
	}{
		"kernel line only":             {cmdline: confidentialCmdline},
		"embedded line only":           {cmdline: "ro", embedded: confidentialCmdline},
		"embedded line names diskless": {cmdline: confidentialCmdline, embedded: "platform_boot_model=diskless"},
		"beside a LUKS root":           {cmdline: diskCmdline + " " + confidentialCmdline, embedded: diskCmdline},
	} {
		for _, opens := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				node := newConfidentialNode(t, tc.cmdline, tc.embedded, opens)
				calls, console := node.boot()

				assert.Equal(t, opens, node.booted(), console)
				assert.Equal(t, "platform-initrd boot --root-mount "+node.dir+"/sysroot --verbose\n", calls)
				assert.Empty(t, node.read("sysroot/etc/hostname"))
				assert.Empty(t, node.read("sysroot/etc/network/interfaces"))
			})
		}
	}
}

func TestConfidentialRoot_HookNeedsAMountedRoot(t *testing.T) {
	node := newConfidentialNode(t, confidentialCmdline, "", true)
	node.write("usr/bin/platform-initrd", "#!/bin/sh\nexit 0\n", 0o700)
	_, console := node.boot()
	assert.False(t, node.booted(), console)
}

func TestConfidentialRoot_SetRootNamesNoDevice(t *testing.T) {
	const report = `platformd_set_root "$1"; echo "root=$root rootok=$rootok rootfstype=$rootfstype"`
	cmdline := diskCmdline + " " + confidentialCmdline
	require.Equal(t, "root="+platformdDisklessRoot+" rootok=1 rootfstype=", runBootModelShell(t, &cmdline, report))
}

func TestConfidentialRoot_ShellMatchesTheWholeWord(t *testing.T) {
	const ask = `if platformd_boots_confidential "$1"; then echo yes; else echo no; fi`
	for cmdline, want := range map[string]string{
		confidentialCmdline:                    "yes",
		"ro\tplatform_boot_model=confidential": "yes",
		"platform_boot_model=confidentialx":    "no",
		"xplatform_boot_model=confidential":    "no",
		disklessCmdline:                        "no",
		nbdCmdline:                             "no",
		diskCmdline:                            "no",
	} {
		assert.Equal(t, want, runBootModelShell(t, &cmdline, ask), cmdline)
	}
	assert.Equal(t, "no", runBootModelShell(t, nil, ask))
}
