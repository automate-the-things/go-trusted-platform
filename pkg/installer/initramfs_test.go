package installer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testKernelVersion = "6.12.85-0-lts"
	testCmdline       = "platform_boot_model=diskless"
	testInitrdEpoch   = int64(1700000000)
)

// newcEntry renders one entry of a newc archive.
func newcEntry(name string, mode, ino, uid, nlink, mtime, devMinor uint32, body string) []byte {
	e := cpioEntry{name: name, data: []byte(body)}
	e.fields[cpioIno], e.fields[cpioMode], e.fields[cpioUID] = ino, mode, uid
	e.fields[cpioNlink], e.fields[cpioMtime], e.fields[cpioDevMinor] = nlink, mtime, devMinor
	var out bytes.Buffer
	e.write(&out)
	return out.Bytes()
}

// dracutArchive is an initramfs as dracut leaves it, in the order given by
// reversed, with the times, inodes and owner of one build.
func dracutArchive(reversed bool, stamp uint32) []byte {
	entries := [][]byte{
		newcEntry(".", 0o040755, stamp+1, stamp, 2, stamp, stamp, ""),
		newcEntry("bin", 0o120777, stamp+2, stamp, 1, stamp, stamp, "usr/bin"),
		newcEntry("init", 0o100755, stamp+3, stamp, 1, stamp, stamp, "#!/bin/sh\n"),
		newcEntry("usr", 0o040755, stamp+4, stamp, 3, stamp, stamp, ""),
		newcEntry("usr/bin", 0o040755, stamp+5, stamp, 2, stamp, stamp, ""),
	}
	var out bytes.Buffer
	for i := range entries {
		if reversed {
			i = len(entries) - 1 - i
		}
		out.Write(entries[i])
	}
	out.Write(newcEntry(cpioTrailer, 0, 0, 0, 1, 0, 0, ""))
	return out.Bytes()
}

// installedTree is an installed root with a kernel, its modules, the stub and
// platform-initrd, and a PATH whose chroot stands in for dracut: it leaves
// archive as the initramfs and records its arguments and SOURCE_DATE_EPOCH.
func installedTree(t *testing.T, archive []byte) (tree BootTree, calls string) {
	t.Helper()
	bin, dir := t.TempDir(), t.TempDir()
	calls = filepath.Join(bin, "calls")
	source := filepath.Join(bin, "archive")
	require.NoError(t, os.WriteFile(source, archive, 0o600))
	chroot := "#!/bin/sh\nroot=$1\necho \"epoch=${SOURCE_DATE_EPOCH-unset} $*\" >> '" + calls + "'\n" +
		"for last; do :; done\ncat '" + source + "' > \"$root$last\"\n"
	for name, script := range map[string]string{
		"chroot": chroot, "modprobe": "#!/bin/sh\n",
		"mount":  "#!/bin/sh\necho \"mount $*\" >> '" + calls + "'\n",
		"umount": "#!/bin/sh\necho \"umount $*\" >> '" + calls + "'\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755))
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SOURCE_DATE_EPOCH", "")
	require.NoError(t, os.Unsetenv("SOURCE_DATE_EPOCH"))

	for rel, content := range map[string]string{
		"boot/vmlinuz-lts":                                  "kernel",
		"usr/bin/platform-initrd":                           "platform-initrd-elf",
		"lib/modules/" + testKernelVersion + "/modules.dep": "",
		// What the install of the scratch image left behind.
		"etc/kernel/cmdline":                          "root=UUID=scratch ro\n",
		"etc/dracut.conf.d/99-platformd-cmdline.conf": "kernel_cmdline=\"root=UUID=scratch ro\"\n",
	} {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	return BootTree{Dir: dir, Config: &Config{OS: &OSConfig{OS: "alpine", Version: "3.22", Architecture: "x86_64"}}}, calls
}

// The command line in the initramfs is the caller's, byte for byte, in both
// places dracut and the platform's hook read it from, and nothing of the line
// the install wrote stays.
func TestBuildInitramfs_CommandLineIsTheCallers(t *testing.T) {
	tree, calls := installedTree(t, dracutArchive(false, 7))

	path, err := tree.BuildInitramfs(context.Background(), testCmdline, testInitrdEpoch)

	require.NoError(t, err)
	assert.Equal(t, filepath.Join(tree.Dir, "boot", "initramfs-"+testKernelVersion), path)
	line, err := os.ReadFile(filepath.Join(tree.Dir, "etc", "kernel", "cmdline"))
	require.NoError(t, err)
	assert.Equal(t, testCmdline+"\n", string(line))
	conf, err := os.ReadFile(filepath.Join(tree.Dir, "etc", "dracut.conf.d", "99-platformd-cmdline.conf"))
	require.NoError(t, err)
	assert.Equal(t, "kernel_cmdline=\""+testCmdline+"\"\n", string(conf))
	log, err := os.ReadFile(calls)
	require.NoError(t, err)
	assert.Contains(t, string(log), "epoch=1700000000 "+tree.Dir+" dracut --force --no-hostonly --kver "+testKernelVersion)
	assert.Contains(t, string(log), " --reproducible ")
	assert.Equal(t, 3, strings.Count(string(log), "umount "), "the tree is left mounted")
}

// Two runs of dracut differ in order, times, inodes, devices and owner. None
// of it reaches the archive the platform writes.
func TestBuildInitramfs_KeepsNothingOfTheRun(t *testing.T) {
	var built [][]byte
	for run, reversed := range []bool{false, true} {
		tree, _ := installedTree(t, dracutArchive(reversed, uint32(100*(run+1))))
		path, err := tree.BuildInitramfs(context.Background(), testCmdline, testInitrdEpoch)
		require.NoError(t, err)
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		built = append(built, data)
	}

	assert.Equal(t, built[0], built[1])
	entries, err := parseCPIO(built[0])
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.name)
		assert.Zero(t, e.fields[cpioUID], e.name)
		assert.Equal(t, uint32(testInitrdEpoch), e.fields[cpioMtime], e.name)
	}
	assert.Equal(t, []string{".", "bin", "init", "usr", "usr/bin", "usr/bin/platform-initrd"}, names)
	assert.Equal(t, "platform-initrd-elf", string(entries[5].data))
	assert.Equal(t, uint32(0o100755), entries[5].fields[cpioMode])
}

// The names of one file stay one file, whichever name dracut wrote the
// content under, and a file of the same number on another device stays apart.
func TestReproducibleCPIO_KeepsHardLinks(t *testing.T) {
	var built [][]byte
	for _, order := range [][]string{{"b", "a"}, {"a", "b"}} {
		archive := newcEntry(order[0], 0o100755, 9, 0, 2, 1, 1, "")
		archive = append(archive, newcEntry(order[1], 0o100755, 9, 0, 2, 1, 1, "shared")...)
		archive = append(archive, newcEntry("c", 0o100644, 9, 0, 1, 1, 2, "other")...)
		archive = append(archive, newcEntry(cpioTrailer, 0, 0, 0, 1, 0, 0, "")...)
		entries, err := parseCPIO(archive)
		require.NoError(t, err)
		built = append(built, reproducibleCPIO(entries, []byte("initrd"), 5))
	}

	assert.Equal(t, built[0], built[1])
	entries, err := parseCPIO(built[0])
	require.NoError(t, err)
	require.Len(t, entries, 6)
	assert.Equal(t, entries[0].fields[cpioIno], entries[1].fields[cpioIno])
	assert.Equal(t, uint32(2), entries[1].fields[cpioNlink])
	assert.Empty(t, entries[0].data)
	assert.Equal(t, "shared", string(entries[1].data))
	assert.NotEqual(t, entries[0].fields[cpioIno], entries[2].fields[cpioIno])
	assert.Equal(t, "other", string(entries[2].data))
}

// An archive that cannot be written again whole is refused, and the
// initramfs dracut left stays as it was.
func TestBuildInitramfs_RefusesWhatItCannotRewrite(t *testing.T) {
	whole := dracutArchive(false, 7)
	noBin := append(newcEntry("init", 0o100755, 1, 0, 1, 1, 1, "x"), newcEntry(cpioTrailer, 0, 0, 0, 1, 0, 0, "")...)
	for name, archive := range map[string][]byte{
		"cut short":         whole[:len(whole)-200],
		"a second archive":  append(bytes.Clone(whole), whole...),
		"no /bin directory": noBin,
	} {
		t.Run(name, func(t *testing.T) {
			tree, _ := installedTree(t, archive)

			_, err := tree.BuildInitramfs(context.Background(), testCmdline, testInitrdEpoch)

			var format *InitramfsFormatError
			require.ErrorAs(t, err, &format)
			left, err := os.ReadFile(filepath.Join(tree.Dir, "boot", "initramfs-"+testKernelVersion))
			require.NoError(t, err)
			assert.Equal(t, archive, left)
		})
	}
	_, err := reproducibleCompressor("lzop -d")
	var format *InitramfsFormatError
	assert.ErrorAs(t, err, &format)
}
