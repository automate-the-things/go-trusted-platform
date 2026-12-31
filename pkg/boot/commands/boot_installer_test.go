package commands

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"

	bootconfig "github.com/jeremyhahn/go-trusted-platform/pkg/boot/config"
)

// fakeMount records the go-luks2 and mount calls tryMountInstaller makes.
type fakeMount struct {
	unlockErr, mappedErr, mountErr error
	unlockPass                     string
	mountSource, mountFSType       string
	locked, detached               []string
}

func withFakeMount(t *testing.T, m *fakeMount) {
	t.Helper()
	setFlag(t, &setupLoopDevice, func(string) (string, error) { return "/dev/loop7", nil })
	setFlag(t, &unlockLUKS, func(_ string, pass []byte, _ string) error {
		m.unlockPass = string(pass)
		return m.unlockErr
	})
	setFlag(t, &mappedDevicePath, func(name string) (string, error) {
		if m.mappedErr != nil {
			return "", m.mappedErr
		}
		return "/dev/mapper/fake-" + name, nil
	})
	setFlag(t, &lockLUKS, func(name string) error {
		m.locked = append(m.locked, name)
		return nil
	})
	setFlag(t, &detachLoopDevice, func(dev string) error {
		m.detached = append(m.detached, dev)
		return nil
	})
	setFlag(t, &mountFS, func(source, _, fstype string, _ uintptr, _ string) error {
		m.mountSource, m.mountFSType = source, fstype
		return m.mountErr
	})
}

func TestTryMountInstaller_Seams(t *testing.T) {
	withContainer := func(t *testing.T) string {
		t.Helper()
		efi := t.TempDir()
		writeTestFile(t, filepath.Join(efi, "tpm2", "installer.luks"), "container")
		return efi
	}

	t.Run("the container is unlocked and mounted", func(t *testing.T) {
		withHostSeams(t)
		m := &fakeMount{}
		withFakeMount(t, m)

		loopDev, mounted := tryMountInstaller(withContainer(t))
		assert.True(t, mounted)
		assert.Equal(t, "/dev/loop7", loopDev)
		assert.Equal(t, bootconfig.InstallerPassword, m.unlockPass)
		assert.Equal(t, "/dev/mapper/fake-installer", m.mountSource)
		assert.Equal(t, "ext4", m.mountFSType)
		assert.DirExists(t, installerMountPoint)
		assert.Empty(t, m.locked)
	})

	t.Run("an unknown mapped path falls back to the mapper default", func(t *testing.T) {
		withHostSeams(t)
		m := &fakeMount{mappedErr: &seamError{op: "mapped path"}}
		withFakeMount(t, m)

		_, mounted := tryMountInstaller(withContainer(t))
		assert.True(t, mounted)
		assert.Equal(t, "/dev/mapper/installer", m.mountSource)
	})

	t.Run("an installer already mounted is left alone", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, filepath.Join(installerMountPoint, "luks-key.bin"), "key")

		loopDev, mounted := tryMountInstaller(withContainer(t))
		assert.False(t, mounted)
		assert.Empty(t, loopDev)
	})

	t.Run("a loop device that cannot be set up is not a mount", func(t *testing.T) {
		withHostSeams(t)
		loopDev, mounted := tryMountInstaller(withContainer(t))
		assert.False(t, mounted)
		assert.Empty(t, loopDev)
	})

	t.Run("a failed unlock detaches the loop device", func(t *testing.T) {
		withHostSeams(t)
		m := &fakeMount{unlockErr: &seamError{op: "unlock"}}
		withFakeMount(t, m)

		_, mounted := tryMountInstaller(withContainer(t))
		assert.False(t, mounted)
		assert.Equal(t, []string{"/dev/loop7"}, m.detached)
		assert.Empty(t, m.locked)
	})

	t.Run("a mount point that cannot be created locks and detaches", func(t *testing.T) {
		dir := withHostSeams(t)
		blocker := filepath.Join(dir, "blocker")
		writeTestFile(t, blocker, "a file, not a directory")
		setFlag(t, &installerMountPoint, filepath.Join(blocker, "installer"))
		m := &fakeMount{}
		withFakeMount(t, m)

		_, mounted := tryMountInstaller(withContainer(t))
		assert.False(t, mounted)
		assert.Equal(t, []string{"installer"}, m.locked)
		assert.Equal(t, []string{"/dev/loop7"}, m.detached)
		assert.Empty(t, m.mountSource)
	})

	t.Run("a failed mount locks and detaches", func(t *testing.T) {
		withHostSeams(t)
		m := &fakeMount{mountErr: &seamError{op: "mount"}}
		withFakeMount(t, m)

		_, mounted := tryMountInstaller(withContainer(t))
		assert.False(t, mounted)
		assert.Equal(t, []string{"installer"}, m.locked)
		assert.Equal(t, []string{"/dev/loop7"}, m.detached)
	})
}
