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

package compute

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errCov964Disk = &MessageError{Msg: "fake QMP disk failure"}

var errCov964Img = &MessageError{Msg: "fake qemu-img failure"}

// cov964DiskMon is a QMP disk seam whose blockdev-del can fail.
type cov964DiskMon struct {
	*fakeDiskMon
	blockdevDelErr error
}

func (m *cov964DiskMon) BlockdevDel(ctx context.Context, nodeName string) error {
	m.blockdevDel = append(m.blockdevDel, nodeName)
	return m.blockdevDelErr
}

// cov964DiskSeams installs a disk monitor and qemu-img result for one test.
func cov964DiskSeams(t *testing.T, mon diskMonitorOps, monErr, imgErr error) *[]string {
	t.Helper()
	imgCalls := installDiskSeams(t, &fakeDiskMon{}, imgErr)
	vmDiskMonitorFor = func(context.Context, *QEMUOrchestrator, *qemuInstance) (diskMonitorOps, error) {
		if monErr != nil {
			return nil, monErr
		}
		return mon, nil
	}
	return imgCalls
}

func TestCov964_DiskMonitorUnavailable(t *testing.T) {
	orch := newOpsOrchestrator(t)
	wd := t.TempDir()
	diskPath := filepath.Join(wd, "d.qcow2")
	require.NoError(t, os.WriteFile(diskPath, []byte("x"), 0o600))
	qi := insertVMInstance(t, orch, "vm1", true, &InstanceConfig{WorkDir: wd, DiskPath: "/boot.qcow2"})
	qi.instance.Disks = []DiskInfo{{ID: "d1", NodeName: "node-d1", DeviceID: "disk-d1"}}
	cov964DiskSeams(t, nil, errCov964Disk, nil)

	ops := map[string]func() error{
		"attach": func() error {
			_, err := orch.AttachDisk(context.Background(), "vm1", DiskAttachRequest{ID: "d2", Path: diskPath})
			return err
		},
		"detach": func() error { return orch.DetachDisk(context.Background(), "vm1", "d1") },
		"resize": func() error { return orch.ResizeDisk(context.Background(), "vm1", "d1", 8) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			assert.Same(t, errCov964Disk, op())
			assert.Len(t, qi.instance.Disks, 1, "the tracked disks are unchanged")
		})
	}
}

func TestCov964_AttachDiskFailures(t *testing.T) {
	cases := []struct {
		name      string
		mon       *cov964DiskMon
		imgErr    error
		req       func(wd string) DiskAttachRequest
		wantMsg   string
		wantImg   []string
		wantDelBD []string
	}{
		{
			name: "backing image cannot be inspected",
			mon:  &cov964DiskMon{fakeDiskMon: &fakeDiskMon{}},
			req: func(wd string) DiskAttachRequest {
				return DiskAttachRequest{ID: "d1", Path: filepath.Join(wd, "existing", "d.qcow2"), SizeGB: 1}
			},
			wantMsg: "failed to stat disk image",
		},
		{
			name:   "backing image creation fails",
			mon:    &cov964DiskMon{fakeDiskMon: &fakeDiskMon{}},
			imgErr: errCov964Img,
			req: func(wd string) DiskAttachRequest {
				return DiskAttachRequest{ID: "d1", Path: filepath.Join(wd, "new.qcow2"), SizeGB: 1}
			},
			wantMsg: "failed to create disk image",
			wantImg: []string{"create"},
		},
		{
			name: "blockdev-add fails",
			mon:  &cov964DiskMon{fakeDiskMon: &fakeDiskMon{addErr: errCov964Disk}},
			req: func(wd string) DiskAttachRequest {
				return DiskAttachRequest{ID: "d1", Path: filepath.Join(wd, "existing")}
			},
			wantMsg: "blockdev-add failed",
		},
		{
			name: "device_add fails and the rollback fails",
			mon: &cov964DiskMon{
				fakeDiskMon:    &fakeDiskMon{devAddErr: errCov964Disk},
				blockdevDelErr: errCov964Disk,
			},
			req: func(wd string) DiskAttachRequest {
				return DiskAttachRequest{ID: "d1", Path: filepath.Join(wd, "existing")}
			},
			wantMsg:   "device_add failed",
			wantDelBD: []string{"node-d1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orch := newOpsOrchestrator(t)
			wd := t.TempDir()
			// "existing" is a regular file, so a path beneath it cannot be stat'd.
			require.NoError(t, os.WriteFile(filepath.Join(wd, "existing"), []byte("x"), 0o600))
			qi := insertVMInstance(t, orch, "vm1", true, &InstanceConfig{WorkDir: wd})
			imgCalls := cov964DiskSeams(t, tc.mon, nil, tc.imgErr)

			info, err := orch.AttachDisk(context.Background(), "vm1", tc.req(wd))
			assert.Nil(t, info)
			cov964WrappedMsg(t, err, tc.wantMsg)
			assert.True(t, slices.Equal(tc.wantImg, *imgCalls), "qemu-img calls: %v", *imgCalls)
			assert.Equal(t, tc.wantDelBD, tc.mon.blockdevDel)
			assert.Empty(t, qi.instance.Disks, "a failed attach records nothing")
		})
	}
}

func TestCov964_DetachDiskQMPResults(t *testing.T) {
	cases := []struct {
		name      string
		mon       *cov964DiskMon
		wantMsg   string
		wantDisks int
	}{
		{
			name:      "device_del fails and the disk stays tracked",
			mon:       &cov964DiskMon{fakeDiskMon: &fakeDiskMon{devDelErr: errCov964Disk}},
			wantMsg:   "device_del failed",
			wantDisks: 1,
		},
		{
			name: "pending blockdev-del still untracks the disk",
			mon:  &cov964DiskMon{fakeDiskMon: &fakeDiskMon{}, blockdevDelErr: errCov964Disk},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orch := newOpsOrchestrator(t)
			qi := insertVMInstance(t, orch, "vm1", true, &InstanceConfig{WorkDir: t.TempDir()})
			qi.instance.Disks = []DiskInfo{{ID: "d1", NodeName: "node-d1", DeviceID: "disk-d1"}}
			cov964DiskSeams(t, tc.mon, nil, nil)

			err := orch.DetachDisk(context.Background(), "vm1", "d1")
			if tc.wantMsg == "" {
				require.NoError(t, err)
				assert.Equal(t, []string{"node-d1"}, tc.mon.blockdevDel)
			} else {
				cov964WrappedMsg(t, err, tc.wantMsg)
				assert.Empty(t, tc.mon.blockdevDel)
			}
			assert.Equal(t, []string{"disk-d1"}, tc.mon.deviceDel)
			assert.Len(t, qi.instance.Disks, tc.wantDisks)
		})
	}
}

func TestCov964_ResizeDiskFailures(t *testing.T) {
	cases := []struct {
		name    string
		running bool
		wantMsg string
		wantImg []string
	}{
		{"online block_resize fails", true, "online block_resize failed", nil},
		{"offline qemu-img resize fails", false, "offline qemu-img resize failed", []string{"resize"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orch := newOpsOrchestrator(t)
			qi := insertVMInstance(t, orch, "vm1", tc.running, &InstanceConfig{WorkDir: t.TempDir(), DiskPath: "/boot.qcow2"})
			qi.instance.Disks = []DiskInfo{{ID: "d1", NodeName: "node-d1", Path: "/d1.qcow2", SizeGB: 5}}
			mon := &cov964DiskMon{fakeDiskMon: &fakeDiskMon{resizeErr: errCov964Disk}}
			imgCalls := cov964DiskSeams(t, mon, nil, errCov964Img)

			err := orch.ResizeDisk(context.Background(), "vm1", "d1", 10)
			cov964WrappedMsg(t, err, tc.wantMsg)
			assert.True(t, slices.Equal(tc.wantImg, *imgCalls), "qemu-img calls: %v", *imgCalls)
			assert.Equal(t, uint64(5), qi.instance.Disks[0].SizeGB, "a failed resize keeps the recorded size")
		})
	}
}
