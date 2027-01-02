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

package netlink

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestCreateTAPWithIndex pins that the returned index is that of the device
// whose queue is open, that the device is set up by that index, and that a
// device which cannot be identified or set up ends with its queue: no device
// is deleted by a name or an index that may be another's.
func TestCreateTAPWithIndex(t *testing.T) {
	config := func() *TAPConfig { return &TAPConfig{Name: "tap-q", Persist: true, MTU: 1400} }
	for name, tc := range map[string]struct {
		lookedUp  int
		queueName string
		queueErr  error
		mtuErr    error
		wantErr   error
		wantMTU   []int
	}{
		"created":                        {lookedUp: 7, queueName: "tap-q", wantMTU: []int{7}},
		"replaced before the look-up":    {lookedUp: 8, queueErr: unix.EBADFD, wantErr: unix.EBADFD},
		"renamed, another took the name": {lookedUp: 8, queueName: "tap-r", wantErr: errNoLinkIndex},
		"look-up without an answer":      {queueName: "tap-q", wantErr: errNoLinkIndex},
		"MTU refused":                    {lookedUp: 7, queueName: "tap-q", mtuErr: unix.EINVAL, wantErr: unix.EINVAL, wantMTU: []int{7}},
	} {
		t.Run(name, func(t *testing.T) {
			q := newTAPQueues(t)
			add := q.linkAddFn
			q.linkAddFn = func(link vnl.Link) error {
				link.Attrs().Index = tc.lookedUp
				return add(link)
			}
			q.linkDelFn = func(vnl.Link) error {
				t.Error("deleted a device by name or index")
				return nil
			}
			var mtu []int
			q.linkSetMTUFn = func(link vnl.Link, _ int) error {
				mtu = append(mtu, link.Attrs().Index)
				return tc.mtuErr
			}
			ended := 0
			realName, realDrop := tapQueueName, dropTAPPersist
			t.Cleanup(func() { tapQueueName, dropTAPPersist = realName, realDrop })
			tapQueueName = func(*os.File) (string, error) { return tc.queueName, tc.queueErr }
			dropTAPPersist = func(f *os.File) error {
				assert.Zero(t, q.closed[f], "the queue is closed before the device can end with it")
				ended++
				return nil
			}

			index, err := NewManager().CreateTAPWithIndex(config())
			q.assertClosed(t, 1)
			assert.Equal(t, tc.wantMTU, mtu)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Zero(t, index)
				assert.Equal(t, 1, ended)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 7, index)
			assert.Zero(t, ended)
		})
	}

	t.Run("no open queue", func(t *testing.T) {
		q := newTAPQueues(t)
		m := NewManager()
		_, err := m.CreateTAPWithIndex(&TAPConfig{Name: "tap-q", Persist: true, MultiQueue: true})
		require.ErrorIs(t, err, errNoTAPQueue)
		assert.False(t, q.exists)
		_, err = m.CreateTAPWithIndex(&TAPConfig{})
		require.Error(t, err)
		q.linkAddFn = func(vnl.Link) error { return errors.New("refused") }
		_, err = m.CreateTAPWithIndex(config())
		require.ErrorContains(t, err, "refused")
		q.linkAddFn = func(vnl.Link) error { return nil }
		_, err = m.CreateTAPWithIndex(config())
		require.ErrorIs(t, err, errNoTAPQueue)
	})
}

// TestCreateTAPWithIndex_Kernel runs the same rules on the kernel, for a caller
// that may create devices.
func TestCreateTAPWithIndex_Kernel(t *testing.T) {
	if _, err := os.Stat("/dev/net/tun"); err != nil || os.Geteuid() != 0 {
		t.Skip("needs root and /dev/net/tun")
	}
	m := NewManager()
	name := "tptapindex0"
	index, err := m.CreateTAPWithIndex(&TAPConfig{Name: name, Persist: true, MTU: 1400})
	var netlinkErr *NetlinkError
	if errors.As(err, &netlinkErr) && netlinkErr.Type == ErrorTypePermission {
		t.Skip("needs CAP_NET_ADMIN")
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.DeleteTAP(name) })
	info, err := m.GetTAP(name)
	require.NoError(t, err)
	assert.Equal(t, info.Index, index)
	assert.Equal(t, 1400, info.MTU)
	require.NoError(t, m.DeleteTAPByIndex(name, index))

	// The kernel refuses this MTU: the device ends with its queue.
	_, err = m.CreateTAPWithIndex(&TAPConfig{Name: name, Persist: true, MTU: 1 << 30})
	require.Error(t, err)
	_, err = m.GetTAP(name)
	require.Error(t, err)

	// The queue of a deleted device does not answer for the one that took the
	// name, and does not end it.
	first, err := addTAP(&TAPConfig{Name: name, Persist: true})
	require.NoError(t, err)
	require.NoError(t, vnl.LinkDel(first))
	_, err = m.CreateTAPWithIndex(&TAPConfig{Name: name, Persist: true})
	require.NoError(t, err)
	_, err = tapQueueName(first.Fds[0])
	require.ErrorIs(t, err, unix.EBADFD)
	require.NoError(t, dropTAPPersist(first.Fds[0]))
	closeTAPFiles(first.Fds)
	_, err = m.GetTAP(name)
	require.NoError(t, err)
}

// A file that is no TAP queue has no device.
func TestTAPQueue_NotATAP(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer w.Close()
	_, err = tapQueueName(r)
	require.Error(t, err)
	require.Error(t, dropTAPPersist(r))
	require.NoError(t, r.Close())
	_, err = tapQueueName(r)
	require.Error(t, err)
}
