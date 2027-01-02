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
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// tapQueues is a netlink seam that returns two open queues for a new TAP, as
// the library does, and counts how often each is closed.
type tapQueues struct {
	mockNetlinkOps
	files  []*os.File
	closed map[*os.File]int
	exists bool
}

func newTAPQueues(t *testing.T) *tapQueues {
	t.Helper()
	q := &tapQueues{closed: map[*os.File]int{}}
	q.linkByNameFn = func(name string) (vnl.Link, error) {
		if !q.exists {
			return nil, errors.New("Link not found")
		}
		return &vnl.Tuntap{LinkAttrs: vnl.LinkAttrs{Name: name}, Mode: vnl.TUNTAP_MODE_TAP}, nil
	}
	q.linkAddFn = func(link vnl.Link) error {
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		q.files = append(q.files, r, w)
		link.(*vnl.Tuntap).Fds = []*os.File{r, w}
		q.exists = true
		return nil
	}
	q.linkDelFn = func(vnl.Link) error {
		q.exists = false
		return nil
	}
	SetNetlinkOps(q)
	closeTAPFile = func(f *os.File) error {
		q.closed[f]++
		return f.Close()
	}
	t.Cleanup(func() {
		ResetNetlinkOps()
		closeTAPFile = (*os.File).Close
	})
	return q
}

func (q *tapQueues) assertClosed(t *testing.T, times int) {
	t.Helper()
	require.Len(t, q.files, 2)
	for i, f := range q.files {
		assert.Equal(t, times, q.closed[f], "queue %d", i)
	}
}

// TestDeleteTAPByIndex pins that the kernel is asked for the checked device and
// never for its name, so a device that took the name stays.
func TestDeleteTAPByIndex(t *testing.T) {
	defer ResetNetlinkOps()
	links := map[int]string{8: "tap0"}
	ops := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			t.Errorf("looked up %q by name", name)
			return nil, errors.New("Link not found")
		},
		linkDelFn: func(link vnl.Link) error {
			if _, ok := links[link.Attrs().Index]; !ok {
				return syscall.ENODEV
			}
			delete(links, link.Attrs().Index)
			return nil
		},
	}
	SetNetlinkOps(ops)
	m := NewManager()

	var netlinkErr *NetlinkError
	require.ErrorAs(t, m.DeleteTAPByIndex("tap0", 7), &netlinkErr)
	assert.Equal(t, ErrorTypeNotFound, netlinkErr.Type)
	assert.Contains(t, links, 8)
	require.Error(t, m.DeleteTAPByIndex("", 8))
	require.ErrorIs(t, m.DeleteTAPByIndex("tap0", 0), errNoLinkIndex)
	require.NoError(t, m.DeleteTAPByIndex("tap0", 8))
	assert.Empty(t, links)

	ops.linkDelFn = func(vnl.Link) error { return syscall.EPERM }
	require.ErrorAs(t, m.DeleteTAPByIndex("tap0", 8), &netlinkErr)
	assert.Equal(t, ErrorTypePermission, netlinkErr.Type)
	ops.linkDelFn = func(vnl.Link) error { return syscall.EBUSY }
	require.ErrorIs(t, m.DeleteTAPByIndex("tap0", 8), syscall.EBUSY)
}

func TestCreateTAP_ClosesTheQueuesOfAPersistentTAP(t *testing.T) {
	q := newTAPQueues(t)
	m := NewManager()
	require.NoError(t, m.CreateTAP(&TAPConfig{Name: "tap-q", Persist: true, MTU: 1500}))
	q.assertClosed(t, 1)
	require.NoError(t, m.DeleteTAP("tap-q"))
	q.assertClosed(t, 1)
}

func TestCreateTAP_ClosesTheQueuesWhenSetupFails(t *testing.T) {
	for _, persist := range []bool{true, false} {
		q := newTAPQueues(t)
		q.linkSetMTUFn = func(vnl.Link, int) error { return errors.New("MTU refused") }
		m := NewManager()
		require.Error(t, m.CreateTAP(&TAPConfig{Name: "tap-q", Persist: persist, MTU: 1500}))
		q.assertClosed(t, 1)
		assert.False(t, q.exists)
		require.Error(t, m.DeleteTAP("tap-q"))
		q.assertClosed(t, 1)
	}
}

// The kernel removes a TAP that does not persist with its last descriptor, so
// its queues stay open until it is deleted.
func TestCreateTAP_KeepsTheQueuesOfATAPThatDoesNotPersist(t *testing.T) {
	for name, remove := range map[string]func(*testing.T, *tapQueues, *Manager){
		"deleted": func(t *testing.T, _ *tapQueues, m *Manager) { require.NoError(t, m.DeleteTAP("tap-q")) },
		"already gone": func(t *testing.T, q *tapQueues, m *Manager) {
			q.exists = false
			require.Error(t, m.DeleteTAP("tap-q"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := newTAPQueues(t)
			m := NewManager()
			require.NoError(t, m.CreateTAPSimple("tap-q", 0, 0))
			q.assertClosed(t, 0)
			remove(t, q, m)
			q.assertClosed(t, 1)
			require.Error(t, m.DeleteTAP("tap-q"))
			q.assertClosed(t, 1)
		})
	}
}
