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

package container

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/podman"
)

// followStep changes the backend before one look at its log.
type followStep func(b *stepBackend)

// stepBackend takes one step before each look after the first. It is used by
// the goroutine that reads the log alone.
type stepBackend struct {
	*logBackend
	steps []followStep
	looks int
	gone  error
	whole int // the reads of the whole log
}

func (b *stepBackend) InspectContainer(ctx context.Context, id string) (*PodmanContainer, error) {
	if b.looks > 0 && b.looks <= len(b.steps) {
		b.steps[b.looks-1](b)
	}
	b.looks++
	if b.gone != nil {
		return nil, b.gone
	}
	c, err := b.logBackend.InspectContainer(ctx, id)
	if err != nil {
		return nil, err
	}
	seen := *c
	return &seen, nil
}

func (b *stepBackend) GetContainerLogs(ctx context.Context, id string, follow bool, since *time.Time) (*PodmanContainerLogs, error) {
	if since == nil {
		b.whole++
	}
	return b.logBackend.GetContainerLogs(ctx, id, follow, since)
}

func (b *stepBackend) only(edit func(*PodmanContainer)) {
	for _, c := range b.containers {
		edit(c)
	}
}

func end(b *stepBackend) { b.only(func(c *PodmanContainer) { c.State = "exited" }) }

func newFollowed(t *testing.T, steps ...followStep) (*Orchestrator, *stepBackend, string) {
	t.Helper()
	orch, backend, id := newLogOrchestrator(t)
	b := &stepBackend{logBackend: backend, steps: steps}
	orch.podman = b
	return orch, b, id
}

func follow(t *testing.T, orch *Orchestrator, id string, opts LogOptions) string {
	t.Helper()
	opts.Follow = true
	var got []byte
	synctest.Test(t, func(t *testing.T) { // the looks wait on its time
		stream, err := orch.Logs(t.Context(), id, opts)
		require.NoError(t, err)
		got, err = io.ReadAll(stream)
		require.NoError(t, err)
		require.NoError(t, stream.Close())
	})
	return string(got)
}

func TestLogs_Follow(t *testing.T) {
	grow := []followStep{
		func(b *stepBackend) { b.stdout += " 2\nout 3\n" },
		func(b *stepBackend) { b.stderr += "err 2\nerr"; end(b) },
	}
	for name, tc := range map[string]struct {
		opts LogOptions
		want string
	}{
		"both":            {LogOptions{Stdout: true, Stderr: true}, "out 1\nerr 1\nout 2\nout 3\nerr 2\nerr\n"},
		"stdout":          {LogOptions{Stdout: true}, "out 1\nout 2\nout 3\n"},
		"stderr":          {LogOptions{Stderr: true}, "err 1\nerr 2\nerr\n"},
		"tail":            {LogOptions{Stdout: true, Stderr: true, Tail: "1"}, "err 1\nout 2\nout 3\nerr 2\nerr\n"},
		"nothing of it":   {LogOptions{Stdout: true, Tail: "0"}, "out 2\nout 3\n"},
		"since, all late": {LogOptions{Stdout: true, Since: time.Unix(1, 0)}, "out 1\nout 2\nout 3\n"},
	} {
		t.Run(name, func(t *testing.T) {
			orch, b, id := newFollowed(t, grow...)
			b.stdout, b.stderr = "out 1\nout", "err 1\n"
			assert.Equal(t, tc.want, follow(t, orch, id, tc.opts))
		})
	}
}

func TestLogs_FollowSinceLeavesTheOldLinesOut(t *testing.T) {
	orch, b, id := newFollowed(t, func(b *stepBackend) { b.cut = 0; b.stdout += "new\n" }, end)
	b.stdout = "old\n"
	b.cut = len(b.stdout)
	assert.Equal(t, "new\n", follow(t, orch, id, LogOptions{Stdout: true, Since: time.Unix(1, 0)}))
}

func TestLogs_FollowEnds(t *testing.T) {
	for name, step := range map[string]followStep{
		"the container starts again": func(b *stepBackend) {
			b.stdout = "another log\n"
			b.only(func(c *PodmanContainer) { at := c.StartedAt.Add(time.Hour); c.StartedAt = &at })
		},
		"another log has begun":    func(b *stepBackend) { b.stdout, b.cut = "x\n", 0 },
		"the container is removed": func(b *stepBackend) { b.gone = podman.ErrContainerNotFound },
	} {
		t.Run(name, func(t *testing.T) {
			orch, b, id := newFollowed(t, step)
			b.stdout = "out 1\n"
			assert.Equal(t, "out 1\n", follow(t, orch, id, LogOptions{Stdout: true}))
		})
	}
}

func TestLogs_FollowReadsAnIdleLogOnce(t *testing.T) {
	idle := func(b *stepBackend) { b.cut = len(b.stdout) }
	still := func(*stepBackend) {}
	orch, b, id := newFollowed(t, idle, still, end)
	b.stdout = "out 1\n"
	assert.Equal(t, "out 1\n", follow(t, orch, id, LogOptions{Stdout: true}))
	assert.Equal(t, 2, b.whole, "the first look and the one after the end")
}

func TestLogs_FollowStartsWithTheContainer(t *testing.T) {
	orch, b, id := newFollowed(t, func(b *stepBackend) {
		b.stdout = "out 1\n"
		b.only(func(c *PodmanContainer) { at := time.Now(); c.State, c.StartedAt = "running", &at })
	}, end)
	b.only(func(c *PodmanContainer) { c.State, c.StartedAt = "created", nil })
	assert.Equal(t, "out 1\n", follow(t, orch, id, LogOptions{Stdout: true}))
}

func TestLogs_FollowErrors(t *testing.T) {
	lost := errors.New("lost")
	opts := LogOptions{Stdout: true, Follow: true}

	t.Run("at the start", func(t *testing.T) {
		orch, b, id := newFollowed(t)
		b.gone = podman.ErrContainerNotFound
		_, err := orch.Logs(t.Context(), id, opts)
		assert.ErrorIs(t, err, podman.ErrContainerNotFound)
	})

	t.Run("later", func(t *testing.T) {
		orch, _, id := newFollowed(t, func(b *stepBackend) { b.logsError = lost })
		stream, err := orch.Logs(t.Context(), id, opts)
		require.NoError(t, err)
		_, err = io.ReadAll(stream)
		assert.ErrorIs(t, err, lost)
	})

	t.Run("the caller leaves", func(t *testing.T) {
		orch, _, id := newFollowed(t)
		ctx, cancel := context.WithCancel(t.Context())
		stream, err := orch.Logs(ctx, id, opts)
		require.NoError(t, err)
		cancel()
		_, err = io.ReadAll(stream)
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestLogs_Tail(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	backend.stdout, backend.stderr = "out 1\nout 2\n", "err 1\nerr"
	for tail, want := range map[string]string{
		"":    "out 1\nout 2\nerr 1\nerr",
		"all": "out 1\nout 2\nerr 1\nerr",
		"0":   "",
		"1":   "err",
		"3":   "out 2\nerr 1\nerr",
		"9":   "out 1\nout 2\nerr 1\nerr",
	} {
		t.Run("tail "+tail, func(t *testing.T) {
			stream, err := orch.Logs(t.Context(), id, LogOptions{Stdout: true, Stderr: true, Tail: tail})
			require.NoError(t, err)
			got, err := io.ReadAll(stream)
			require.NoError(t, err)
			assert.Equal(t, want, string(got))
		})
	}

	_, err := orch.Logs(t.Context(), id, LogOptions{Stdout: true, Until: time.Now()})
	assert.ErrorIs(t, err, compute.ErrInvalidLogRequest, "the lines have no times")
	for _, tail := range []string{"-1", "ten"} {
		_, err := orch.Logs(t.Context(), id, LogOptions{Stdout: true, Tail: tail})
		assert.ErrorIs(t, err, compute.ErrInvalidLogRequest)
	}
}
