package vpn

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

const (
	// entityTypeReadBackRun holds the one record that says which node runs
	// the read-back and that it is still alive.
	entityTypeReadBackRun = "VPNReadBackRun"
	readBackRunID         = 1
	// readBackReleaseTimeout bounds giving a run up, which runs on its own
	// context: the usual reason to give up is that the run's context ended.
	readBackReleaseTimeout = 5 * time.Second
)

// errReadBackTaken stops a run another node took over.
var errReadBackTaken = errors.New("another node took the read-back over")

// readBackTiming is how a run proves it is alive and how long the others wait
// before they take over from one that stopped proving it.
type readBackTiming struct {
	// renew is how often the running node renews its run.
	renew time.Duration
	// lease is how long after its last renewal a run stops itself. It is well
	// under takeover, so a run that cannot renew has stopped writing before
	// another node starts.
	lease time.Duration
	// takeover is how long a run's record must stay unchanged, by the waiting
	// node's own clock, before that node takes over.
	takeover time.Duration
	// poll is how often a waiting node looks.
	poll time.Duration
}

var defaultReadBackTiming = readBackTiming{
	renew: 3 * time.Second, lease: 12 * time.Second, takeover: 30 * time.Second, poll: 250 * time.Millisecond,
}

// readBackRecordState is the one record of entityTypeReadBackRun.
type readBackRecordState struct {
	ID uint64 `json:"id"`
	// Attempt numbers the run; each run has a higher number than the last.
	Attempt uint64 `json:"attempt"`
	// Beat changes at every renewal.
	Beat uint64 `json:"beat"`
	// Idle says the run gave up, so the next needs no wait.
	Idle bool `json:"idle"`
}

// EntityID implements the DAO entity.
func (r *readBackRecordState) EntityID() uint64 { return r.ID }

// SetEntityID implements the DAO entity.
func (r *readBackRecordState) SetEntityID(id uint64) { r.ID = id }

// readBackRunKey is the guarded key that makes one node the holder of an
// attempt.
func readBackRunKey(attempt uint64) string {
	return "/gtp/vpn/readback/run/" + strconv.FormatUint(attempt, 10)
}

// readBackRun is a claimed read-back.
type readBackRun struct {
	runs    quicbaassdk.QRDBGenericDAO[*readBackRecordState]
	timing  readBackTiming
	attempt uint64
	// mu serializes renewals and guards beat and renewed.
	mu      sync.Mutex
	beat    uint64
	renewed time.Time
}

// loadRun reads the run record; a store with none reads as an idle attempt 0.
func loadRun(ctx context.Context, runs quicbaassdk.QRDBGenericDAO[*readBackRecordState]) (readBackRecordState, error) {
	stored, err := getRecord(ctx, runs, readBackRunID)
	if err != nil {
		return readBackRecordState{}, err
	}
	if stored == nil {
		return readBackRecordState{ID: readBackRunID, Idle: true}, nil
	}
	return *stored, nil
}

// claimReadBack makes this node the one that runs the read-back, or returns
// nil when another node has completed it. While another node's run is alive it
// waits, until ctx ends; a run whose record stops changing (its node crashed)
// is taken over under the next attempt number, which one node alone can claim.
func (s *Service) claimReadBack(ctx context.Context, guard quicbaas.GuardedCreator) (*readBackRun, error) {
	fail := func(cause error) error { return &ErrStoreUnavailable{Op: "claim the read-back", Cause: cause} }
	seen, err := loadRun(ctx, s.runs)
	if err != nil {
		return nil, err
	}
	changed := time.Now()
	var lost uint64 // the highest attempt another node claimed first
	for {
		if done, err := s.readBackDone(ctx); err != nil || done {
			return nil, err
		}
		current, err := loadRun(ctx, s.runs)
		if err != nil {
			return nil, err
		}
		if current != seen {
			seen, changed = current, time.Now()
		}
		if (current.Idle && lost <= current.Attempt) || time.Since(changed) >= s.readBackTiming.takeover {
			run := &readBackRun{runs: s.runs, timing: s.readBackTiming, attempt: max(current.Attempt, lost) + 1, renewed: time.Now()}
			claimed, err := guard.PutIfAbsent(ctx, readBackRunKey(run.attempt), []byte(entityTypeReadBackRun))
			if err != nil {
				return nil, fail(err)
			}
			if claimed {
				if err := run.start(ctx); err != nil {
					return nil, fail(errors.Join(err, detached(ctx, func(ctx context.Context) error {
						return guard.ReleaseGuarded(ctx, readBackRunKey(run.attempt))
					})))
				}
				return run, nil
			}
			lost, changed = run.attempt, time.Now()
		}
		select {
		case <-ctx.Done():
			return nil, fail(ctx.Err())
		case <-time.After(s.readBackTiming.poll):
		}
	}
}

// save writes the run record.
func (r *readBackRun) save(ctx context.Context, idle bool) error {
	err := r.runs.Save(ctx, &readBackRecordState{ID: readBackRunID, Attempt: r.attempt, Beat: r.beat, Idle: idle})
	if err != nil {
		return &ErrStoreUnavailable{Op: "save " + entityTypeReadBackRun, Cause: err}
	}
	return nil
}

// start writes the run record of a run just claimed. Past the lease it fails:
// another node may have taken over by then, and the record is that node's.
func (r *readBackRun) start(ctx context.Context) error {
	ctx, cancel := context.WithDeadline(ctx, r.renewed.Add(r.timing.lease))
	defer cancel()
	return r.save(ctx, false)
}

// renew proves the run is alive, or fails with errReadBackTaken when another
// node holds the read-back. It must finish within the lease of the last
// renewal.
func (r *readBackRun) renew(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, r.renewed.Add(r.timing.lease))
	defer cancel()
	start := time.Now()
	if err := r.owned(ctx); err != nil {
		return err
	}
	r.beat++
	if err := r.save(ctx, false); err != nil {
		return err
	}
	r.renewed = start
	return nil
}

// owned refuses with errReadBackTaken when the record names another attempt.
func (r *readBackRun) owned(ctx context.Context) error {
	current, err := loadRun(ctx, r.runs)
	if err != nil {
		return err
	}
	if current.Attempt != r.attempt {
		return errReadBackTaken
	}
	return nil
}

// expired reports whether the last renewal is older than the lease.
func (r *readBackRun) expired() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Since(r.renewed) >= r.timing.lease
}

// do runs work while renewing the run beside it. The context work gets ends
// when the run is taken over or cannot be renewed within its lease.
func (r *readBackRun) do(ctx context.Context, work func(context.Context) error) error {
	workCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(r.timing.renew)
		defer ticker.Stop()
		for {
			select {
			case <-workCtx.Done():
				return
			case <-ticker.C:
				if err := r.renew(workCtx); err != nil && (errors.Is(err, errReadBackTaken) || r.expired()) {
					cancel(err)
					return
				}
			}
		}
	}()
	err := work(workCtx)
	if err != nil {
		// Why the run ended, when it was not the work itself that failed.
		if cause := context.Cause(workCtx); cause != nil && !errors.Is(err, cause) {
			err = errors.Join(err, cause)
		}
	}
	cancel(nil)
	<-stopped
	return err
}

// release gives the run up, so the next read-back starts without waiting for
// this one to time out. A run another node took over is left alone.
func (r *readBackRun) release(ctx context.Context) error {
	return detached(ctx, func(ctx context.Context) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if err := r.owned(ctx); err != nil {
			if errors.Is(err, errReadBackTaken) {
				return nil
			}
			return err
		}
		return r.save(ctx, true)
	})
}

// detached runs a clean-up that must happen even when ctx has ended.
func detached(ctx context.Context, cleanUp func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readBackReleaseTimeout)
	defer cancel()
	return cleanUp(ctx)
}
