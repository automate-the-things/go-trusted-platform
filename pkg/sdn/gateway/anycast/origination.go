package anycast

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/deviceverdict"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
)

// Defaults applied by NewOriginator to zero Config fields.
const (
	DefaultInterval         = 5 * time.Second
	DefaultFailThreshold    = 3
	DefaultPassThreshold    = 3
	DefaultHoldDown         = 30 * time.Second
	DefaultVerdictMaxAge    = 15 * time.Minute
	DefaultVerdictClockSkew = 30 * time.Second
	DefaultVerifierGrace    = 2 * time.Minute

	signedBaselineSource = "signed"
)

// ErrVerdictNotFound is returned by a VerdictReader that holds no verdict for
// the device. Any other error is a Verifier outage, which carries the last
// verdict through VerifierGrace, so a VerdictReader over a verdict store
// must translate that store's not-found error into ErrVerdictNotFound.
var ErrVerdictNotFound = errors.New("anycast: no verdict recorded")

// Router is the routing plane the Originator drives. Both calls are
// idempotent: originating an originated prefix changes nothing on the wire,
// and withdrawing a withdrawn one is not an error. The Originator
// re-originates an announced prefix every round, so a speaker that lost its
// routes (it crashed and restarted) carries the prefix again within a round.
type Router interface {
	Originate(ctx context.Context, prefix netip.Prefix, nextHop netip.Addr) error
	Withdraw(ctx context.Context, prefix netip.Prefix) error
}

// HealthCheck is one configured health check; a nil error passes.
type HealthCheck interface {
	Name() string
	Check(ctx context.Context) error
}

// VerdictReader reads the latest recorded attestation verdict of a device.
// It returns ErrVerdictNotFound (or a nil verdict) when none is recorded.
type VerdictReader interface {
	LatestDeviceVerdict(ctx context.Context, deviceID uint64) (*deviceverdict.RecordedDeviceVerdict, error)
}

// PermitSource returns the announce permit the gateway holds; nil for none.
type PermitSource interface {
	Permit(ctx context.Context) (*SignedPermit, error)
}

// Announcer is another speaker's path to the prefix, as the gateway sees it.
type Announcer struct {
	// Source identifies the speaker the path was learned from.
	Source netip.Addr
	// OriginASN is the last ASN of the path's AS path.
	OriginASN uint32
}

// AnnouncerView lists the other announcers of a prefix the gateway can see.
type AnnouncerView interface {
	Announcers(ctx context.Context, prefix netip.Prefix) ([]Announcer, error)
}

// OriginValidator is route origin validation; *bgp.RPKIValidator satisfies
// it.
type OriginValidator interface {
	ValidateRoute(prefix netip.Prefix, originASN uint32) (bgp.RPKIValidationState, error)
}

// Config configures one Originator.
type Config struct {
	// Prefix is the anycast prefix to originate.
	Prefix netip.Prefix
	// NextHop is the next hop to originate with; invalid lets the router
	// choose.
	NextHop netip.Addr
	// OriginASN is the gateway's ASN, checked by route origin validation.
	OriginASN uint32
	// DeviceID is the gateway's own platform device ID; its verdict gates
	// origination.
	DeviceID uint64
	// Holder names this gateway in announce permits.
	Holder string
	// PermitAuthorities are the keys an announce permit must be signed by;
	// empty means no permit is required.
	PermitAuthorities []ed25519.PublicKey

	// Interval is the period between rounds.
	Interval time.Duration
	// FailThreshold is the number of consecutive failed health check rounds
	// that withdraws the prefix.
	FailThreshold int
	// PassThreshold is the number of consecutive passing rounds that
	// originates it again.
	PassThreshold int
	// HoldDown is the least time between a withdraw and the next
	// origination.
	HoldDown time.Duration
	// VerdictMaxAge is the age past which a verdict is stale.
	VerdictMaxAge time.Duration
	// VerdictClockSkew bounds how far in the future a verdict may be
	// recorded.
	VerdictClockSkew time.Duration
	// VerifierGrace is how long after the last successful read the last
	// verdict is used while the Verifier is unreachable.
	VerifierGrace time.Duration
}

// Deps are the Originator's collaborators. Router, Verdicts and Announcers
// are required; Permits is required when PermitAuthorities is set.
type Deps struct {
	Router     Router
	Verdicts   VerdictReader
	Permits    PermitSource
	Announcers AnnouncerView
	Validator  OriginValidator
	Checks     []HealthCheck
	Logger     *slog.Logger
	Now        func() time.Time
}

// ErrConfig is a refused Originator configuration.
type ErrConfig struct{ Reason string }

func (e ErrConfig) Error() string { return "anycast: invalid origination config: " + e.Reason }

// Status is a snapshot of the Originator.
type Status struct {
	Prefix     netip.Prefix
	Announced  bool
	Passes     int
	Fails      int
	LastReason string
	// FloorHeld is true while a failing gate is overridden because no other
	// announcer is visible.
	FloorHeld   bool
	WithdrawnAt time.Time
}

// Originator owns the origination of one prefix.
type Originator struct {
	cfg  Config
	deps Deps
	log  *slog.Logger
	now  func() time.Time

	// stepMu serializes rounds and guards the round state below; it is
	// held across the round's Verifier, permit, RPKI, health check and
	// router calls.
	stepMu      sync.Mutex
	announced   bool
	passes      int
	fails       int
	withdrawnAt time.Time
	lastReason  string
	floorHeld   bool
	// lastVerdict is the last verdict read from the Verifier and readAt
	// when; they carry a Verifier outage through VerifierGrace.
	lastVerdict *deviceverdict.RecordedDeviceVerdict
	readAt      time.Time

	// snapMu guards snap, the Status published at the end of each round,
	// so Status never waits on a round's I/O.
	snapMu sync.Mutex
	snap   Status
}

// NewOriginator validates cfg and deps and returns an Originator holding the
// prefix withdrawn.
func NewOriginator(cfg Config, deps Deps) (*Originator, error) {
	switch {
	case !cfg.Prefix.IsValid():
		return nil, ErrConfig{Reason: "prefix is not valid"}
	case cfg.DeviceID == 0:
		return nil, ErrConfig{Reason: "device id is required"}
	case deps.Router == nil:
		return nil, ErrConfig{Reason: "router is required"}
	case deps.Verdicts == nil:
		return nil, ErrConfig{Reason: "verdict reader is required"}
	case deps.Announcers == nil:
		return nil, ErrConfig{Reason: "announcer view is required"}
	case len(cfg.PermitAuthorities) > 0 && deps.Permits == nil:
		return nil, ErrConfig{Reason: "permit authorities need a permit source"}
	case len(cfg.PermitAuthorities) > 0 && cfg.Holder == "":
		return nil, ErrConfig{Reason: "permit authorities need a holder name"}
	case deps.Validator != nil && cfg.OriginASN == 0:
		return nil, ErrConfig{Reason: "route origin validation needs an origin ASN"}
	case cfg.FailThreshold < 0 || cfg.PassThreshold < 0 || cfg.Interval < 0 || cfg.HoldDown < 0 ||
		cfg.VerdictMaxAge < 0 || cfg.VerdictClockSkew < 0 || cfg.VerifierGrace < 0:
		return nil, ErrConfig{Reason: "thresholds and durations must not be negative"}
	}
	for i, key := range cfg.PermitAuthorities {
		if len(key) != ed25519.PublicKeySize {
			return nil, ErrConfig{Reason: fmt.Sprintf("permit authority %d is not an ed25519 public key", i)}
		}
	}
	for i, c := range deps.Checks {
		if c == nil {
			return nil, ErrConfig{Reason: fmt.Sprintf("health check %d is nil", i)}
		}
	}
	cfg.Prefix = cfg.Prefix.Masked()
	defaultInt(&cfg.FailThreshold, DefaultFailThreshold)
	defaultInt(&cfg.PassThreshold, DefaultPassThreshold)
	defaultDur(&cfg.Interval, DefaultInterval)
	defaultDur(&cfg.HoldDown, DefaultHoldDown)
	defaultDur(&cfg.VerdictMaxAge, DefaultVerdictMaxAge)
	defaultDur(&cfg.VerdictClockSkew, DefaultVerdictClockSkew)
	defaultDur(&cfg.VerifierGrace, DefaultVerifierGrace)
	o := &Originator{cfg: cfg, deps: deps, log: deps.Logger, now: deps.Now, snap: Status{Prefix: cfg.Prefix}}
	if o.log == nil {
		o.log = slog.Default()
	}
	if o.now == nil {
		o.now = time.Now
	}
	return o, nil
}

func defaultInt(v *int, d int) {
	if *v == 0 {
		*v = d
	}
}

func defaultDur(v *time.Duration, d time.Duration) {
	if *v == 0 {
		*v = d
	}
}

// Run judges a round every Interval until ctx ends. Ending withdraws
// nothing: the prefix stays as the last round left it.
func (o *Originator) Run(ctx context.Context) error {
	t := time.NewTicker(o.cfg.Interval)
	defer t.Stop()
	for {
		o.Step(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Status returns the snapshot the last finished round published. It never
// waits on a round in progress.
func (o *Originator) Status() Status {
	o.snapMu.Lock()
	defer o.snapMu.Unlock()
	return o.snap
}

// publish stores the round state as the Status snapshot. The caller holds
// stepMu.
func (o *Originator) publish() {
	st := Status{
		Prefix: o.cfg.Prefix, Announced: o.announced, Passes: o.passes, Fails: o.fails,
		LastReason: o.lastReason, FloorHeld: o.floorHeld, WithdrawnAt: o.withdrawnAt,
	}
	o.snapMu.Lock()
	o.snap = st
	o.snapMu.Unlock()
}

// verdict outcomes of one round.
type gate int

const (
	gatePass gate = iota
	// gateSoft is a failed health check: it counts toward FailThreshold.
	gateSoft
	// gateHard is a failed verdict, permit or origin: it withdraws at once.
	gateHard
	// gateStale is a stale verdict: it withdraws at once, last announcer
	// included.
	gateStale
)

// Step judges one round and applies it. It is safe to call concurrently
// with Run; rounds are serialized.
func (o *Originator) Step(ctx context.Context) {
	o.stepMu.Lock()
	defer o.stepMu.Unlock()
	defer o.publish()
	now := o.now()
	g, reason := o.judge(ctx, now)
	o.lastReason = reason
	switch g {
	case gatePass:
		o.fails = 0
		o.passes++
		o.floorHeld = false
		if o.announced {
			o.originate(ctx)
			return
		}
		if o.passes >= o.cfg.PassThreshold && (o.withdrawnAt.IsZero() || !now.Before(o.withdrawnAt.Add(o.cfg.HoldDown))) {
			o.originate(ctx)
		}
		return
	case gateSoft:
		o.passes = 0
		o.fails++
		if o.fails < o.cfg.FailThreshold {
			if o.announced {
				o.originate(ctx)
			}
			return
		}
	default:
		o.passes = 0
		o.fails++
	}
	if !o.announced {
		return
	}
	if g != gateStale && o.lastAnnouncer(ctx) {
		o.floorHeld = true
		o.originate(ctx)
		o.log.Warn("anycast: keeping the prefix announced as the last announcer",
			slog.String("prefix", o.cfg.Prefix.String()), slog.String("reason", reason))
		return
	}
	o.floorHeld = false
	o.withdraw(ctx, now, reason)
}

// originate originates the prefix; a router error leaves the prefix to be
// originated again next round and is never a reason to withdraw.
func (o *Originator) originate(ctx context.Context) {
	if err := o.deps.Router.Originate(ctx, o.cfg.Prefix, o.cfg.NextHop); err != nil {
		o.log.Warn("anycast: originating the prefix failed; retrying next round",
			slog.String("prefix", o.cfg.Prefix.String()), slog.Any("error", err))
		// A prefix that was never originated stays withdrawn until the
		// router takes it; one that was stays announced.
		return
	}
	if !o.announced {
		o.log.Info("anycast: originating the prefix", slog.String("prefix", o.cfg.Prefix.String()))
	}
	o.announced = true
}

// withdraw withdraws the prefix. A router error keeps the prefix recorded as
// announced so the next failing round withdraws again.
func (o *Originator) withdraw(ctx context.Context, now time.Time, reason string) {
	if err := o.deps.Router.Withdraw(ctx, o.cfg.Prefix); err != nil {
		o.log.Error("anycast: withdrawing the prefix failed; retrying next round",
			slog.String("prefix", o.cfg.Prefix.String()), slog.String("reason", reason), slog.Any("error", err))
		return
	}
	o.announced = false
	o.withdrawnAt = now
	o.passes = 0
	o.log.Warn("anycast: withdrew the prefix",
		slog.String("prefix", o.cfg.Prefix.String()), slog.String("reason", reason))
}

// lastAnnouncer reports whether no other announcer of the prefix is visible.
// An announcer whose origin route origin validation judges Invalid does not
// count, and an unreadable view counts as none visible.
func (o *Originator) lastAnnouncer(ctx context.Context) bool {
	others, err := o.deps.Announcers.Announcers(ctx, o.cfg.Prefix)
	if err != nil {
		o.log.Warn("anycast: reading the other announcers failed; holding as the last announcer",
			slog.String("prefix", o.cfg.Prefix.String()), slog.Any("error", err))
		return true
	}
	for _, a := range others {
		if o.deps.Validator != nil {
			state, err := o.deps.Validator.ValidateRoute(o.cfg.Prefix, a.OriginASN)
			if err == nil && state == bgp.RPKIStateInvalid {
				continue
			}
		}
		return false
	}
	return true
}

// judge runs the round's gates in severity order and returns the worst.
func (o *Originator) judge(ctx context.Context, now time.Time) (gate, string) {
	if g, reason := o.judgeVerdict(ctx, now); g != gatePass {
		return g, reason
	}
	if len(o.cfg.PermitAuthorities) > 0 {
		sp, err := o.deps.Permits.Permit(ctx)
		if err != nil {
			return gateHard, fmt.Sprintf("reading the announce permit failed: %v", err)
		}
		if reason := verifyPermit(sp, o.cfg.PermitAuthorities, o.cfg.Prefix, o.cfg.Holder, now); reason != "" {
			return gateHard, reason
		}
	}
	if o.deps.Validator != nil {
		state, err := o.deps.Validator.ValidateRoute(o.cfg.Prefix, o.cfg.OriginASN)
		if err != nil {
			return gateHard, fmt.Sprintf("route origin validation of %s from AS%d failed: %v", o.cfg.Prefix, o.cfg.OriginASN, err)
		}
		if state == bgp.RPKIStateInvalid {
			return gateHard, fmt.Sprintf("route origin validation judges %s from AS%d Invalid", o.cfg.Prefix, o.cfg.OriginASN)
		}
	}
	for _, c := range o.deps.Checks {
		if err := c.Check(ctx); err != nil {
			return gateSoft, fmt.Sprintf("health check %s failed: %v", c.Name(), err)
		}
	}
	return gatePass, ""
}

// judgeVerdict reads the gateway's verdict, carrying a Verifier outage on
// the last verdict read for at most VerifierGrace, and judges it.
func (o *Originator) judgeVerdict(ctx context.Context, now time.Time) (gate, string) {
	rec, err := o.deps.Verdicts.LatestDeviceVerdict(ctx, o.cfg.DeviceID)
	switch {
	case errors.Is(err, ErrVerdictNotFound) || (err == nil && rec == nil):
		o.lastVerdict, o.readAt = nil, now
		return gateStale, "no verdict recorded for the gateway"
	case err != nil:
		if o.lastVerdict == nil || now.Sub(o.readAt) > o.cfg.VerifierGrace {
			return gateStale, fmt.Sprintf("the Verifier is unreachable past the grace window: %v", err)
		}
		rec = o.lastVerdict
	default:
		o.lastVerdict, o.readAt = rec, now
	}
	switch {
	case rec.Verdict.DeviceID != o.cfg.DeviceID:
		return gateHard, "the verdict names another device"
	case rec.RecordedAt.IsZero():
		return gateStale, "the verdict has no attestation time"
	case rec.RecordedAt.After(now.Add(o.cfg.VerdictClockSkew)):
		return gateStale, "the verdict is recorded in the future"
	case !now.Before(rec.RecordedAt.Add(o.cfg.VerdictMaxAge)):
		return gateStale, "the verdict is stale"
	case !rec.Verdict.Passed:
		return gateHard, "the verdict failed"
	case rec.Verdict.BaselineSource != signedBaselineSource:
		return gateHard, "the verdict did not use a signed baseline"
	}
	return gatePass, ""
}
