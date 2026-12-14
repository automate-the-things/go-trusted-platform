package anycast

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/deviceverdict"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
)

var anycastPrefix = netip.MustParsePrefix("192.0.2.0/24")

// lab is a BGP lab: every gateway's router writes into one shared table of
// originators, and each gateway sees the others' paths.
type lab struct {
	mu        sync.Mutex
	announced map[string]bool
	withdraws map[string]int
	down      map[string]bool // speaker crashed: router calls fail
	now       time.Time
}

func newLab() *lab {
	return &lab{announced: map[string]bool{}, withdraws: map[string]int{}, down: map[string]bool{},
		now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
}

func (l *lab) clock() time.Time        { l.mu.Lock(); defer l.mu.Unlock(); return l.now }
func (l *lab) advance(d time.Duration) { l.mu.Lock(); l.now = l.now.Add(d); l.mu.Unlock() }

func (l *lab) isAnnounced(gw string) bool { l.mu.Lock(); defer l.mu.Unlock(); return l.announced[gw] }

type labRouter struct {
	l  *lab
	gw string
}

func (r labRouter) Originate(_ context.Context, p netip.Prefix, _ netip.Addr) error {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if r.l.down[r.gw] {
		return errors.New("speaker not running")
	}
	r.l.announced[r.gw] = true
	return nil
}

func (r labRouter) Withdraw(_ context.Context, _ netip.Prefix) error {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if r.l.down[r.gw] {
		return errors.New("speaker not running")
	}
	r.l.announced[r.gw] = false
	r.l.withdraws[r.gw]++
	return nil
}

type labView struct {
	l      *lab
	gw     string
	origin map[string]uint32
	err    error
}

func (v labView) Announcers(_ context.Context, _ netip.Prefix) ([]Announcer, error) {
	if v.err != nil {
		return nil, v.err
	}
	v.l.mu.Lock()
	defer v.l.mu.Unlock()
	var out []Announcer
	for gw, on := range v.l.announced {
		if on && gw != v.gw {
			out = append(out, Announcer{OriginASN: v.origin[gw]})
		}
	}
	return out, nil
}

type fakeVerdicts struct {
	mu  sync.Mutex
	rec *deviceverdict.RecordedDeviceVerdict
	err error
}

func (f *fakeVerdicts) LatestDeviceVerdict(_ context.Context, _ uint64) (*deviceverdict.RecordedDeviceVerdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	if f.rec == nil {
		return nil, nil
	}
	c := *f.rec
	return &c, nil
}

func (f *fakeVerdicts) set(id uint64, passed bool, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = nil
	f.rec = &deviceverdict.RecordedDeviceVerdict{
		Verdict:    deviceverdict.DeviceVerdict{DeviceID: id, Passed: passed, BaselineSource: "signed"},
		RecordedAt: at,
	}
}

func (f *fakeVerdicts) outage() {
	f.mu.Lock()
	f.err = errors.New("dial verifier: connection refused")
	f.mu.Unlock()
}

type fakeCheck struct {
	mu  sync.Mutex
	err error
}

func (c *fakeCheck) Name() string { return "upstream" }
func (c *fakeCheck) Check(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}
func (c *fakeCheck) fail(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = nil
	if on {
		c.err = errors.New("probe timed out")
	}
}

type fakePermits struct {
	sp  *SignedPermit
	err error
}

func (p *fakePermits) Permit(context.Context) (*SignedPermit, error) { return p.sp, p.err }

type fakeROV map[uint32]bgp.RPKIValidationState

func (f fakeROV) ValidateRoute(_ netip.Prefix, asn uint32) (bgp.RPKIValidationState, error) {
	if st, ok := f[asn]; ok {
		return st, nil
	}
	return bgp.RPKIStateNotFound, nil
}

type gw struct {
	name     string
	o        *Originator
	verdicts *fakeVerdicts
	check    *fakeCheck
}

func baseConfig(id uint64) Config {
	return Config{
		Prefix: anycastPrefix, DeviceID: id, OriginASN: 64500,
		Interval: time.Second, FailThreshold: 2, PassThreshold: 2, HoldDown: 10 * time.Second,
		VerdictMaxAge: time.Minute, VerdictClockSkew: time.Second, VerifierGrace: 30 * time.Second,
	}
}

func newGateway(t *testing.T, l *lab, name string, id uint64, mod func(*Config, *Deps)) *gw {
	t.Helper()
	g := &gw{name: name, verdicts: &fakeVerdicts{}, check: &fakeCheck{}}
	g.verdicts.set(id, true, l.clock())
	cfg := baseConfig(id)
	deps := Deps{
		Router: labRouter{l: l, gw: name}, Verdicts: g.verdicts,
		Announcers: labView{l: l, gw: name}, Checks: []HealthCheck{g.check},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: l.clock,
	}
	if mod != nil {
		mod(&cfg, &deps)
	}
	o, err := NewOriginator(cfg, deps)
	if err != nil {
		t.Fatalf("NewOriginator(%s): %v", name, err)
	}
	g.o = o
	return g
}

// rounds advances the lab one interval per round and steps every gateway.
func rounds(l *lab, n int, gws ...*gw) {
	for i := 0; i < n; i++ {
		l.advance(time.Second)
		for _, g := range gws {
			g.o.Step(context.Background())
		}
	}
}

func twoGateways(t *testing.T) (*lab, *gw, *gw) {
	t.Helper()
	l := newLab()
	a := newGateway(t, l, "a", 1, nil)
	b := newGateway(t, l, "b", 2, nil)
	rounds(l, 2, a, b)
	if !l.isAnnounced("a") || !l.isAnnounced("b") {
		t.Fatalf("both gateways should originate after PassThreshold passes: a=%v b=%v", l.isAnnounced("a"), l.isAnnounced("b"))
	}
	return l, a, b
}

func TestOriginatesOnlyAfterPassThreshold(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, nil)
	rounds(l, 1, a)
	if l.isAnnounced("a") {
		t.Fatal("originated before PassThreshold passing rounds")
	}
	rounds(l, 1, a)
	if !l.isAnnounced("a") {
		t.Fatal("not originated after PassThreshold passing rounds")
	}
}

func TestHealthFailureWithdrawsAfterThresholdAndReannouncesAfterHoldDown(t *testing.T) {
	l, a, b := twoGateways(t)
	a.check.fail(true)
	rounds(l, 1, a, b)
	if !l.isAnnounced("a") {
		t.Fatal("withdrew before FailThreshold failed checks")
	}
	rounds(l, 1, a, b)
	if l.isAnnounced("a") {
		t.Fatal("still announced after FailThreshold failed checks")
	}
	a.check.fail(false)
	rounds(l, 2, a, b)
	if l.isAnnounced("a") {
		t.Fatal("re-originated inside the hold-down")
	}
	rounds(l, 8, a, b)
	if !l.isAnnounced("a") {
		t.Fatalf("not re-originated after the hold-down and PassThreshold passes: %+v", a.o.Status())
	}
}

func TestFailedVerdictWithdrawsAtOnce(t *testing.T) {
	l, a, b := twoGateways(t)
	a.verdicts.set(1, false, l.clock())
	rounds(l, 1, a, b)
	if l.isAnnounced("a") {
		t.Fatal("a failed verdict did not withdraw within one round")
	}
	if !l.isAnnounced("b") {
		t.Fatal("the healthy gateway withdrew")
	}
}

func TestLastAnnouncerKeepsAnnouncing(t *testing.T) {
	l, a, b := twoGateways(t)
	a.verdicts.set(1, false, l.clock())
	rounds(l, 1, a, b)
	b.verdicts.set(2, false, l.clock())
	b.check.fail(true)
	rounds(l, 3, a, b)
	if !l.isAnnounced("b") {
		t.Fatal("the last announcer withdrew")
	}
	if st := b.o.Status(); !st.FloorHeld || st.LastReason == "" {
		t.Fatalf("status should show the floor held with its reason: %+v", st)
	}
	if l.withdraws["b"] != 0 {
		t.Fatalf("the last announcer called Withdraw %d times", l.withdraws["b"])
	}
}

func TestUnreadableAnnouncerViewHoldsAsLastAnnouncer(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, func(_ *Config, d *Deps) {
		d.Announcers = labView{l: l, gw: "a", err: errors.New("rib unreadable")}
	})
	rounds(l, 2, a)
	a.verdicts.set(1, false, l.clock())
	rounds(l, 1, a)
	if !l.isAnnounced("a") {
		t.Fatal("withdrew while the other announcers could not be read")
	}
}

func TestRPKIInvalidAnnouncerDoesNotCountForTheFloor(t *testing.T) {
	l := newLab()
	rov := fakeROV{64666: bgp.RPKIStateInvalid}
	a := newGateway(t, l, "a", 1, func(_ *Config, d *Deps) {
		d.Announcers = labView{l: l, gw: "a", origin: map[string]uint32{"hijacker": 64666}}
		d.Validator = rov
	})
	rounds(l, 2, a)
	l.mu.Lock()
	l.announced["hijacker"] = true
	l.mu.Unlock()
	a.verdicts.set(1, false, l.clock())
	rounds(l, 1, a)
	if !l.isAnnounced("a") {
		t.Fatal("an RPKI-invalid announcer was counted as another announcer")
	}
}

func TestRPKIInvalidOriginNeverOriginates(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, func(_ *Config, d *Deps) { d.Validator = fakeROV{64500: bgp.RPKIStateInvalid} })
	rounds(l, 5, a)
	if l.isAnnounced("a") {
		t.Fatal("originated a prefix route origin validation judges Invalid")
	}
	if st := a.o.Status(); st.LastReason == "" {
		t.Fatal("no reason recorded for the refusal")
	}
}

func TestVerifierOutageInsideGraceKeepsAFreshVerdict(t *testing.T) {
	l, a, b := twoGateways(t)
	a.verdicts.outage()
	rounds(l, 20, a, b)
	if !l.isAnnounced("a") {
		t.Fatalf("a Verifier outage inside the grace window on a fresh verdict withdrew: %+v", a.o.Status())
	}
}

func TestVerifierOutageThatLeavesTheVerdictStaleWithdrawsInsideGrace(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, func(c *Config, _ *Deps) { c.VerifierGrace = 5 * time.Minute })
	rounds(l, 2, a)
	a.verdicts.set(1, true, l.clock().Add(-55*time.Second))
	rounds(l, 1, a)
	a.verdicts.outage()
	rounds(l, 3, a)
	if !l.isAnnounced("a") {
		t.Fatal("withdrew inside the grace window while the verdict was fresh")
	}
	rounds(l, 3, a)
	if l.isAnnounced("a") {
		t.Fatalf("announced on a stale verdict inside the grace window: %+v", a.o.Status())
	}
	if l.withdraws["a"] != 1 {
		t.Fatalf("a stale verdict must withdraw even as the last announcer; withdraws=%d", l.withdraws["a"])
	}
}

func TestVerifierOutagePastGraceWithdraws(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, func(c *Config, _ *Deps) {
		c.VerifierGrace = 3 * time.Second
		c.VerdictMaxAge = time.Hour
	})
	rounds(l, 2, a)
	a.verdicts.outage()
	rounds(l, 3, a)
	if !l.isAnnounced("a") {
		t.Fatal("withdrew inside the grace window")
	}
	rounds(l, 1, a)
	if l.isAnnounced("a") {
		t.Fatal("still announced past the grace window")
	}
}

func TestNoVerdictNeverOriginates(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, nil)
	a.verdicts.mu.Lock()
	a.verdicts.rec = nil
	a.verdicts.mu.Unlock()
	rounds(l, 4, a)
	if l.isAnnounced("a") {
		t.Fatal("originated with no verdict recorded")
	}
}

func TestVerdictForAnotherDeviceIsRefused(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, nil)
	a.verdicts.set(99, true, l.clock())
	rounds(l, 4, a)
	if l.isAnnounced("a") {
		t.Fatal("originated on another device's verdict")
	}
}

func TestUnsignedBaselineAndFutureVerdictAreRefused(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, nil)
	a.verdicts.mu.Lock()
	a.verdicts.rec.Verdict.BaselineSource = "tofu"
	a.verdicts.mu.Unlock()
	rounds(l, 4, a)
	if l.isAnnounced("a") {
		t.Fatal("originated on a tofu-baseline verdict")
	}
	a.verdicts.set(1, true, l.clock().Add(time.Hour))
	rounds(l, 4, a)
	if l.isAnnounced("a") {
		t.Fatal("originated on a verdict recorded in the future")
	}
}

func permitGateway(t *testing.T, l *lab, name string, id uint64, permits *fakePermits, auth ed25519.PublicKey) *gw {
	return newGateway(t, l, name, id, func(c *Config, d *Deps) {
		c.Holder = name
		c.PermitAuthorities = []ed25519.PublicKey{auth}
		d.Permits = permits
	})
}

func TestExpiredPermitWithdraws(t *testing.T) {
	l := newLab()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := l.clock()
	pa := &fakePermits{}
	sp := SignPermit(Permit{Prefix: anycastPrefix, Holder: "a", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(5 * time.Second)}, priv)
	pa.sp = &sp
	a := permitGateway(t, l, "a", 1, pa, pub)
	b := newGateway(t, l, "b", 2, nil)
	rounds(l, 2, a, b)
	if !l.isAnnounced("a") {
		t.Fatalf("did not originate on a valid permit: %+v", a.o.Status())
	}
	rounds(l, 3, a, b)
	if l.isAnnounced("a") {
		t.Fatal("still announced once the permit expired")
	}
	if got := a.o.Status().LastReason; got != "announce permit has expired" {
		t.Fatalf("reason = %q", got)
	}
}

func TestPermitRefusals(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	valid := Permit{Prefix: anycastPrefix, Holder: "a", NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	mutate := func(f func(*Permit)) Permit { p := valid; f(&p); return p }
	tamper := SignPermit(valid, priv)
	tamper.Permit.Holder = "b"
	cases := map[string]*SignedPermit{
		"no announce permit held":                                 nil,
		"announce permit is not signed by a configured authority": ptr(SignPermit(valid, other)),
		"announce permit names another prefix":                    ptr(SignPermit(mutate(func(p *Permit) { p.Prefix = netip.MustParsePrefix("198.51.100.0/24") }), priv)),
		"announce permit names another holder":                    ptr(SignPermit(mutate(func(p *Permit) { p.Holder = "b" }), priv)),
		"announce permit has no validity window":                  ptr(SignPermit(mutate(func(p *Permit) { p.NotAfter = p.NotBefore }), priv)),
		"announce permit is not yet valid":                        ptr(SignPermit(mutate(func(p *Permit) { p.NotBefore = now.Add(time.Minute) }), priv)),
	}
	for want, sp := range cases {
		if got := verifyPermit(sp, []ed25519.PublicKey{pub}, anycastPrefix, "a", now); got != want {
			t.Errorf("verifyPermit = %q, want %q", got, want)
		}
	}
	if got := verifyPermit(&tamper, []ed25519.PublicKey{pub}, anycastPrefix, "b", now); got != "announce permit is not signed by a configured authority" {
		t.Errorf("a tampered permit verified: %q", got)
	}
	if got := verifyPermit(ptr(SignPermit(valid, priv)), []ed25519.PublicKey{pub}, anycastPrefix, "a", now); got != "" {
		t.Errorf("a valid permit was refused: %q", got)
	}
}

func TestPermitReadErrorNeverOriginates(t *testing.T) {
	l := newLab()
	pub, _, _ := ed25519.GenerateKey(nil)
	a := permitGateway(t, l, "a", 1, &fakePermits{err: errors.New("permit store down")}, pub)
	rounds(l, 4, a)
	if l.isAnnounced("a") {
		t.Fatal("originated while the permit could not be read")
	}
}

func ptr[T any](v T) *T { return &v }

func TestCrashedSpeakerWithdrawsNothingAndIsReoriginated(t *testing.T) {
	l, a, b := twoGateways(t)
	l.mu.Lock()
	l.down["a"] = true
	l.announced["a"] = false // the speaker's routes are gone with it
	l.mu.Unlock()
	rounds(l, 3, a, b)
	if l.withdraws["a"] != 0 || l.withdraws["b"] != 0 {
		t.Fatalf("a crashed speaker caused withdraws: a=%d b=%d", l.withdraws["a"], l.withdraws["b"])
	}
	if !a.o.Status().Announced {
		t.Fatal("the owner gave up its origination because the speaker crashed")
	}
	l.mu.Lock()
	l.down["a"] = false
	l.mu.Unlock()
	rounds(l, 1, a, b)
	if !l.isAnnounced("a") {
		t.Fatal("not re-originated once the speaker came back")
	}
}

func TestRunEndingWithdrawsNothing(t *testing.T) {
	l := newLab()
	a := newGateway(t, l, "a", 1, func(c *Config, _ *Deps) { c.PassThreshold = 1; c.Interval = time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.o.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for !l.isAnnounced("a") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	if !l.isAnnounced("a") || l.withdraws["a"] != 0 {
		t.Fatalf("ending Run withdrew: announced=%v withdraws=%d", l.isAnnounced("a"), l.withdraws["a"])
	}
}

func TestNewOriginatorRefusals(t *testing.T) {
	l := newLab()
	ok := func() (Config, Deps) {
		return baseConfig(1), Deps{Router: labRouter{l: l}, Verdicts: &fakeVerdicts{}, Announcers: labView{l: l}}
	}
	cases := map[string]func(*Config, *Deps){
		"prefix":        func(c *Config, _ *Deps) { c.Prefix = netip.Prefix{} },
		"device":        func(c *Config, _ *Deps) { c.DeviceID = 0 },
		"router":        func(_ *Config, d *Deps) { d.Router = nil },
		"verdicts":      func(_ *Config, d *Deps) { d.Verdicts = nil },
		"announcers":    func(_ *Config, d *Deps) { d.Announcers = nil },
		"permit source": func(c *Config, _ *Deps) { c.PermitAuthorities = []ed25519.PublicKey{make([]byte, 32)}; c.Holder = "a" },
		"permit holder": func(c *Config, d *Deps) {
			c.PermitAuthorities = []ed25519.PublicKey{make([]byte, 32)}
			d.Permits = &fakePermits{}
		},
		"permit key": func(c *Config, d *Deps) {
			c.PermitAuthorities = []ed25519.PublicKey{{1}}
			c.Holder = "a"
			d.Permits = &fakePermits{}
		},
		"rov asn":   func(c *Config, d *Deps) { c.OriginASN = 0; d.Validator = fakeROV{} },
		"negative":  func(c *Config, _ *Deps) { c.HoldDown = -1 },
		"nil check": func(_ *Config, d *Deps) { d.Checks = []HealthCheck{nil} },
	}
	for name, mod := range cases {
		c, d := ok()
		mod(&c, &d)
		if _, err := NewOriginator(c, d); !errors.As(err, new(ErrConfig)) {
			t.Errorf("%s: NewOriginator error = %v, want ErrConfig", name, err)
		}
	}
	c, d := ok()
	if _, err := NewOriginator(c, d); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
}
