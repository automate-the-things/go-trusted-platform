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

package bmc

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// renewableFake is a fake session that a test can declare unusable.
type renewableFake struct {
	*fakeIPMISession
	dead      atomic.Bool
	abandoned atomic.Int32
	// checked, when set, receives a value each time the client asks whether
	// the session is usable.
	checked chan struct{}
}

func newRenewableFake() *renewableFake {
	f := &renewableFake{fakeIPMISession: newFakeIPMISession()}
	f.responses[ipmiKey(netFnChassis, cmdChassisStatus)] = []byte{0x01, 0x00, 0x00}
	return f
}

func (f *renewableFake) unusable() bool {
	select {
	case f.checked <- struct{}{}:
	default:
	}
	return f.dead.Load()
}

func (f *renewableFake) abandon() { f.abandoned.Add(1) }

// renewClient returns a client whose opener hands out the given sessions in
// order; a nil entry is a failed open.
func renewClient(sessions ...*renewableFake) *ipmiClient {
	var mu sync.Mutex
	c := newIPMIClient(&Config{
		Address:            "127.0.0.1",
		Port:               623,
		Username:           "admin",
		Password:           "secret",
		Protocol:           ProtocolIPMI,
		SOLPayloadInstance: 1,
	}, slog.Default())
	c.openSession = func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(sessions) == 0 {
			return nil, errors.New("no more sessions")
		}
		next := sessions[0]
		sessions = sessions[1:]
		if next == nil {
			return nil, errors.New("BMC is restarting")
		}
		return next, nil
	}
	return c
}

func mustPowerOn(t *testing.T, c *ipmiClient) {
	t.Helper()
	state, err := c.PowerStatus(context.Background())
	if err != nil {
		t.Fatalf("PowerStatus: %v", err)
	}
	if state != PowerStateOn {
		t.Fatalf("PowerStatus = %q, want %q", state, PowerStateOn)
	}
}

func TestIPMIClient_ReplacesUnusableSession(t *testing.T) {
	first, second := newRenewableFake(), newRenewableFake()
	c := renewClient(first, second)
	t.Cleanup(func() { c.Close() })

	mustPowerOn(t, c)
	first.dead.Store(true)

	// Many callers share the client: one of them replaces the session.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.PowerStatus(context.Background()); err != nil {
				t.Errorf("PowerStatus after the session was lost: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := first.countSends(netFnChassis, cmdChassisStatus); got != 1 {
		t.Errorf("unusable session carried %d commands, want 1 (before it was lost)", got)
	}
	if got := second.countSends(netFnChassis, cmdChassisStatus); got != 8 {
		t.Errorf("new session carried %d commands, want 8", got)
	}
	if got := first.abandoned.Load(); got != 1 {
		t.Errorf("unusable session abandoned %d times, want 1", got)
	}
}

func TestIPMIClient_FailedReplacementIsRetried(t *testing.T) {
	first, second := newRenewableFake(), newRenewableFake()
	c := renewClient(first, nil, second)
	t.Cleanup(func() { c.Close() })

	mustPowerOn(t, c)
	first.dead.Store(true)

	var connErr ErrConnectionFailed
	if _, err := c.PowerStatus(context.Background()); !errors.As(err, &connErr) {
		t.Fatalf("error = %v, want ErrConnectionFailed while the BMC restarts", err)
	}
	mustPowerOn(t, c)
	if got := second.countSends(netFnChassis, cmdChassisStatus); got != 1 {
		t.Errorf("new session carried %d commands, want 1", got)
	}
}

// waitForReadLock returns once a goroutine that is inside function waits for
// the read lock of a sync.RWMutex.
func waitForReadLock(t *testing.T, function string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	buf := make([]byte, 4<<20)
	for {
		for stack := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			state, _, _ := strings.Cut(stack, "\n")
			if strings.Contains(state, "[sync.RWMutex.RLock") && strings.Contains(stack, function) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no goroutine in %s waits for a read lock", function)
		}
		<-poll.C
	}
}

// TestIPMIClient_SessionStaysCheckedUntilPinned holds an operation between its
// check of the session and its read lock. No other operation may replace the
// session there: if the replacement failed to open, the first one would go on
// with an abandoned session.
func TestIPMIClient_SessionStaysCheckedUntilPinned(t *testing.T) {
	session := newRenewableFake()
	c := renewClient(session)
	t.Cleanup(func() { c.Close() })
	mustPowerOn(t, c)

	c.opMu.Lock()
	session.checked = make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := c.PowerStatus(context.Background())
		done <- err
	}()
	<-session.checked
	// Once the operation waits for its read lock it takes no further step, so
	// a renewMu it gave up before that is free now.
	waitForReadLock(t, "bmc.(*ipmiClient).PowerStatus(")
	free := c.renewMu.TryLock()
	if free {
		c.renewMu.Unlock()
	}
	c.opMu.Unlock()
	if err := <-done; err != nil {
		t.Errorf("PowerStatus: %v", err)
	}
	if free {
		t.Error("the session could be replaced before the operation held its read lock")
	}
}

// TestIPMIClient_FailedReplacementNeverPinsAbandonedSession loses the session
// again and again while the BMC refuses some of the replacements: a caller
// must get a live session or ErrConnectionFailed, never an abandoned session.
func TestIPMIClient_FailedReplacementNeverPinsAbandonedSession(t *testing.T) {
	var opens atomic.Int32
	c := renewClient()
	c.openSession = func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
		if opens.Add(1)%2 == 0 {
			return nil, errors.New("BMC is restarting")
		}
		return newRenewableFake(), nil
	}
	t.Cleanup(func() { c.Close() })

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				release, err := c.acquire(context.Background())
				if err != nil {
					if !errors.As(err, new(ErrConnectionFailed)) {
						t.Errorf("acquire error = %v, want ErrConnectionFailed", err)
					}
					continue
				}
				pinned := c.session.(*renewableFake)
				if pinned.abandoned.Load() != 0 {
					t.Error("acquire pinned an abandoned session")
				}
				pinned.dead.Store(true)
				release()
			}
		}()
	}
	wg.Wait()
}

// TestIPMIClient_FailedReplacementUnderRedfishOperation covers a Redfish
// operation that holds the lifecycle lock after a replacement failed: the
// next IPMI operation still opens a new session.
func TestIPMIClient_FailedReplacementUnderRedfishOperation(t *testing.T) {
	first, second := newRenewableFake(), newRenewableFake()
	c := renewClient(first, nil, second)
	t.Cleanup(func() { c.Close() })

	mustPowerOn(t, c)
	first.dead.Store(true)
	if _, err := c.PowerStatus(context.Background()); !errors.As(err, new(ErrConnectionFailed)) {
		t.Fatalf("error = %v, want ErrConnectionFailed while the BMC restarts", err)
	}

	release, err := c.acquireRedfish()
	if err != nil {
		t.Fatalf("acquireRedfish: %v", err)
	}
	defer release()
	mustPowerOn(t, c)
	if got := second.countSends(netFnChassis, cmdChassisStatus); got != 1 {
		t.Errorf("new session carried %d commands, want 1", got)
	}
}

func TestIPMIClient_ConsoleKeepsItsSession(t *testing.T) {
	first, second := newRenewableFake(), newRenewableFake()
	first.activateSOL = func(instance byte) (*SOLSession, error) { return fakeSOLSession(instance), nil }
	c := renewClient(first, second)
	t.Cleanup(func() { c.Close() })

	sol, err := c.Console(context.Background())
	if err != nil {
		t.Fatalf("Console: %v", err)
	}
	first.dead.Store(true)
	start := time.Now()
	mustPowerOn(t, c)
	if waited := time.Since(start); waited >= sessionDrainTimeout {
		t.Errorf("operation waited %v for an open console, want no wait", waited)
	}
	if got := first.abandoned.Load(); got != 0 {
		t.Fatalf("session abandoned %d times under an open console, want 0", got)
	}

	if err := sol.Close(); err != nil {
		t.Fatalf("console Close: %v", err)
	}
	mustPowerOn(t, c)
	if got := second.countSends(netFnChassis, cmdChassisStatus); got != 1 {
		t.Errorf("new session carried %d commands after the console closed, want 1", got)
	}
}

// TestIPMIClient_LostSessionUnderConsoleRefusesCommands loses the session of
// an open console: commands are refused at once with an error that names the
// console, and run on a new session when the console has closed.
func TestIPMIClient_LostSessionUnderConsoleRefusesCommands(t *testing.T) {
	first, second := &refusingFake{renewableFake: answeringFake()}, newRenewableFake()
	first.sendsLeft.Store(1) // Activate Payload
	sessions := []ipmiSession{first, second}
	c := renewClient()
	c.openSession = func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
		next := sessions[0]
		sessions = sessions[1:]
		return next, nil
	}
	t.Cleanup(func() { c.Close() })

	sol, err := c.Console(context.Background())
	if err != nil {
		t.Fatalf("Console: %v", err)
	}
	start := time.Now()
	_, err = c.PowerStatus(context.Background())
	if !sessionLost(err) || !strings.Contains(err.Error(), "console") {
		t.Errorf("error = %v, want a refused command that names the console", err)
	}
	if waited := time.Since(start); waited >= sessionDrainTimeout {
		t.Errorf("operation waited %v for an open console, want no wait", waited)
	}
	if err := sol.Close(); err != nil {
		t.Fatalf("console Close: %v", err)
	}
	mustPowerOn(t, c)
}

func TestRMCPSession_UnansweredCommandLosesSession(t *testing.T) {
	s, listener := loopbackSession(t, 50*time.Millisecond)
	if s.unusable() {
		t.Fatal("a session that has sent nothing is reported unusable")
	}

	var recvErr ErrUDPRecv
	if _, err := s.Send(netFnChassis, cmdChassisStatus, nil); !errors.As(err, &recvErr) {
		t.Fatalf("error = %v, want ErrUDPRecv", err)
	}
	if !s.unusable() {
		t.Fatal("session still reported usable after an unanswered command")
	}

	s.abandon()
	buf := make([]byte, maxUDPRecvSize)
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"the unanswered command", "Close Session"} {
		if _, _, err := listener.ReadFromUDP(buf); err != nil {
			t.Fatalf("%s never reached the BMC: %v", want, err)
		}
	}
	if _, err := s.Send(netFnChassis, cmdChassisStatus, nil); !errors.As(err, new(ErrSessionClosed)) {
		t.Fatalf("error = %v, want ErrSessionClosed after abandon", err)
	}
}

func TestRMCPSession_UsableAfterAnswer(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		idle     time.Duration
		unusable bool
	}{
		{name: "answered", idle: time.Second},
		{name: "refused by the BMC", err: ErrCompletionCode{Code: 0xC1}},
		{name: "answer to another command", err: ErrResponseMismatch{}, unusable: true},
		{name: "failed integrity check", err: ErrIntegrityCheckFailed{}, unusable: true},
		{name: "idle past the limit", idle: sessionIdleLimit + time.Second, unusable: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestSOLSession(t)
			s.noteAnswer(tt.err)
			if tt.idle != 0 {
				at := time.Now().Add(-tt.idle)
				s.lastAnswer.Store(&at)
			}
			if got := s.unusable(); got != tt.unusable {
				t.Errorf("unusable = %v, want %v", got, tt.unusable)
			}
		})
	}
}

// refusingFake loses its session before one command: that command and every
// later one is refused unsent, the way rmcpSession.Send refuses it.
type refusingFake struct {
	*renewableFake
	sendsLeft atomic.Int32
}

func (f *refusingFake) Send(netfn, cmd byte, data []byte) ([]byte, error) {
	if f.sendsLeft.Add(-1) < 0 {
		f.dead.Store(true)
		return nil, errSessionLost{}
	}
	return f.renewableFake.Send(netfn, cmd, data)
}

func (f *refusingFake) ActivateSOL(ctx context.Context, instance byte) (*SOLSession, error) {
	if _, err := f.Send(netFnApp, cmdActivatePayload, nil); err != nil {
		return nil, ErrSOLActivateFailed{Cause: err}
	}
	return f.renewableFake.ActivateSOL(ctx, instance)
}

// answeringFake is a Supermicro BMC that answers every command the client's
// operations send.
func answeringFake() *renewableFake {
	f := newRenewableFake()
	f.responses[ipmiKey(netFnApp, cmdGetDeviceID)] = deviceIDResponse(ianaSupermicro)
	f.serveFRU(fruWithIdentity("X10SDV-4C-TLN2F", "SYS-E300-8D"))
	f.responses[ipmiKey(netFnChassis, cmdGetSystemBootOptions)] = []byte{0x01, 0x05, 0x80, bootDevicePXEBits, 0x00, 0x00, 0x00}
	f.responses[ipmiKey(netFnStorage, cmdGetSDRRepositoryInfo)] = []byte{0x51, 0x01, 0x00, 0x00, 0x00, 0x00}
	f.responses[ipmiKey(netFnStorage, cmdReserveSDRRepository)] = []byte{0x01, 0x00}
	f.responses[ipmiKey(netFnStorage, cmdGetSDR)] = selEntryResponse(0xFFFF, fullSensorRecord(0x1A, SensorTypeMemory, "DIMMB1"))
	f.responses[ipmiKey(netFnSensorEvent, cmdGetSensorReading)] = []byte{0x20, 0xC0, 0x00, 0x00}
	f.responses[ipmiKey(netFnStorage, cmdGetSELInfo)] = selInfo(1, 0, testTimestamp, false)
	f.responses[ipmiKey(netFnStorage, cmdGetSELEntry)] = selEntryResponse(0xFFFF,
		selRecord(0, testTimestamp, SensorTypeMemory, 0x1A, sensorSpecificEventReadingType, [3]byte{}))
	f.responses[ipmiKey(smcOEMNetFn, smcOEMCmdHostMAC)] = []byte{0x00, 0x25, 0x90, 0x00, 0x02, 0xAA}
	f.activateSOL = func(instance byte) (*SOLSession, error) { return fakeSOLSession(instance), nil }
	return f
}

// TestIPMIClient_RefusedCommandRunsOnNewSession loses the session before each
// command of each operation in turn: the operation must give the result it
// gives on a session that is never lost.
func TestIPMIClient_RefusedCommandRunsOnNewSession(t *testing.T) {
	ctx := context.Background()
	asErr := func(err error) (any, error) { return nil, err }
	ops := map[string]func(c *ipmiClient) (any, error){
		"PowerOn":            func(c *ipmiClient) (any, error) { return asErr(c.PowerOn(ctx)) },
		"PowerOff":           func(c *ipmiClient) (any, error) { return asErr(c.PowerOff(ctx)) },
		"PowerReset":         func(c *ipmiClient) (any, error) { return asErr(c.PowerReset(ctx)) },
		"PowerCycle":         func(c *ipmiClient) (any, error) { return asErr(c.PowerCycle(ctx)) },
		"PowerStatus":        func(c *ipmiClient) (any, error) { return c.PowerStatus(ctx) },
		"SetBootDevice PXE":  func(c *ipmiClient) (any, error) { return asErr(c.SetBootDevice(ctx, BootDevicePXE, false)) },
		"SetBootDevice None": func(c *ipmiClient) (any, error) { return asErr(c.SetBootDevice(ctx, BootDeviceNone, false)) },
		"GetBootDevice":      func(c *ipmiClient) (any, error) { return c.GetBootDevice(ctx) },
		"HardwareIdentity":   func(c *ipmiClient) (any, error) { return c.HardwareIdentity(ctx) },
		"GetSensors":         func(c *ipmiClient) (any, error) { return c.GetSensors(ctx) },
		"GetSystemInfo":      func(c *ipmiClient) (any, error) { return c.GetSystemInfo(ctx) },
		"GetEventLog":        func(c *ipmiClient) (any, error) { return c.GetEventLog(ctx) },
		"HostMACAddress":     func(c *ipmiClient) (any, error) { return c.HostMACAddress(ctx) },
		"Console": func(c *ipmiClient) (any, error) {
			c.config.SOLPayloadInstance = 0 // resolve it from the identity
			sol, err := c.Console(ctx)
			if err != nil {
				return nil, err
			}
			return sol.PayloadInstance(), sol.Close()
		},
	}
	// run runs op on a client whose first session refuses every command
	// after the given number, and returns that session with the result.
	run := func(t *testing.T, op func(c *ipmiClient) (any, error), sends int32) (any, *refusingFake) {
		t.Helper()
		first, second := &refusingFake{renewableFake: answeringFake()}, answeringFake()
		first.sendsLeft.Store(sends)
		sessions := []ipmiSession{first, second}
		c := renewClient()
		c.redfishClient = NewMockClient()
		c.openSession = func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
			if len(sessions) == 0 {
				return nil, errors.New("no more sessions")
			}
			next := sessions[0]
			sessions = sessions[1:]
			return next, nil
		}
		t.Cleanup(func() { c.Close() })
		result, err := op(c)
		if err != nil {
			t.Fatalf("session lost after %d commands: %v", sends, err)
		}
		return result, first
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			const never = 1 << 20
			want, unbroken := run(t, op, never)
			commands := never - unbroken.sendsLeft.Load()
			if commands == 0 {
				t.Fatal("the operation sent no command")
			}
			for sends := range commands {
				got, first := run(t, op, sends)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("session lost after %d commands: result = %+v, want %+v", sends, got, want)
				}
				if first.abandoned.Load() != 1 {
					t.Errorf("session lost after %d commands: the session was not replaced", sends)
				}
			}
		})
	}
}

func TestRetryUnsent(t *testing.T) {
	unanswered := ErrPowerOperation{Operation: "on", Cause: ErrUDPRecv{Cause: errors.New("timeout")}}
	refused := ErrPowerOperation{Operation: "on", Cause: errSessionLost{}}
	tests := []struct {
		name string
		err  error
		runs int
	}{
		{name: "success", runs: 1},
		{name: "sent and unanswered is never repeated", err: unanswered, runs: 1},
		{name: "refused is bounded", err: refused, runs: maxSessionAttempts},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runs := 0
			_, err := retryUnsent(func() (struct{}, error) {
				runs++
				return struct{}{}, tt.err
			})
			if !errors.Is(err, tt.err) {
				t.Errorf("error = %v, want %v", err, tt.err)
			}
			if runs != tt.runs {
				t.Errorf("operation ran %d times, want %d", runs, tt.runs)
			}
		})
	}
}

// readCommand returns the IPMI command, its first data byte and the sender of
// the next datagram on a loopback BMC.
func readCommand(t *testing.T, bmc *net.UDPConn) (cmd, arg byte, from *net.UDPAddr) {
	t.Helper()
	if err := bmc.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxUDPRecvSize)
	n, from, err := bmc.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no command reached the BMC: %v", err)
	}
	// 16-byte session header, then rsAddr, netFn, checksum, rqAddr, rqSeq,
	// cmd, data.
	if n < 23 {
		t.Fatalf("datagram of %d bytes is no IPMI command", n)
	}
	return buf[21], buf[22], from
}

// TestIPMIClient_QueuedChassisControlIgnoresLateReply queues PowerOff behind a
// PowerOn the BMC answers too late. The two commands differ only in their
// data, so the late reply would pass as the answer to PowerOff: PowerOff must
// go out on a new session and return what the BMC says to it there.
func TestIPMIClient_QueuedChassisControlIgnoresLateReply(t *testing.T) {
	first, firstBMC := loopbackSession(t, time.Second)
	second, secondBMC := loopbackSession(t, 10*time.Second)
	sessions := make(chan ipmiSession, 2)
	sessions <- first
	sessions <- second
	c := renewClient()
	c.openSession = func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
		return <-sessions, nil
	}

	onDone, offDone := make(chan error, 1), make(chan error, 1)
	go func() { onDone <- c.PowerOn(context.Background()) }()
	cmd, arg, from := readCommand(t, firstBMC)
	if cmd != cmdChassisControl || arg != chassisControlPowerUp {
		t.Fatalf("first command = %#x %#x, want Chassis Control power up", cmd, arg)
	}
	go func() { offDone <- c.PowerOff(context.Background()) }()

	if err := <-onDone; !errors.As(err, new(ErrUDPRecv)) {
		t.Fatalf("PowerOn error = %v, want ErrUDPRecv", err)
	}
	reply := func(completion byte) []byte {
		return unwrapTestPacket((netFnChassis+1)<<2, cmdChassisControl, completion)
	}
	if _, err := firstBMC.WriteToUDP(reply(0x00), from); err != nil {
		t.Fatal(err)
	}

	// The first session carries nothing more than its Close Session.
	if cmd, arg, _ := readCommand(t, firstBMC); cmd != cmdCloseSession {
		t.Fatalf("lost session carried command %#x %#x, want only Close Session", cmd, arg)
	}
	cmd, arg, from = readCommand(t, secondBMC)
	if cmd != cmdChassisControl || arg != chassisControlPowerDown {
		t.Fatalf("command on the new session = %#x %#x, want Chassis Control power down", cmd, arg)
	}
	const refusal = 0xD5 // not supported in present state
	if _, err := secondBMC.WriteToUDP(reply(refusal), from); err != nil {
		t.Fatal(err)
	}
	var completion ErrCompletionCode
	if err := <-offDone; !errors.As(err, &completion) || completion.Code != refusal {
		t.Fatalf("PowerOff error = %v, want the completion code %#x the BMC gave it", err, refusal)
	}
}

// TestRMCPSession_LostSessionRefusesCommands proves a lost session sends no
// further command, but still releases an SOL payload.
func TestRMCPSession_LostSessionRefusesCommands(t *testing.T) {
	s, bmc := loopbackSession(t, 50*time.Millisecond)
	s.lost.Store(true)
	if _, err := s.Send(netFnChassis, cmdChassisStatus, nil); !errors.As(err, new(errSessionLost)) {
		t.Fatalf("error = %v, want errSessionLost", err)
	}
	sol := &SOLSession{session: s, logger: slog.Default(), done: make(chan struct{}), payloadInstance: 1}
	sol.active.Store(true)
	if err := sol.Close(); !errors.As(err, new(ErrUDPRecv)) {
		t.Fatalf("console Close error = %v, want ErrUDPRecv from the unanswered command", err)
	}
	if cmd, _, _ := readCommand(t, bmc); cmd != cmdDeactivatePayload {
		t.Fatalf("command = %#x, want Deactivate Payload", cmd)
	}
}
