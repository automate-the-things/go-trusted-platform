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

package nexus

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fabric"
	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
)

const vendorName = "cisco-nexus"

func init() {
	fabric.RegisterDriver(vendorName, NewDriver)
}

// Result captures the outcome of running a single NX-OS command line on the
// switch. It is the protocol-shaped output owned by the driver and
// exposed to executor implementations and tests.
type Result struct {
	// Command is the NX-OS command line that was executed. It holds every
	// command of an operation that was sent as one line.
	Command string

	// Stdout is the captured standard output.
	Stdout string

	// Stderr is the captured standard error.
	Stderr string

	// Err is the per-command error, if any. nil indicates success.
	Err error
}

// Executor abstracts command execution for testability. The real
// implementation is sessionExecutor (driver-internal); tests inject
// their own mockExecutor.
type Executor interface {
	// Execute sends one command.
	Execute(ctx context.Context, command string) (stdout string, stderr string, err error)
	// ExecuteBatch runs the commands of one configuration operation in
	// their order, in one configuration session: the mode and the interface
	// a command selects hold for the ones after it. sessionExecutor sends
	// them as one command line and gives one result for the line. An
	// executor that can tell the commands' answers apart may give one
	// result for each. A failure on the switch is in a result; the error
	// says that the operation has no complete answer.
	ExecuteBatch(ctx context.Context, commands []string) ([]Result, error)
}

// nexusDriver implements fabric.Driver for Cisco Nexus NX-OS switches.
type nexusDriver struct {
	config fabric.SwitchConfig
	logger *slog.Logger
	// carrier is the transport the config names.
	carrier  transport.Transport
	sess     transport.Session
	executor Executor
	// injected says that executor came from NewDriverWithExecutor, so
	// Connect opens no session.
	injected  bool
	connected atomic.Bool
}

// NewDriver creates a new Nexus fabric driver for the given switch config. It
// refuses a config that names a transport nobody registered.
func NewDriver(cfg fabric.SwitchConfig, logger *slog.Logger) (fabric.Driver, error) {
	if cfg.MgmtIP == "" {
		return nil, ErrInvalidConfig{Reason: "mgmt-ip is required"}
	}

	carrier, err := transport.Configured(cfg.Transport)
	if err != nil {
		return nil, fmt.Errorf("nexus: %w", err)
	}

	return &nexusDriver{
		config:  cfg,
		logger:  logger,
		carrier: carrier,
	}, nil
}

// NewDriverWithExecutor creates a nexus driver with an injected executor
// for testing purposes.
func NewDriverWithExecutor(cfg fabric.SwitchConfig, logger *slog.Logger, exec Executor) fabric.Driver {
	return &nexusDriver{
		config:   cfg,
		logger:   logger,
		executor: exec,
		injected: true,
	}
}

// Connect opens a session to the switch over its transport. The transport
// proves the switch before it sends a credential; for SSH that is the host key
// pinned under the switch's ID, and a switch without a pin is not dialed.
func (d *nexusDriver) Connect(ctx context.Context) error {
	if d.connected.Load() {
		return nil
	}

	// If an executor was injected (testing), mark connected and return.
	if d.injected {
		d.connected.Store(true)
		return nil
	}

	sess, err := d.carrier.Open(ctx, transport.Target{
		Host:           d.config.MgmtIP,
		Port:           d.config.SSHPort,
		User:           d.config.SSHUser,
		KeyPath:        d.config.SSHKeyPath,
		KnownHostsPath: d.config.KnownHostsPath,
		PinOwner:       d.config.ID,
	})
	if err != nil {
		return connectError(err)
	}

	d.sess = sess
	d.executor = newSessionExecutor(sess)
	d.connected.Store(true)

	d.logger.Info("nexus: connected",
		slog.String("switch", d.config.ID),
		slog.String("host", d.config.MgmtIP))

	return nil
}

// settingKeys names the setting of a fabric's switch behind a field of the
// transport's target.
var settingKeys = map[string]string{
	"ssh_key":          "ssh-key-path",
	"known_hosts_path": "known-hosts-path",
}

// connectError says a transport's refusal in this package's terms.
func connectError(err error) error {
	var invalid transport.ErrInvalidTarget
	if errors.As(err, &invalid) {
		setting, ok := settingKeys[invalid.Field]
		if !ok {
			setting = invalid.Field
		}
		return ErrInvalidConfig{Reason: setting + ": " + invalid.Reason}
	}
	var key transport.ErrKeyLoad
	if errors.As(err, &key) {
		return ErrSSHKeyLoad{Path: key.Path, Cause: key.Cause}
	}
	var pins transport.ErrPinStore
	if errors.As(err, &pins) {
		return ErrSSHKeyLoad{Path: pins.Path, Cause: pins.Cause}
	}
	return ErrCommandExec{Command: "connect", Cause: err}
}

// Close ends the session, which destroys the credential it holds.
func (d *nexusDriver) Close() error {
	d.connected.Store(false)
	if d.sess != nil {
		err := d.sess.Close()
		d.sess = nil
		return err
	}
	return nil
}

// Ping verifies the connection by running a lightweight command.
func (d *nexusDriver) Ping(ctx context.Context) error {
	if !d.connected.Load() {
		return ErrNotConnected{}
	}
	stdout, _, err := d.executor.Execute(ctx, "show version | head 1")
	if err != nil {
		return ErrCommandExec{Command: "ping", Cause: err}
	}
	if containsError(stdout) {
		return ErrCommandExec{Command: "ping", Output: stdout, Cause: err}
	}
	return nil
}

// EnsureVLAN creates a VLAN if it does not already exist on the switch.
func (d *nexusDriver) EnsureVLAN(ctx context.Context, vlan uint16, name string) error {
	if !d.connected.Load() {
		return ErrNotConnected{}
	}
	if err := checkCommandText("vlan name", name); err != nil {
		return err
	}

	// Check if VLAN already exists.
	stdout, _, err := d.executor.Execute(ctx, showVLANCommand(vlan))
	if err == nil && stdout != "" {
		if _, found := parseShowVLAN(stdout, vlan); found {
			d.logger.Debug("nexus: vlan already exists",
				slog.String("switch", d.config.ID),
				slog.Uint64("vlan", uint64(vlan)))
			return nil
		}
	}

	// Create the VLAN.
	cmds := createVLANCommands(vlan, name)
	return d.executeBatch(ctx, cmds, "EnsureVLAN")
}

// EnsureLAG configures a link aggregation group if not already present.
func (d *nexusDriver) EnsureLAG(ctx context.Context, lag fabric.LAGConfig) error {
	if !d.connected.Load() {
		return ErrNotConnected{}
	}
	if err := checkCommandText("lacp-mode", lag.LACPMode); err != nil {
		return err
	}
	if err := checkCommandText("lacp-rate", lag.LACPRate); err != nil {
		return err
	}

	// Collect member ports that belong to this switch.
	var memberPorts []string
	for _, m := range lag.Members {
		if m.SwitchID != d.config.ID {
			continue
		}
		if err := checkCommandText("port", m.Port); err != nil {
			return err
		}
		memberPorts = append(memberPorts, m.Port)
	}

	// Check if port-channel already exists.
	stdout, _, err := d.executor.Execute(ctx, showPortChannelSummaryCommand())
	if err == nil && parseShowPortChannelSummary(stdout, lag.PortChannelID) {
		d.logger.Debug("nexus: port-channel already exists",
			slog.String("switch", d.config.ID),
			slog.Uint64("port-channel", uint64(lag.PortChannelID)))
		return nil
	}

	cmds := createLAGCommands(lag.PortChannelID, memberPorts, lag.LACPMode, lag.LACPRate, lag.MCLAG)
	return d.executeBatch(ctx, cmds, "EnsureLAG")
}

// SetPortAccess configures a port in access mode on vlan with mtu (0 leaves
// the MTU as is). A port already in that state is left untouched.
func (d *nexusDriver) SetPortAccess(ctx context.Context, port fabric.PortRef, vlan uint16, mtu int) error {
	if !d.connected.Load() {
		return ErrNotConnected{}
	}
	if err := checkCommandText("port", port.Port); err != nil {
		return err
	}
	if cur, ok := d.interfaceConfig(ctx, port); ok &&
		cur.mode == "access" && cur.accessVLAN == vlan && mtuMatches(cur, mtu) && !cur.shutdown {
		d.logger.Debug("nexus: port already in access mode with correct vlan",
			slog.String("switch", d.config.ID),
			slog.String("port", port.Port),
			slog.Uint64("vlan", uint64(vlan)))
		return nil
	}
	return d.executeBatch(ctx, setPortAccessCommands(port.Port, vlan, mtu), "SetPortAccess")
}

// SetPortTrunk configures a port in trunk mode carrying allowed, with native
// as its native VLAN (0 for none) and mtu (0 leaves the MTU as is). A port
// already in that state is left untouched.
func (d *nexusDriver) SetPortTrunk(ctx context.Context, port fabric.PortRef, allowed []uint16, native uint16, mtu int) error {
	if !d.connected.Load() {
		return ErrNotConnected{}
	}
	if err := checkCommandText("port", port.Port); err != nil {
		return err
	}
	want := slices.Clone(allowed)
	slices.Sort(want)
	if cur, ok := d.interfaceConfig(ctx, port); ok &&
		cur.mode == "trunk" && slices.Equal(cur.allowed, want) && cur.native == native &&
		mtuMatches(cur, mtu) && !cur.shutdown {
		d.logger.Debug("nexus: port already a trunk with the class's vlans",
			slog.String("switch", d.config.ID),
			slog.String("port", port.Port))
		return nil
	}
	return d.executeBatch(ctx, setPortTrunkCommands(port.Port, want, native, mtu), "SetPortTrunk")
}

// DisablePort administratively shuts a port down. A port already shut down
// is left untouched.
func (d *nexusDriver) DisablePort(ctx context.Context, port fabric.PortRef) error {
	if !d.connected.Load() {
		return ErrNotConnected{}
	}
	if err := checkCommandText("port", port.Port); err != nil {
		return err
	}
	if cur, ok := d.interfaceConfig(ctx, port); ok && cur.shutdown {
		return nil
	}
	return d.executeBatch(ctx, disablePortCommands(port.Port), "DisablePort")
}

// interfaceConfig reads a port's running configuration. ok is false when the
// switch did not answer, so the caller configures the port unconditionally.
func (d *nexusDriver) interfaceConfig(ctx context.Context, port fabric.PortRef) (interfaceConfig, bool) {
	stdout, _, err := d.executor.Execute(ctx, showRunningInterfaceCommand(port.Port))
	if err != nil || stdout == "" {
		return interfaceConfig{}, false
	}
	return parseInterfaceConfig(stdout), true
}

// mtuMatches reports whether the running MTU satisfies the requested one
// (a request of 0 accepts any MTU).
func mtuMatches(cur interfaceConfig, mtu int) bool {
	return mtu == 0 || cur.mtu == mtu
}

// executeBatch runs a batch of NX-OS commands and checks for errors.
func (d *nexusDriver) executeBatch(ctx context.Context, cmds []string, operation string) error {
	results, err := d.executor.ExecuteBatch(ctx, cmds)
	if err != nil {
		return ErrCommandExec{
			Command: operation,
			Cause:   err,
		}
	}

	for _, r := range results {
		if r.Err != nil {
			return ErrCommandExec{
				Command: r.Command,
				Output:  cmp.Or(r.Stderr, r.Stdout),
				Cause:   r.Err,
			}
		}
		if containsError(r.Stdout) {
			return ErrCommandExec{
				Command: r.Command,
				Output:  r.Stdout,
				Cause:   ErrParseOutput{Command: r.Command, Reason: "error in output"},
			}
		}
	}

	d.logger.Debug("nexus: operation complete",
		slog.String("switch", d.config.ID),
		slog.String("operation", operation))

	return nil
}

// errNoResult is returned when a transport does not give one result for the
// command line it was given.
var errNoResult = errors.New("nexus: the transport did not give one result for the command line")

// sessionExecutor is the production Executor. It sends the commands over a
// transport's session and gives back what the switch answered.
type sessionExecutor struct {
	sess transport.Session
	// slot lets one call at a time use the session: a session must not be
	// used concurrently, and the fabric manager may be.
	slot chan struct{}
}

func newSessionExecutor(sess transport.Session) *sessionExecutor {
	return &sessionExecutor{sess: sess, slot: make(chan struct{}, 1)}
}

// Execute implements Executor.Execute.
func (e *sessionExecutor) Execute(ctx context.Context, command string) (string, string, error) {
	results, err := e.run(ctx, command)
	if err != nil {
		return "", "", err
	}
	return results[0].Stdout, results[0].Stderr, results[0].Err
}

// ExecuteBatch implements Executor.ExecuteBatch. It sends the commands as one
// line, so there is one result, and a failure of the line is in it. The outer
// error says that the line has no answer, or that ctx ended before the answer
// was in: then it is not known how much of the line the switch ran.
func (e *sessionExecutor) ExecuteBatch(ctx context.Context, commands []string) ([]Result, error) {
	if len(commands) == 0 {
		return nil, nil
	}
	results, err := e.run(ctx, commandLine(commands))
	if err != nil {
		return results, err
	}
	return results, ctx.Err()
}

// run sends one command line over the session and gives back its one result.
func (e *sessionExecutor) run(ctx context.Context, line string) ([]Result, error) {
	select {
	case e.slot <- struct{}{}:
		defer func() { <-e.slot }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	answers, err := e.sess.Execute(ctx, []string{line})
	results := make([]Result, 0, len(answers))
	for _, a := range answers {
		results = append(results, Result{
			Command: a.Command,
			Stdout:  string(a.Stdout),
			Stderr:  string(a.Stderr),
			Err:     a.Err,
		})
	}
	if err != nil {
		return results, err
	}
	if len(results) != 1 {
		return results, errNoResult
	}
	return results, nil
}

// Compile-time interface check.
var _ fabric.Driver = (*nexusDriver)(nil)
