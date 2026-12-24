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

package gateway

import (
	"context"
	"time"

	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
)

// ServiceSupervisor runs the gateway's services out of process (#557). When
// GatewayConfig.Supervisor is set, every enabled section it Supervises is
// registered as a supervisedServiceHandler that asks the supervisor to start,
// stop and report the service instead of building the backend in this
// process; the sections it does not supervise yet stay in-process. The
// supervisor owns the `gatewayd service run <process>` children, their
// restart policy and the IPC that reaches them. The interface is defined
// here so pkg/sdn/gateway/process can implement it without a cycle.
type ServiceSupervisor interface {
	// Supervises reports whether the service runs in a supervised child.
	// The services move out of process one process at a time; one that has
	// not moved yet keeps its in-process handler.
	Supervises(service string) bool
	// StartService makes sure the process owning the service is running and
	// the service reports active inside it. The error names the process and
	// the child's own start failure when the child came up but the service
	// did not.
	StartService(ctx context.Context, service string) error
	// StopService releases the service; the owning process is stopped once
	// none of its services remain.
	StopService(ctx context.Context, service string) error
	// ServiceActive reports the child's own active verdict for the service.
	ServiceActive(service string) bool
	// ServiceHealth is nil when the owning process is up and the child
	// reports the service healthy.
	ServiceHealth(service string) error
	// ServiceSnapshot is the snapshot of the child process hosting the
	// service, read over its control socket, so the state the service keeps
	// in the child reaches this process's snapshot.
	ServiceSnapshot(ctx context.Context, service string) (*gwstate.Snapshot, error)
	// Apply forwards the control plane's desired configuration to the
	// datapath and vpn processes and returns the reconciliation state the
	// datapath process reports.
	Apply(ctx context.Context, desired *gwstate.DesiredConfig) (gwstate.DesiredConfigState, error)
}

// supervisedServiceHandler is the parent-side stand-in for a service that
// runs in a supervised child process. It carries no backend: Start asks the
// supervisor to bring the owning process up and waits for the service to
// report active there, and IsActive/Health relay the child's verdicts, so a
// crashed child shows as a degraded component in the snapshot rather than
// a bool that stays true.
type supervisedServiceHandler struct {
	name       string
	supervisor ServiceSupervisor
}

func newSupervisedServiceHandler(name string, supervisor ServiceSupervisor) *supervisedServiceHandler {
	return &supervisedServiceHandler{name: name, supervisor: supervisor}
}

// RegisterSupervisedService registers the relay for a service that is not a
// gateway section, so the configured-section walk never sees it: the proxy,
// whose section belongs to gatewayd rather than to GatewayConfig. The
// service must be one the gateway's supervisor runs out of process.
func (g *Gateway) RegisterSupervisedService(name string) error {
	if !g.supervises(name) {
		return &ErrServiceNotSupervised{Service: name}
	}
	return g.RegisterServiceHandler(newSupervisedServiceHandler(name, g.config.Supervisor))
}

func (h *supervisedServiceHandler) Name() string { return h.name }

func (h *supervisedServiceHandler) Start(ctx context.Context) error {
	if err := h.supervisor.StartService(ctx, h.name); err != nil {
		return &ErrServiceStartFailed{Service: h.name, Cause: err}
	}
	return nil
}

func (h *supervisedServiceHandler) Stop(ctx context.Context) error {
	if err := h.supervisor.StopService(ctx, h.name); err != nil {
		return &ErrServiceStopFailed{Service: h.name, Cause: err}
	}
	return nil
}

func (h *supervisedServiceHandler) IsActive() bool {
	return h.supervisor.ServiceActive(h.name)
}

func (h *supervisedServiceHandler) Health() error {
	if err := h.supervisor.ServiceHealth(h.name); err != nil {
		return &ErrServiceUnhealthy{Service: h.name, Cause: err}
	}
	return nil
}

// ServiceReport is one registered service's liveness as the gateway sees
// it: the handler's active verdict and its Health() error. Health is nil
// when the service is healthy.
type ServiceReport struct {
	Name   string
	Active bool
	Health error
	// Process is the supervisor's view of the process hosting the
	// service; nil for a service that runs in this process, or when the
	// supervisor has no view of it.
	Process *ProcessView
}

// ProcessState is where the supervisor has a service's process.
type ProcessState string

const (
	// ProcessStopped: nothing wants the process; it is not running.
	ProcessStopped ProcessState = "stopped"
	// ProcessStarting: a launch is claimed or the child has not yet been
	// given its desired configuration back.
	ProcessStarting ProcessState = "starting"
	// ProcessRunning: the child is up and serving.
	ProcessRunning ProcessState = "running"
	// ProcessBackoff: the child exited and the supervisor waits out the
	// backoff before the next launch.
	ProcessBackoff ProcessState = "backoff"
	// ProcessExhausted: the restart budget is spent; the supervisor has
	// given up until an operator starts the service again.
	ProcessExhausted ProcessState = "exhausted"
)

// ProcessView is the supervisor's view of one supervised process: the
// facts only the parent holds (pid, restart history, backoff, the last
// exit and the last sd_notify STATUS=) and the cgroup leaf's memory
// accounting. It lives here, not in pkg/sdn/gateway/process, because that
// package imports this one.
type ProcessView struct {
	// Process is the process name (the class table's Definition.Name).
	Process string
	State   ProcessState
	// PID is the running child's pid; 0 when none runs.
	PID int
	// RestartsInWindow counts the unrequested exits inside the current
	// restart window.
	RestartsInWindow int
	// Backoff is the delay before the next relaunch; 0 before any crash.
	Backoff time.Duration
	// LastExit is the last unrequested exit, nil when there has been none.
	LastExit error
	// LastStatus is the last STATUS= text the current child sent.
	LastStatus string
	// Memory is the cgroup leaf's accounting; nil when cgroups are off.
	Memory *ProcessMemory
	// MemoryError is why the leaf's accounting could not be read.
	MemoryError error
}

// ProcessMemory is a cgroup leaf's memory accounting (memory.current,
// memory.peak, memory.events). The counters belong to the leaf, so Peak
// and the event counts carry over a relaunch.
type ProcessMemory struct {
	Current int64
	Peak    int64
	// HasPeak is false on a kernel without memory.peak (before 5.19).
	HasPeak bool
	Max     int64
	OOM     int64
	OOMKill int64
}

// ProcessViewer is implemented by a ServiceSupervisor that can report the
// process hosting a service. It is separate from ServiceSupervisor so a
// supervisor without a view still satisfies that interface.
type ProcessViewer interface {
	// ServiceProcessView is the view of the process that places service.
	ServiceProcessView(service string) (ProcessView, error)
}

// ServiceReports returns one report per registered service handler in
// registration order. It is the surface the supervised child exposes over
// IPC and the snapshot's per-component health is derived from it.
func (g *Gateway) ServiceReports() []ServiceReport {
	g.mu.RLock()
	order := append([]string(nil), g.serviceOrder...)
	handlers := make(map[string]ServiceHandler, len(g.serviceHandlers))
	for name, h := range g.serviceHandlers {
		handlers[name] = h
	}
	g.mu.RUnlock()

	reports := make([]ServiceReport, 0, len(handlers))
	for _, name := range order {
		h := handlers[name]
		report := ServiceReport{Name: name, Active: h.IsActive(), Health: h.Health()}
		if supervised, ok := h.(*supervisedServiceHandler); ok {
			if viewer, ok := supervised.supervisor.(ProcessViewer); ok {
				if view, err := viewer.ServiceProcessView(name); err == nil {
					report.Process = &view
				}
			}
		}
		reports = append(reports, report)
	}
	return reports
}
