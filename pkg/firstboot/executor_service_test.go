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

package firstboot

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// The tests of this file check how the init system is found and how the platformd
// service is installed for it.

func TestDetectInitSystem(t *testing.T) {
	useHostRoot(t)
	swap(t, &hostLookPath, func(string) (string, error) { return "", errSeam })
	if got := detectInitSystem(); got != "unknown" {
		t.Fatalf("bare root = %q, want unknown", got)
	}

	swap(t, &hostLookPath, func(name string) (string, error) {
		if name == "systemctl" {
			return "/usr/bin/systemctl", nil
		}
		return "", errSeam
	})
	if got := detectInitSystem(); got != "systemd" {
		t.Fatalf("systemctl on PATH = %q, want systemd", got)
	}

	writeHostFile(t, "/run/systemd/system/.keep", nil)
	if got := detectInitSystem(); got != "systemd" {
		t.Fatalf("/run/systemd = %q, want systemd", got)
	}

	writeHostFile(t, "/etc/init.d/.keep", nil)
	swap(t, &hostLookPath, func(string) (string, error) { return "/sbin/rc-service", nil })
	if got := detectInitSystem(); got != "openrc" {
		t.Fatalf("rc-service on PATH = %q, want openrc", got)
	}

	writeHostFile(t, "/sbin/openrc-run", nil)
	if got := detectInitSystem(); got != "openrc" {
		t.Fatalf("openrc-run = %q, want openrc", got)
	}
}

func TestInstallPlatformdService_OpenRC(t *testing.T) {
	useHostRoot(t)
	writeHostFile(t, "/sbin/openrc-run", nil)
	writeHostFile(t, "/etc/init.d/.keep", nil)
	commands := useCommands(t, "rc-service")
	e := newFakeExecutor(nil, DefaultConfig())

	if err := e.installPlatformdService(true); err != nil {
		t.Fatalf("installPlatformdService: %v", err)
	}
	env, err := os.ReadFile(hostPath("/etc/trusted-platform/platformd.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), `PLATFORMD_DEBUG="--debug"`) {
		t.Errorf("env file = %q", env)
	}
	if !hostFileExists("/etc/init.d/platformd") || !commands.ran("rc-update add platformd default") {
		t.Errorf("OpenRC service not installed: %v", commands.calls)
	}

	useCommands(t, "rc-update")
	var cmdErr *CommandOutputError
	if err := e.installPlatformdService(false); !errors.As(err, &cmdErr) {
		t.Fatalf("rc-update failure: err = %v, want CommandOutputError", err)
	}
}

func TestInstallSystemdService(t *testing.T) {
	useHostRoot(t)
	writeHostFile(t, "/lib/systemd/system/.keep", nil)
	commands := useCommands(t, "systemctl daemon-reload", "systemctl start")
	e := newFakeExecutor(nil, DefaultConfig())

	if err := e.installSystemdService(); err != nil {
		t.Fatalf("installSystemdService: %v", err)
	}
	if !hostFileExists("/lib/systemd/system/platformd.service") || !commands.ran("systemctl enable platformd.service") {
		t.Errorf("systemd service not installed: %v", commands.calls)
	}

	useCommands(t, "systemctl enable")
	var cmdErr *CommandOutputError
	if err := e.installSystemdService(); !errors.As(err, &cmdErr) {
		t.Fatalf("enable failure: err = %v, want CommandOutputError", err)
	}
}

func TestInstallPlatformdService_ConfigDirBlocked(t *testing.T) {
	useHostRoot(t)
	writeHostFile(t, "/etc/trusted-platform", []byte("file"))
	swap(t, &hostLookPath, func(string) (string, error) { return "", errSeam })
	e := newFakeExecutor(nil, DefaultConfig())

	var wrapped *WrappedError
	if err := e.installPlatformdService(false); !errors.As(err, &wrapped) {
		t.Fatalf("err = %v, want WrappedError", err)
	}
}
