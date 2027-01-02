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

//go:build kubernetes

package csi

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/status"
)

const (
	testDriver  = "csi.example.com"
	testVersion = "1.2.3"
	testTimeout = 10 * time.Second
)

// testSocket returns a socket path short enough for a Unix address.
func testSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "csi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "csi.sock")
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

func newServer(t *testing.T, socket string) *Server {
	t.Helper()
	server, err := New(Config{DriverName: testDriver, Version: testVersion, Endpoint: "unix://" + socket})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return server
}

// start serves server until the test ends, and returns a client connection
// and the function that stops the server and returns what Serve returned.
func start(t *testing.T, server *Server, socket string) (*grpc.ClientConn, func() error) {
	t.Helper()
	served := make(chan error, 1)
	go func() { served <- server.Serve() }()
	stop := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		server.Stop(ctx)
		return <-served
	}
	conn, err := grpc.NewClient("unix://"+socket,
		grpc.WithTransportCredentials(local.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.WaitForReady(true)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		server.Stop(context.Background())
	})
	return conn, stop
}

// A CSI client reads the configured name and version and a ready probe from
// the socket, which only the driver's user may open and which is gone after
// Stop.
func TestServer_ServesIdentityOverUnixSocket(t *testing.T) {
	socket := testSocket(t)
	conn, stop := start(t, newServer(t, socket), socket)
	client := csipb.NewIdentityClient(conn)
	ctx := testContext(t)

	info, err := client.GetPluginInfo(ctx, &csipb.GetPluginInfoRequest{})
	if err != nil {
		t.Fatalf("GetPluginInfo: %v", err)
	}
	if info.GetName() != testDriver || info.GetVendorVersion() != testVersion {
		t.Errorf("GetPluginInfo = %q %q, want %q %q", info.GetName(), info.GetVendorVersion(), testDriver, testVersion)
	}
	probe, err := client.Probe(ctx, &csipb.ProbeRequest{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !probe.GetReady().GetValue() {
		t.Error("Probe is not ready")
	}
	file, err := os.Stat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if mode := file.Mode().Perm(); mode != 0o600 {
		t.Errorf("socket mode = %o, want 600", mode)
	}

	if err := stop(); err != nil {
		t.Errorf("Serve after Stop = %v, want nil", err)
	}
	if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the socket after Stop: %v, want it removed", err)
	}
}

// A driver told to stop while it starts ends without an error and leaves no
// socket.
func TestServer_StopBeforeServe(t *testing.T) {
	socket := testSocket(t)
	server := newServer(t, socket)
	server.Stop(testContext(t))
	if err := server.Serve(); err != nil {
		t.Errorf("Serve after Stop = %v, want nil", err)
	}
	if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the socket after Serve: %v, want it removed", err)
	}
}

// A socket left by a driver that was killed does not keep the next one from
// starting.
func TestServer_ReplacesStaleSocket(t *testing.T) {
	socket := testSocket(t)
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}

	conn, _ := start(t, newServer(t, socket), socket)
	if _, err := csipb.NewIdentityClient(conn).Probe(testContext(t), &csipb.ProbeRequest{}); err != nil {
		t.Fatalf("Probe: %v", err)
	}
}

// Serve takes the path from no running server and removes no other file.
func TestServer_RefusesEndpointInUse(t *testing.T) {
	t.Run("running server", func(t *testing.T) {
		socket := testSocket(t)
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		if err := newServer(t, socket).Serve(); !errors.Is(err, ErrEndpointInUse) {
			t.Errorf("Serve = %v, want ErrEndpointInUse", err)
		}
	})
	t.Run("regular file", func(t *testing.T) {
		socket := testSocket(t)
		if err := os.WriteFile(socket, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := newServer(t, socket).Serve(); !errors.Is(err, ErrEndpointInUse) {
			t.Errorf("Serve = %v, want ErrEndpointInUse", err)
		}
		if data, err := os.ReadFile(socket); err != nil || string(data) != "data" {
			t.Errorf("the file after Serve = %q, %v", data, err)
		}
	})
}

// There is no default name: New refuses a missing one, and one that is not in
// the form CSI requires.
func TestNew_RefusesMissingOrInvalidDriverName(t *testing.T) {
	config := Config{Version: testVersion, Endpoint: "unix:///run/csi.sock"}
	for _, name := range []string{
		"", " ", "-csi.example.com", "csi.example.com-", ".csi.example.com", "csi.example.com.",
		"csi..example.com", "csi_driver.example.com", "csi/example.com", "csi.example.com\n",
		strings.Repeat("a", 64),
	} {
		config.DriverName = name
		if server, err := New(config); !errors.Is(err, ErrInvalidDriverName) || server != nil {
			t.Errorf("New with the name %q = %v, %v, want ErrInvalidDriverName", name, server, err)
		}
	}
	for _, name := range []string{testDriver, "a", strings.Repeat("a", 63), "csi.trusted-platform.automatethethings.com"} {
		config.DriverName = name
		if _, err := New(config); err != nil {
			t.Errorf("New with the name %q: %v", name, err)
		}
	}
}

func TestNew_RefusesMissingVersionAndInvalidEndpoint(t *testing.T) {
	if _, err := New(Config{DriverName: testDriver, Endpoint: "unix:///run/csi.sock"}); !errors.Is(err, ErrVersionRequired) {
		t.Errorf("New without a version = %v, want ErrVersionRequired", err)
	}
	for _, endpoint := range []string{"", "/run/csi.sock", "unix://", "unix://csi.sock", "unix:///run/csi", "tcp://127.0.0.1:9000"} {
		_, err := New(Config{DriverName: testDriver, Version: testVersion, Endpoint: endpoint})
		if !errors.Is(err, ErrInvalidEndpoint) {
			t.Errorf("New with the endpoint %q = %v, want ErrInvalidEndpoint", endpoint, err)
		}
	}
}

// The driver advertises the controller service when it is registered and not
// before, and a service that is not registered does not answer.
func TestIdentity_AdvertisesOnlyRegisteredServices(t *testing.T) {
	controllerService := func(t *testing.T, server *Server, socket string) (bool, *grpc.ClientConn) {
		t.Helper()
		conn, _ := start(t, server, socket)
		response, err := csipb.NewIdentityClient(conn).GetPluginCapabilities(testContext(t), &csipb.GetPluginCapabilitiesRequest{})
		if err != nil {
			t.Fatalf("GetPluginCapabilities: %v", err)
		}
		advertised := false
		for _, capability := range response.GetCapabilities() {
			if got := capability.GetService().GetType(); got != csipb.PluginCapability_Service_CONTROLLER_SERVICE {
				t.Errorf("unexpected capability %v", capability)
			}
			advertised = true
		}
		return advertised, conn
	}

	t.Run("identity only", func(t *testing.T) {
		socket := testSocket(t)
		advertised, conn := controllerService(t, newServer(t, socket), socket)
		if advertised {
			t.Error("the controller service is advertised and not registered")
		}
		_, err := csipb.NewControllerClient(conn).ControllerGetCapabilities(testContext(t), &csipb.ControllerGetCapabilitiesRequest{})
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("ControllerGetCapabilities = %v, want Unimplemented", err)
		}
		_, err = csipb.NewNodeClient(conn).NodeGetCapabilities(testContext(t), &csipb.NodeGetCapabilitiesRequest{})
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("NodeGetCapabilities = %v, want Unimplemented", err)
		}
	})
	t.Run("controller registered", func(t *testing.T) {
		socket := testSocket(t)
		server := newServer(t, socket)
		csipb.RegisterControllerServer(server.grpc, csipb.UnimplementedControllerServer{})
		if advertised, _ := controllerService(t, server, socket); !advertised {
			t.Error("the controller service is registered and not advertised")
		}
	})
}
