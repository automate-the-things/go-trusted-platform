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
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
)

const (
	endpointScheme      = "unix://"
	socketSuffix        = ".sock"
	maxDriverNameLength = 63
	// socketMode lets only the user the driver runs as connect.
	socketMode = 0o600
)

// driverName is the domain name notation CSI requires of a driver name.
var driverName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$`)

// Config is what a Server is made from. Every field is required.
type Config struct {
	// DriverName is the name the driver is registered under in a cluster.
	DriverName string
	// Version is the driver's own version.
	Version string
	// Endpoint is the Unix socket to serve on, as CSI_ENDPOINT gives it:
	// unix:///<absolute path>.sock.
	Endpoint string
}

// Server serves the CSI services on a Unix socket.
type Server struct {
	socket string
	grpc   *grpc.Server
}

// New checks config and returns the server for it. It opens nothing.
func New(config Config) (*Server, error) {
	if len(config.DriverName) > maxDriverNameLength || !driverName.MatchString(config.DriverName) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidDriverName, config.DriverName)
	}
	if config.Version == "" {
		return nil, ErrVersionRequired
	}
	socket, isUnix := strings.CutPrefix(config.Endpoint, endpointScheme)
	if !isUnix || !filepath.IsAbs(socket) || !strings.HasSuffix(socket, socketSuffix) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidEndpoint, config.Endpoint)
	}

	server := &Server{socket: socket, grpc: grpc.NewServer()}
	csipb.RegisterIdentityServer(server.grpc, &identity{
		name:    config.DriverName,
		version: config.Version,
		server:  server.grpc,
	})
	return server, nil
}

// Serve listens on the endpoint and answers until Stop, then returns nil. A
// socket that a stopped driver left at the path is replaced; anything else
// there is ErrEndpointInUse.
func (s *Server) Serve() error {
	if err := removeStaleSocket(s.socket); err != nil {
		return err
	}
	// The mode is set on the socket before it is bound, so it is never open
	// to another user, not even for a moment.
	config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var chmodErr error
		if err := conn.Control(func(fd uintptr) { chmodErr = syscall.Fchmod(int(fd), socketMode) }); err != nil {
			return err
		}
		return chmodErr
	}}
	listener, err := config.Listen(context.Background(), "unix", s.socket)
	if err != nil {
		return fmt.Errorf("csi: listen on %s: %w", s.socket, err)
	}
	// ErrServerStopped is a Stop that came before the server listened.
	if err := s.grpc.Serve(listener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("csi: serve on %s: %w", s.socket, err)
	}
	return nil
}

// Stop takes no new calls and waits for the running ones until ctx ends, then
// cancels those left. The socket is removed.
func (s *Server) Stop(ctx context.Context) {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		s.grpc.GracefulStop()
	}()
	select {
	case <-stopped:
	case <-ctx.Done():
		s.grpc.Stop()
		<-stopped
	}
}

// removeStaleSocket removes a socket at path that no server answers on.
func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("csi: read the endpoint: %w", err)
	}
	if info.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%w: %s is not a socket", ErrEndpointInUse, path)
	}
	conn, err := net.Dial("unix", path)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("%w: a server answers on %s", ErrEndpointInUse, path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%w: %w", ErrEndpointInUse, err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("csi: remove the stale socket: %w", err)
	}
	return nil
}
