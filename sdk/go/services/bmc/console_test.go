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
	"bytes"
	"errors"
	"io"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

type consoleStream = grpc.BidiStreamingServer[platformv1.BMCConsoleInput, platformv1.BMCConsoleOutput]

// consoleServer serves AttachConsole with a function of the test.
type consoleServer struct {
	platformv1.UnimplementedBMCServiceServer
	attach func(consoleStream) error
}

func (s *consoleServer) AttachConsole(stream consoleStream) error { return s.attach(stream) }

func consoleClient(t *testing.T, attach func(consoleStream) error) *Client {
	t.Helper()
	adapter, err := embedded.New(&embedded.ServiceRegistry{BMC: &consoleServer{attach: attach}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client, err := NewClient(adapter)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// echoConsole opens for profile 7, echoes the input, prints "<break>" for a
// serial break, and returns end once the caller closes.
func echoConsole(end error) func(consoleStream) error {
	return func(stream consoleStream) error {
		first, err := stream.Recv()
		if err != nil {
			return err
		}
		if first.GetProfileId() != 7 {
			return status.Errorf(codes.NotFound, "no profile %d", first.GetProfileId())
		}
		if err := stream.Send(&platformv1.BMCConsoleOutput{}); err != nil {
			return err
		}
		for {
			in, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return end
			}
			if err != nil {
				return err
			}
			out := in.GetData()
			if in.GetSerialBreak() {
				out = []byte("<break>")
			}
			if err := stream.Send(&platformv1.BMCConsoleOutput{Data: out}); err != nil {
				return err
			}
		}
	}
}

func TestAttachConsole_CarriesBothWays(t *testing.T) {
	console, err := consoleClient(t, echoConsole(nil)).AttachConsole(t.Context(), 7)
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	// More than one message of input, read in small pieces.
	input := bytes.Repeat([]byte("0123456789abcdef"), 3*consoleWriteSize/16)
	wrote := make(chan error, 1)
	go func() {
		_, err := console.Write(input)
		wrote <- err
	}()
	got := make([]byte, len(input))
	if _, err := io.ReadFull(console, got); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if err := <-wrote; err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(got, input) {
		t.Error("the echo differs from the input")
	}

	if err := console.SendBreak(); err != nil {
		t.Fatalf("SendBreak: %v", err)
	}
	mark := make([]byte, len("<break>"))
	if _, err := io.ReadFull(console, mark); err != nil || string(mark) != "<break>" {
		t.Fatalf("Read = %q, %v; want the break", mark, err)
	}

	for range 2 {
		if err := console.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	if _, err := console.Read(mark); !errors.Is(err, io.EOF) {
		t.Errorf("Read after Close = %v, want io.EOF", err)
	}
	if _, err := console.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Write after Close = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachConsole_RefusedOpen(t *testing.T) {
	console, err := consoleClient(t, echoConsole(nil)).AttachConsole(t.Context(), 8)
	var typed *ErrConsoleFailed
	if !errors.As(err, &typed) || typed.ProfileID != 8 || status.Code(typed.Cause) != codes.NotFound {
		t.Fatalf("AttachConsole = %v, want ErrConsoleFailed for profile 8 with NotFound", err)
	}
	if console != nil {
		t.Error("a refused open returned a console")
	}
}

func TestAttachConsole_EndOfTheSession(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "the close was not recorded")
	t.Run("Close reports the error of the session", func(t *testing.T) {
		console, err := consoleClient(t, echoConsole(unavailable)).AttachConsole(t.Context(), 7)
		if err != nil {
			t.Fatalf("AttachConsole: %v", err)
		}
		var typed *ErrConsoleFailed
		if err := console.Close(); !errors.As(err, &typed) || status.Code(typed.Cause) != codes.Unavailable {
			t.Errorf("Close = %v, want Unavailable", err)
		}
	})
	t.Run("Read reports why the daemon ended it", func(t *testing.T) {
		console, err := consoleClient(t, func(stream consoleStream) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&platformv1.BMCConsoleOutput{}); err != nil {
				return err
			}
			return unavailable
		}).AttachConsole(t.Context(), 7)
		if err != nil {
			t.Fatalf("AttachConsole: %v", err)
		}
		if _, err := console.Read(make([]byte, 1)); status.Code(errors.Unwrap(err)) != codes.Unavailable {
			t.Errorf("Read = %v, want Unavailable", err)
		}
		if err := console.Close(); err != nil {
			t.Errorf("Close = %v, want nil after Read returned the error", err)
		}
	})
	t.Run("Close unblocks a Read", func(t *testing.T) {
		console, err := consoleClient(t, echoConsole(nil)).AttachConsole(t.Context(), 7)
		if err != nil {
			t.Fatalf("AttachConsole: %v", err)
		}
		read := make(chan error, 1)
		go func() {
			_, err := console.Read(make([]byte, 1))
			read <- err
		}()
		if err := console.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := <-read; !errors.Is(err, io.EOF) {
			t.Errorf("Read = %v, want io.EOF", err)
		}
	})
}
