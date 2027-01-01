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

package embedded

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

type streamCallerKey struct{}

// consoleBMCServer serves AttachConsole with a function of the test.
type consoleBMCServer struct {
	platformv1.UnimplementedBMCServiceServer
	attach func(platformv1.BMCService_AttachConsoleServer) error
}

func (s *consoleBMCServer) AttachConsole(stream platformv1.BMCService_AttachConsoleServer) error {
	return s.attach(stream)
}

func consoleConn(attach func(platformv1.BMCService_AttachConsoleServer) error) platformv1.BMCServiceClient {
	return platformv1.NewBMCServiceClient(newEmbeddedClientConn(&ServiceRegistry{
		BMC: &consoleBMCServer{attach: attach},
		CallerContext: func(ctx context.Context) context.Context {
			return context.WithValue(ctx, streamCallerKey{}, "host")
		},
	}))
}

func consoleData(data string) *platformv1.BMCConsoleInput {
	return &platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_Data{Data: []byte(data)}}
}

// The handler sees the caller the registry names, its messages and the end of
// them, and may use a message's buffer again as soon as Send returns.
func TestNewStream_ConsoleRunsInProcess(t *testing.T) {
	client := consoleConn(func(stream platformv1.BMCService_AttachConsoleServer) error {
		buf := []byte(stream.Context().Value(streamCallerKey{}).(string))
		for {
			if err := stream.Send(&platformv1.BMCConsoleOutput{Data: buf}); err != nil {
				return err
			}
			clear(buf)
			in, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			buf = in.GetData()
		}
	})
	stream, err := client.AttachConsole(t.Context())
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	for _, want := range []string{"host", "one", "two"} {
		if want != "host" {
			if err := stream.Send(consoleData(want)); err != nil {
				t.Fatalf("Send: %v", err)
			}
		}
		out, err := stream.Recv()
		if err != nil || string(out.GetData()) != want {
			t.Fatalf("Recv = %q, %v; want %q", out.GetData(), err, want)
		}
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatalf("CloseSend: %v", err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Errorf("Recv after the handler returned = %v, want io.EOF", err)
	}
	if err := stream.Send(consoleData("late")); status.Code(err) != codes.Internal {
		t.Errorf("Send after CloseSend = %v, want Internal", err)
	}
}

func TestNewStream_ConsoleErrorReachesTheCaller(t *testing.T) {
	refused := status.Error(codes.PermissionDenied, "no")
	stream, err := consoleConn(func(platformv1.BMCService_AttachConsoleServer) error { return refused }).AttachConsole(t.Context())
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Recv = %v, want PermissionDenied", err)
	}
	if err := stream.Send(consoleData("x")); !errors.Is(err, io.EOF) {
		t.Errorf("Send on an ended stream = %v, want io.EOF", err)
	}
}

// The end of the caller's context ends both sides.
func TestNewStream_ConsoleEndsWithTheContext(t *testing.T) {
	ended := make(chan error, 1)
	client := consoleConn(func(stream platformv1.BMCService_AttachConsoleServer) error {
		_, err := stream.Recv()
		ended <- err
		return err
	})
	ctx, cancel := context.WithCancel(t.Context())
	stream, err := client.AttachConsole(ctx)
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	cancel()
	if _, err := stream.Recv(); status.Code(err) != codes.Canceled {
		t.Errorf("the caller's Recv = %v, want Canceled", err)
	}
	if err := <-ended; status.Code(err) != codes.Canceled {
		t.Errorf("the handler's Recv = %v, want Canceled", err)
	}
}

// Closing the SDK client ends its open console on both sides, and no new
// console opens after it.
func TestClose_EndsTheOpenConsole(t *testing.T) {
	ended := make(chan error, 1)
	client, err := platform.Connect(t.Context(), platform.NewOptions(platform.WithOnlyProtocol(platform.ProtocolEmbedded), platform.WithEmbeddedServices(&ServiceRegistry{
		BMC: &consoleBMCServer{attach: func(stream platformv1.BMCService_AttachConsoleServer) error {
			_, err := stream.Recv()
			ended <- err
			return err
		}},
	})))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	bmcClient := client.BMC()
	stream, err := bmcClient.AttachConsole(t.Context())
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-ended:
		if status.Code(err) != codes.Canceled {
			t.Errorf("the handler's Recv = %v, want Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the console still runs after the client closed")
	}
	if _, err := stream.Recv(); status.Code(err) != codes.Canceled {
		t.Errorf("the caller's Recv = %v, want Canceled", err)
	}
	if _, err := bmcClient.AttachConsole(t.Context()); status.Code(err) != codes.Canceled {
		t.Errorf("AttachConsole after Close = %v, want Canceled", err)
	}
}

func TestNewStream_ConsoleRefusals(t *testing.T) {
	t.Run("no BMC service", func(t *testing.T) {
		client := platformv1.NewBMCServiceClient(newEmbeddedClientConn(&ServiceRegistry{}))
		if _, err := client.AttachConsole(t.Context()); status.Code(err) != codes.Unimplemented {
			t.Errorf("AttachConsole = %v, want Unimplemented", err)
		}
	})
	t.Run("a channel binding", func(t *testing.T) {
		client := consoleConn(func(platformv1.BMCService_AttachConsoleServer) error {
			t.Error("the handler ran")
			return nil
		})
		var bind grpc.CallOption = transport.WithChannelBinding(func(context.Context, []byte) error { return nil })
		_, err := client.AttachConsole(t.Context(), bind)
		var unavailable *transport.ErrChannelBindingUnavailable
		if !errors.As(err, &unavailable) {
			t.Errorf("AttachConsole = %v, want ErrChannelBindingUnavailable", err)
		}
	})
}
