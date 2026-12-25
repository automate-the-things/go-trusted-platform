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

package vtpm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// streamClient answers the two streaming calls and keeps the context each
// stream was opened with.
type streamClient struct {
	platformv1.VTPMServiceClient

	upload   *uploadStream
	download *downloadStream
	ctx      context.Context
}

func (c *streamClient) ImportBundle(ctx context.Context, _ ...grpc.CallOption) (grpc.ClientStreamingClient[platformv1.ImportBundleRequest, platformv1.ImportBundleResponse], error) {
	c.ctx = ctx
	return c.upload, nil
}

func (c *streamClient) ExportBundle(ctx context.Context, _ *platformv1.ExportBundleRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[platformv1.ExportBundleResponse], error) {
	c.ctx = ctx
	return c.download, nil
}

// uploadStream records what is sent. sendErr is returned by every Send and
// refusal by CloseAndRecv.
type uploadStream struct {
	grpc.ClientStream

	received []byte
	sends    int
	sendErr  error
	refusal  error
}

func (s *uploadStream) Send(req *platformv1.ImportBundleRequest) error {
	s.sends++
	if s.sendErr != nil {
		return s.sendErr
	}
	s.received = append(s.received, req.GetData()...)
	return nil
}

func (s *uploadStream) CloseAndRecv() (*platformv1.ImportBundleResponse, error) {
	if s.refusal != nil {
		return nil, s.refusal
	}
	return &platformv1.ImportBundleResponse{Bundle: &platformv1.Bundle{Id: "b-1"}}, nil
}

// downloadStream returns the same chunk for every Recv.
type downloadStream struct {
	grpc.ClientStream
}

func (s *downloadStream) Recv() (*platformv1.ExportBundleResponse, error) {
	return &platformv1.ExportBundleResponse{Data: []byte("chunk")}, nil
}

// failingWriter refuses every write.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestImportBundle_SendsBytesReturnedWithEOF(t *testing.T) {
	archive := bytes.Repeat([]byte("0123456789"), 5000)
	stream := &uploadStream{}
	client := NewClientFromGRPC(&streamClient{upload: stream})

	bundle, err := client.ImportBundle(context.Background(), iotest.DataErrReader(bytes.NewReader(archive)))

	require.NoError(t, err)
	assert.Equal(t, "b-1", bundle.GetId())
	assert.True(t, bytes.Equal(archive, stream.received), "sent %d of %d bytes", len(stream.received), len(archive))
}

func TestImportBundle_ReportsServerStatusWhenUploadIsEnded(t *testing.T) {
	stream := &uploadStream{
		sendErr: io.EOF,
		refusal: status.Error(codes.PermissionDenied, "import refused"),
	}
	client := NewClientFromGRPC(&streamClient{upload: stream})

	_, err := client.ImportBundle(context.Background(), bytes.NewReader(make([]byte, 100*1024)))

	var failed *ErrImportBundleFailed
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, codes.PermissionDenied, status.Code(failed.Cause))
	assert.Equal(t, 1, stream.sends, "nothing is sent after the server ended the call")
}

func TestImportBundle_ReaderFailureEndsStream(t *testing.T) {
	readErr := errors.New("disk error")
	client := &streamClient{upload: &uploadStream{}}

	_, err := NewClientFromGRPC(client).ImportBundle(context.Background(), iotest.ErrReader(readErr))

	require.ErrorIs(t, err, readErr)
	assert.ErrorIs(t, client.ctx.Err(), context.Canceled)
}

func TestImportBundle_WrappedEOFIsAReaderFailure(t *testing.T) {
	readErr := fmt.Errorf("source closed early: %w", io.EOF)
	client := NewClientFromGRPC(&streamClient{upload: &uploadStream{}})

	_, err := client.ImportBundle(context.Background(), iotest.ErrReader(readErr))

	require.ErrorIs(t, err, readErr, "a part of the archive is not imported as the whole")
}

func TestExportBundle_WriterFailureEndsStream(t *testing.T) {
	writeErr := errors.New("disk full")
	client := &streamClient{download: &downloadStream{}}

	err := NewClientFromGRPC(client).ExportBundle(context.Background(), "b-1", failingWriter{err: writeErr})

	require.ErrorIs(t, err, writeErr)
	assert.ErrorIs(t, client.ctx.Err(), context.Canceled)
}
