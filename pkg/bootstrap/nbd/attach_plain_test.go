//go:build nbd

package nbd

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
)

// readGo reads one option from the node and returns its code and the
// export name an NBD_OPT_GO request carries.
func (p *scriptedPeer) readGo() (uint32, string, error) {
	var header [16]byte
	if _, err := io.ReadFull(p.conn, header[:]); err != nil {
		return 0, "", err
	}
	data := make([]byte, binary.BigEndian.Uint32(header[12:16]))
	if _, err := io.ReadFull(p.conn, data); err != nil {
		return 0, "", err
	}
	option := binary.BigEndian.Uint32(header[8:12])
	if len(data) < 4 {
		return option, "", nil
	}
	n := binary.BigEndian.Uint32(data[:4])
	if int(n) > len(data)-4 {
		return option, "", errors.New("export name longer than the request")
	}
	return option, string(data[4 : 4+n]), nil
}

// TestAttachPlain_NegotiatesNamedExportWithoutTLS proves the diskless-nbd
// overlay attach negotiates plain NBD (row #1695: plain kernel NBD inside the
// WireGuard overlay): the first option is NBD_OPT_GO for the named export,
// never NBD_OPT_STARTTLS, and the export keeps the plain connection.
func TestAttachPlain_NegotiatesNamedExportWithoutTLS(t *testing.T) {
	node, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	type seen struct {
		option uint32
		name   string
		err    error
	}
	peer := make(chan seen, 1)
	go func() {
		p := &scriptedPeer{conn: server}
		if err := p.greet(flagFixedNewstyle | flagNoZeroes); err != nil {
			peer <- seen{err: err}
			return
		}
		option, name, err := p.readGo()
		if err == nil && option == optGo {
			if err = p.reply(optGo, repInfo, exportInfo(1<<20)); err == nil {
				err = p.reply(optGo, repAck, nil)
			}
		}
		peer <- seen{option: option, name: name, err: err}
	}()

	export, err := AttachPlain(t.Context(), node, "node-7", 0)
	got := <-peer
	if got.err != nil {
		t.Fatalf("scripted peer: %v", got.err)
	}
	if got.option != optGo {
		t.Fatalf("first option %d, want NBD_OPT_GO (%d): plain NBD sends no STARTTLS", got.option, optGo)
	}
	if got.name != "node-7" {
		t.Fatalf("export name %q, want node-7", got.name)
	}
	if err != nil {
		t.Fatalf("AttachPlain: %v", err)
	}
	if export.Conn != node {
		t.Fatal("export connection is not the plain connection")
	}
	if export.Size != 1<<20 {
		t.Fatalf("export size %d, want %d", export.Size, 1<<20)
	}
}

// TestAttachPlain_ServerRefusalClosesConn proves a refused NBD_OPT_GO fails
// the attach and closes the connection.
func TestAttachPlain_ServerRefusalClosesConn(t *testing.T) {
	node, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		p := &scriptedPeer{conn: server}
		if p.greet(flagFixedNewstyle|flagNoZeroes) != nil {
			return
		}
		if _, _, err := p.readGo(); err != nil {
			return
		}
		_ = p.reply(optGo, repErrUnknown, nil)
	}()

	if _, err := AttachPlain(t.Context(), node, "missing", 0); err == nil {
		t.Fatal("AttachPlain succeeded on a refused export")
	}
	if _, err := node.Write([]byte{0}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("connection still open after the refusal: write err %v", err)
	}
}
