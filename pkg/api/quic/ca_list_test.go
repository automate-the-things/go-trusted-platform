//go:build codec_msgpack

package quic

import (
	"context"
	"errors"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/certlist/certlisttest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listMockCA serves the certificates of a certlisttest.Fixture.
type listMockCA struct {
	*mockCA
	store *certlisttest.Store
}

func (m *listMockCA) CertStore() xkmssdk.CertStore { return m.store }

func caListHandler(f *certlisttest.Fixture) *CAHandler {
	ca := newMockCA()
	ca.rootCert, ca.intermCert = f.Root, f.Intermediate
	return NewCAHandler(logging.DefaultLogger(), &listMockCA{mockCA: ca, store: f.Store}, nil)
}

func caList(t *testing.T, h *CAHandler, req *platformv1.ListCertificatesRequest) *quicwire.Response {
	t.Helper()
	payload, err := quicwire.EncodePayload(req)
	require.NoError(t, err)
	return h.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpCAList, Payload: payload})
}

func TestCAHandler_HandleList_ThreePages(t *testing.T) {
	f := certlisttest.New(t)
	h := caListHandler(f)
	f.CheckPages(t, func(page, pageSize uint32) *platformv1.ListCertificatesResponse {
		resp := caList(t, h, &platformv1.ListCertificatesRequest{
			Pagination: &platformv1.PaginationRequest{Page: page, PageSize: pageSize},
		})
		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		out := &platformv1.ListCertificatesResponse{}
		require.NoError(t, quicwire.DecodePayload(resp.Payload, out))
		return out
	})
}

func TestCAHandler_HandleList_FilterAndRefusals(t *testing.T) {
	f := certlisttest.New(t)
	h := caListHandler(f)

	resp := caList(t, h, &platformv1.ListCertificatesRequest{TypeFilter: platformv1.CertificateType_CERTIFICATE_TYPE_CA})
	require.Equal(t, quicwire.StatusOK, resp.Status)
	var out platformv1.ListCertificatesResponse
	require.NoError(t, quicwire.DecodePayload(resp.Payload, &out))
	assert.Equal(t, uint64(2), out.GetPagination().GetTotalItems())

	resp = caList(t, h, &platformv1.ListCertificatesRequest{
		Selector: &platformv1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
	})
	assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
	assert.Contains(t, string(resp.Payload), "selector")

	f.Store.Err = errors.New("disk gone")
	resp = caList(t, h, &platformv1.ListCertificatesRequest{})
	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
	assert.Contains(t, string(resp.Payload), "disk gone")
}
