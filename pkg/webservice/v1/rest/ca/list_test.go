package ca

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/certlist/certlisttest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// decodeList reads the list out of the success envelope of the web service.
func decodeList(t *testing.T, rec *httptest.ResponseRecorder) *platformv1.ListCertificatesResponse {
	t.Helper()
	var envelope struct {
		Payload json.RawMessage `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
	resp := &platformv1.ListCertificatesResponse{}
	require.NoError(t, protojson.Unmarshal(envelope.Payload, resp))
	return resp
}

func TestListCertificates_ThreePages(t *testing.T) {
	f := certlisttest.New(t)
	handlers, _ := newTestHandlers(&mockCertificateAuthority{
		initialized: true, rootCert: f.Root, intermediateCert: f.Intermediate, certStore: f.Store,
	})
	list := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handlers.ListCertificates(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ca/certificates?"+query, nil))
		return rec
	}

	f.CheckPages(t, func(page, pageSize uint32) *platformv1.ListCertificatesResponse {
		rec := list(fmt.Sprintf("page=%d&page_size=%d", page, pageSize))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return decodeList(t, rec)
	})

	rec := list("type_filter=ca")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, uint64(2), decodeList(t, rec).GetPagination().GetTotalItems())

	for _, query := range []string{"selector=env%3Dprod", "status_filter=great", "page=-1"} {
		assert.Equal(t, http.StatusBadRequest, list(query).Code, query)
	}

	f.Store.Err = errors.New("disk gone")
	assert.Equal(t, http.StatusInternalServerError, list("").Code)
}
