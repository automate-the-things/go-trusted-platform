package grpc

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/certlist/certlisttest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestListCertificates_ThreePages(t *testing.T) {
	f := certlisttest.New(t)
	svc := NewCAGRPCService(createTestLogger(), &configurableMockCA{
		trustedRoot: f.Root, trustedInter: f.Intermediate, certStore: f.Store,
	}, nil)
	f.CheckPages(t, func(page, pageSize uint32) *platformv1.ListCertificatesResponse {
		resp, err := svc.ListCertificates(context.Background(), &platformv1.ListCertificatesRequest{
			Pagination: &platformv1.PaginationRequest{Page: page, PageSize: pageSize},
		})
		require.NoError(t, err)
		return resp
	})
}

func TestListCertificates_Refusals(t *testing.T) {
	ctx := context.Background()

	svc := NewCAGRPCService(createTestLogger(), &configurableMockCA{
		certStore: &certlisttest.Store{Err: errors.New("disk gone")},
	}, nil)
	_, err := svc.ListCertificates(ctx, &platformv1.ListCertificatesRequest{})
	assertGRPCError(t, err, codes.Internal)
	require.ErrorContains(t, err, "disk gone")

	_, err = svc.ListCertificates(ctx, &platformv1.ListCertificatesRequest{
		Selector: &platformv1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
	})
	assertGRPCError(t, err, codes.InvalidArgument)

	svc = NewCAGRPCService(createTestLogger(), &configurableMockCA{}, nil)
	_, err = svc.ListCertificates(ctx, &platformv1.ListCertificatesRequest{})
	assertGRPCError(t, err, codes.FailedPrecondition)
}
