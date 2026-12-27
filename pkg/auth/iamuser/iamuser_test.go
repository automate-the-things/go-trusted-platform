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

package iamuser_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/iam"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser/iamusertest"
)

// The pinned embedded transport has no User/GetByEmail or User/FindByUsername:
// this is the gap Find closes, so the test pins it.
func TestEmbeddedTransportHasNoEmailOrUsernameLookup(t *testing.T) {
	t.Parallel()
	e := iamusertest.NewEmbedded(t)
	e.AddUser(t, "tenant-a", "alice@example.com", "alice", iam.LifecycleActive)
	ctx := context.Background()

	_, err := e.Client.User().GetByEmail(ctx, "tenant-a", "alice@example.com")
	assert.True(t, iamuser.Unimplemented(err), "GetByEmail on the embedded transport: %v", err)
	_, err = e.Client.User().FindByUsername(ctx, "tenant-a", "alice")
	assert.True(t, iamuser.Unimplemented(err), "FindByUsername on the embedded transport: %v", err)
}

func TestFindResolvesThroughTheEmbeddedTransport(t *testing.T) {
	t.Parallel()
	e := iamusertest.NewEmbedded(t)
	e.AddRole(t, "tenant-a", "admin")
	aliceID := e.AddUser(t, "tenant-a", "alice@example.com", "alice", iam.LifecycleActive, "admin")
	e.AddUser(t, "tenant-a", "bob@example.com", "bob", iam.LifecycleActive)
	e.AddUser(t, "tenant-b", "carol@example.com", "carol", iam.LifecycleActive)
	users := e.Client.User()
	ctx := context.Background()
	list := func(tenant string) iamuser.Lister {
		return func(ctx context.Context, req *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
			return users.List(ctx, tenant, req)
		}
	}
	byEmail := func(tenant, email string) (*sdkiam.User, error) {
		return iamuser.Find(ctx, func(ctx context.Context) (*sdkiam.User, error) {
			return users.GetByEmail(ctx, tenant, email)
		}, list(tenant), iamuser.ByEmail(email))
	}
	byUsername := func(tenant, username string) (*sdkiam.User, error) {
		return iamuser.Find(ctx, func(ctx context.Context) (*sdkiam.User, error) {
			return users.FindByUsername(ctx, tenant, username)
		}, list(tenant), iamuser.ByUsername(username))
	}

	t.Run("by email, in any case", func(t *testing.T) {
		user, err := byEmail("tenant-a", "Alice@Example.com")
		require.NoError(t, err)
		assert.Equal(t, aliceID, user.ID)
		assert.Equal(t, []string{"admin"}, user.Roles)
	})
	t.Run("by username", func(t *testing.T) {
		user, err := byUsername("tenant-a", "alice")
		require.NoError(t, err)
		assert.Equal(t, aliceID, user.ID)
	})
	t.Run("an email is not a username", func(t *testing.T) {
		_, err := byUsername("tenant-a", "alice@example.com")
		assert.True(t, sdkerrors.IsNotFound(err), "%v", err)
	})
	t.Run("another tenant's user is not found", func(t *testing.T) {
		_, err := byEmail("tenant-a", "carol@example.com")
		assert.True(t, sdkerrors.IsNotFound(err), "%v", err)
	})
	t.Run("a user IAM does not hold is not found", func(t *testing.T) {
		_, err := byEmail("tenant-a", "nobody@example.com")
		assert.True(t, sdkerrors.IsNotFound(err), "%v", err)
	})
}

func TestActiveRefusesEveryStateButActive(t *testing.T) {
	t.Parallel()
	e := iamusertest.NewEmbedded(t)
	states := map[iam.Lifecycle]bool{
		iam.LifecycleActive:    true,
		iam.LifecycleSuspended: false,
		iam.LifecycleLocked:    false,
		iam.LifecycleDisabled:  false,
	}
	for state, want := range states {
		id := e.AddUser(t, "tenant-a", string(state)+"@example.com", string(state), state)
		user, err := e.Client.User().Get(context.Background(), "tenant-a", id)
		require.NoError(t, err)
		assert.Equal(t, string(state), user.Lifecycle, "the embedded transport carries the lifecycle")
		assert.Equal(t, want, iamuser.Active(user), "lifecycle %s", state)
	}

	assert.False(t, iamuser.Active(nil))
	assert.False(t, iamuser.Active(&sdkiam.User{Lifecycle: "pending"}), "a created but not yet activated account is refused on every path")
	assert.Equal(t, "pending", iamuser.RefusedLifecycle(&sdkiam.User{Lifecycle: "pending"}))
	assert.False(t, iamuser.Active(&sdkiam.User{}), "an empty state is refused")
	assert.False(t, iamuser.Active(&sdkiam.User{Status: sdkiam.UserStatusUnspecified}), "an unspecified status is refused")
	assert.Equal(t, "unspecified", iamuser.RefusedLifecycle(&sdkiam.User{}))
	assert.False(t, iamuser.Active(&sdkiam.User{Lifecycle: "deleting"}))
	assert.False(t, iamuser.Active(&sdkiam.User{Lifecycle: "frozen"}), "a lifecycle the platform does not know is refused")
	assert.False(t, iamuser.Active(&sdkiam.User{Status: sdkiam.UserStatusSuspended}))
	assert.False(t, iamuser.Active(&sdkiam.User{Status: sdkiam.UserStatusActive}), "an active status with no lifecycle is an empty state and is refused")
	assert.Equal(t, "unspecified", iamuser.RefusedLifecycle(&sdkiam.User{Status: sdkiam.UserStatusActive}))
	assert.True(t, iamuser.Active(&sdkiam.User{Lifecycle: "active", Status: sdkiam.UserStatusSuspended}), "the lifecycle decides, not the coarser status")
}

func TestFindUsesTheTransportLookupWhenItHasOne(t *testing.T) {
	t.Parallel()
	want := &sdkiam.User{ID: "u1", Email: "a@example.com"}
	listed := false
	list := func(context.Context, *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
		listed = true
		return nil, nil
	}

	user, err := iamuser.Find(context.Background(), func(context.Context) (*sdkiam.User, error) { return want, nil }, list, iamuser.ByEmail("a@example.com"))
	require.NoError(t, err)
	assert.Same(t, want, user)

	refused := sdkerrors.NewUnavailable("iam", "down")
	_, err = iamuser.Find(context.Background(), func(context.Context) (*sdkiam.User, error) { return nil, refused }, list, iamuser.ByEmail("a@example.com"))
	assert.ErrorIs(t, err, refused, "a lookup IAM could not answer is not turned into a listing")
	assert.False(t, listed)
}

func TestFindListingFallback(t *testing.T) {
	t.Parallel()
	unimplemented := func(context.Context) (*sdkiam.User, error) {
		return nil, sdkerrors.NewUnimplemented("iam.user.GetByEmail", "no")
	}
	pages := func(pages map[string]*sdkiam.ListUsersResponse) iamuser.Lister {
		return func(_ context.Context, req *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
			return pages[req.PageToken], nil
		}
	}
	page := func(next string, emails ...string) *sdkiam.ListUsersResponse {
		resp := &sdkiam.ListUsersResponse{Pagination: sdkiam.PaginationInfo{NextPageToken: next}}
		for _, email := range emails {
			resp.Users = append(resp.Users, sdkiam.User{ID: email, Email: email})
		}
		return resp
	}

	t.Run("follows page tokens", func(t *testing.T) {
		user, err := iamuser.Find(context.Background(), unimplemented, pages(map[string]*sdkiam.ListUsersResponse{
			"":   page("p2", "a@example.com"),
			"p2": page("", "b@example.com"),
		}), iamuser.ByEmail("b@example.com"))
		require.NoError(t, err)
		assert.Equal(t, "b@example.com", user.ID)
	})
	t.Run("two matches fail closed", func(t *testing.T) {
		_, err := iamuser.Find(context.Background(), unimplemented, pages(map[string]*sdkiam.ListUsersResponse{
			"":   page("p2", "b@example.com"),
			"p2": page("", "B@example.com"),
		}), iamuser.ByEmail("b@example.com"))
		assert.ErrorIs(t, err, iamuser.ErrAmbiguous)
	})
	t.Run("a repeated page token ends the listing as truncated", func(t *testing.T) {
		_, err := iamuser.Find(context.Background(), unimplemented, pages(map[string]*sdkiam.ListUsersResponse{
			"":   page("p2", "a@example.com"),
			"p2": page("p2", "c@example.com"),
		}), iamuser.ByEmail("b@example.com"))
		assert.ErrorIs(t, err, iamuser.ErrTruncated)
	})
	t.Run("an unfinished listing is truncated even with a match seen", func(t *testing.T) {
		hasMore := page("", "b@example.com")
		hasMore.Pagination.HasMore = true
		short := page("", "b@example.com")
		short.Pagination.TotalCount = 2
		for name, listing := range map[string]map[string]*sdkiam.ListUsersResponse{
			"repeated token":        {"": page("p2", "b@example.com"), "p2": page("p2", "c@example.com")},
			"missing page":          {"": page("p2", "b@example.com")},
			"more users, no token":  {"": hasMore},
			"total above the users": {"": short},
		} {
			user, err := iamuser.Find(context.Background(), unimplemented, pages(listing), iamuser.ByEmail("b@example.com"))
			assert.ErrorIs(t, err, iamuser.ErrTruncated, name)
			assert.Nil(t, user, name)
		}

		calls := 0
		_, err := iamuser.Find(context.Background(), unimplemented, func(context.Context, *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
			calls++
			if calls == 1 {
				return page("p1", "b@example.com"), nil
			}
			return page(fmt.Sprintf("p%d", calls)), nil
		}, iamuser.ByEmail("b@example.com"))
		assert.ErrorIs(t, err, iamuser.ErrTruncated, "page limit")
	})
	t.Run("a total the pages add up to is a finished listing", func(t *testing.T) {
		first, last := page("p2", "a@example.com"), page("", "b@example.com")
		first.Pagination.TotalCount, first.Pagination.HasMore = 2, true
		last.Pagination.TotalCount = 2
		user, err := iamuser.Find(context.Background(), unimplemented, pages(map[string]*sdkiam.ListUsersResponse{
			"": first, "p2": last,
		}), iamuser.ByEmail("b@example.com"))
		require.NoError(t, err)
		assert.Equal(t, "b@example.com", user.ID)
	})
	t.Run("a lookup that answers without the user falls back to the listing", func(t *testing.T) {
		for name, answer := range map[string]*sdkiam.User{
			"an empty user": {},
			"no user":       nil,
			"another user":  {ID: "c", Email: "c@example.com"},
		} {
			lookup := func(context.Context) (*sdkiam.User, error) { return answer, nil }
			user, err := iamuser.Find(context.Background(), lookup, pages(map[string]*sdkiam.ListUsersResponse{
				"": page("", "a@example.com", "b@example.com"),
			}), iamuser.ByEmail("b@example.com"))
			require.NoError(t, err, name)
			assert.Equal(t, "b@example.com", user.ID, name)

			_, err = iamuser.Find(context.Background(), lookup, pages(map[string]*sdkiam.ListUsersResponse{
				"": page("", "a@example.com"),
			}), iamuser.ByEmail("b@example.com"))
			assert.True(t, sdkerrors.IsNotFound(err), "%s: %v", name, err)
		}
	})
	t.Run("a full page with no token is a truncated listing, not not-found", func(t *testing.T) {
		emails := make([]string, iamuser.ListPageSize)
		for i := range emails {
			emails[i] = fmt.Sprintf("u%03d@example.com", i)
		}
		_, err := iamuser.Find(context.Background(), unimplemented, pages(map[string]*sdkiam.ListUsersResponse{
			"": page("", emails...),
		}), iamuser.ByEmail("b@example.com"))
		assert.ErrorIs(t, err, iamuser.ErrTruncated)
		assert.False(t, sdkerrors.IsNotFound(err))

		user, err := iamuser.Find(context.Background(), unimplemented, pages(map[string]*sdkiam.ListUsersResponse{
			"": page("", emails...),
		}), iamuser.ByEmail("u042@example.com"))
		require.NoError(t, err, "a user on the full page is still found")
		assert.Equal(t, "u042@example.com", user.ID)
	})
	t.Run("the listing asks for the page size", func(t *testing.T) {
		var asked sdkiam.ListUsersRequest
		_, _ = iamuser.Find(context.Background(), unimplemented, func(_ context.Context, req *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
			asked = *req
			return page(""), nil
		}, iamuser.ByEmail("b@example.com"))
		assert.EqualValues(t, iamuser.ListPageSize, asked.PageSize)
	})
	t.Run("a listing error is returned", func(t *testing.T) {
		boom := errors.New("boom")
		_, err := iamuser.Find(context.Background(), unimplemented, func(context.Context, *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
			return nil, boom
		}, iamuser.ByEmail("b@example.com"))
		assert.ErrorIs(t, err, boom)
	})
	t.Run("an empty key matches no one", func(t *testing.T) {
		_, err := iamuser.Find(context.Background(), unimplemented, pages(map[string]*sdkiam.ListUsersResponse{
			"": {Users: []sdkiam.User{{ID: "x"}}},
		}), iamuser.ByUsername(""))
		assert.True(t, sdkerrors.IsNotFound(err), "%v", err)
	})
}

// TestFindOnTheEmbeddedTransportWithMoreThanAPageOfUsers seeds more users
// than the embedded User/List hands out in its one page: a user is either
// found or the lookup fails with ErrTruncated, never NotFound.
func TestFindOnTheEmbeddedTransportWithMoreThanAPageOfUsers(t *testing.T) {
	t.Parallel()
	e := iamusertest.NewEmbedded(t)
	const total = iamuser.ListPageSize + 30
	for i := 0; i < total; i++ {
		e.AddUser(t, "tenant-a", fmt.Sprintf("user%03d@example.com", i), fmt.Sprintf("user%03d", i), iam.LifecycleActive)
	}
	users := e.Client.User()
	list := func(ctx context.Context, req *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
		return users.List(ctx, "tenant-a", req)
	}
	ctx := context.Background()
	for i := 0; i < total; i++ {
		username := fmt.Sprintf("user%03d", i)
		user, err := iamuser.Find(ctx, func(ctx context.Context) (*sdkiam.User, error) {
			return users.FindByUsername(ctx, "tenant-a", username)
		}, list, iamuser.ByUsername(username))
		if err != nil {
			require.ErrorIs(t, err, iamuser.ErrTruncated, "user %s: %v", username, err)
			continue
		}
		assert.Equal(t, username, user.Username)
	}
	_, err := iamuser.Find(ctx, func(ctx context.Context) (*sdkiam.User, error) {
		return users.GetByEmail(ctx, "tenant-a", "nobody@example.com")
	}, list, iamuser.ByEmail("nobody@example.com"))
	assert.ErrorIs(t, err, iamuser.ErrTruncated, "a tenant over one page never answers not-found")
}
