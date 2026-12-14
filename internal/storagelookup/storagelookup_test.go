package storagelookup

import (
	"context"
	"errors"
	"testing"
)

func withImpl(t *testing.T, f Func) {
	t.Helper()
	mu.RLock()
	prev := impl
	mu.RUnlock()
	Register(f)
	t.Cleanup(func() { Register(prev) })
}

func TestLookup_Unregistered(t *testing.T) {
	withImpl(t, nil)
	if _, _, err := Lookup[string](context.Background(), nil, 1); !errors.Is(err, ErrUnregistered) {
		t.Fatalf("err = %v, want ErrUnregistered", err)
	}
}

func TestLookup_PassesMissAndError(t *testing.T) {
	failed := errors.New("shard not found")
	withImpl(t, func(_ context.Context, _ any, id uint64) (any, bool, error) {
		switch id {
		case 1:
			return "found", true, nil
		case 2:
			return nil, false, nil
		default:
			return nil, false, failed
		}
	})
	ctx := context.Background()
	if v, found, err := Lookup[string](ctx, nil, 1); err != nil || !found || v != "found" {
		t.Fatalf("hit = %q %v %v", v, found, err)
	}
	if _, found, err := Lookup[string](ctx, nil, 2); err != nil || found {
		t.Fatalf("miss = %v %v", found, err)
	}
	if _, found, err := Lookup[string](ctx, nil, 3); !errors.Is(err, failed) || found {
		t.Fatalf("failure = %v %v", found, err)
	}
}

func TestLookup_WrongTypeIsError(t *testing.T) {
	withImpl(t, func(context.Context, any, uint64) (any, bool, error) { return 7, true, nil })
	if _, found, err := Lookup[string](context.Background(), nil, 1); err == nil || found {
		t.Fatalf("wrong type = %v %v", found, err)
	}
}
