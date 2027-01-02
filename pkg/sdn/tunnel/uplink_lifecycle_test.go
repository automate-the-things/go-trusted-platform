package tunnel

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewUplinkManager_964(t *testing.T) {
	u := NewUplinkManager(testLogger())
	require.NotNil(t, u)
	assert.Empty(t, u.List())
	assert.False(t, u.Has("isp-a"))

	var nf *ErrUplinkNotFound
	require.ErrorAs(t, u.RemoveUplink(context.Background(), "isp-a"), &nf)
	assert.Equal(t, "isp-a", nf.Name)
}
