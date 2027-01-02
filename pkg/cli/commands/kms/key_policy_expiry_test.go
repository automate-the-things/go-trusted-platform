package kms

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestKeyPolicySet_RefusesAPartlyNumericDayCount checks that a number of days
// is read whole: a value that only starts with a number, or that no expiry can
// hold, is refused and sets no policy.
func TestKeyPolicySet_RefusesAPartlyNumericDayCount(t *testing.T) {
	f := startKMSServer964(t, newFakeKMSServer964())(cli.OutputFormatJSON)
	set := 0
	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) {
		return &fakeKMSClient{setKeyPolicyFn: func(context.Context, *kms.SetKeyPolicyRequest) error {
			set++
			return nil
		}}, nil
	}))

	for _, value := range []string{"1.5d", "2hd", "1h2d", "7 d", "7xd", "d", "106752d", "99999999999999999999d"} {
		t.Run(value, func(t *testing.T) {
			_, err := capture964(t, func() error {
				return runKeyPolicySet(f, "k1", keyPolicySetOptions{ExpiresIn: value})
			})
			var durErr ErrInvalidDuration
			require.ErrorAs(t, err, &durErr)
			assert.Equal(t, value, durErr.Value)
		})
	}
	assert.Zero(t, set, "no policy is set")

	longest, err := parseDuration("106751d")
	require.NoError(t, err)
	assert.Equal(t, 106751*24*time.Hour, longest)
}
