package commands

import (
	"net"
	"sort"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubDeviceAttestVerifier swaps newDeviceAttestVerifier for the test and
// records every policy handed to it.
func stubDeviceAttestVerifier(t *testing.T) *[]v1.ACMEDeviceAttestConfig {
	t.Helper()
	var seen []v1.ACMEDeviceAttestConfig
	prev := newDeviceAttestVerifier
	newDeviceAttestVerifier = func(policy v1.ACMEDeviceAttestConfig) quicbaassdk.ACMEChallengeVerifierFunc {
		seen = append(seen, policy)
		return func(*net.Resolver, quicbaassdk.ACMECertificateAuthority, string, string, string, string) error {
			return nil
		}
	}
	t.Cleanup(func() { newDeviceAttestVerifier = prev })
	return &seen
}

func challengeKeys(m map[string]quicbaassdk.ACMEChallengeVerifierFunc) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestBuildChallengeMap_DeviceAttest(t *testing.T) {
	t.Run("registered only when configured", func(t *testing.T) {
		seen := stubDeviceAttestVerifier(t)

		got := buildChallengeMap([]string{"http-01", "dns-01", "enroll-01", "endorse-01"}, nil, v1.ACMEDeviceAttestConfig{})
		assert.Equal(t, []string{"dns-01", "endorse-01", "enroll-01", "http-01"}, challengeKeys(got))
		assert.Empty(t, *seen, "the verifier is not built when device-attest-01 is not listed")

		got = buildChallengeMap([]string{"http-01", "dns-01", "enroll-01", "endorse-01", "device-attest-01"}, nil, v1.ACMEDeviceAttestConfig{})
		assert.Equal(t, []string{"device-attest-01", "dns-01", "endorse-01", "enroll-01", "http-01"}, challengeKeys(got))
		require.NotNil(t, got["device-attest-01"])
		assert.Len(t, *seen, 1)
	})

	t.Run("not registered without an SDK verifier", func(t *testing.T) {
		prev := newDeviceAttestVerifier
		newDeviceAttestVerifier = nil
		t.Cleanup(func() { newDeviceAttestVerifier = prev })

		got := buildChallengeMap([]string{"device-attest-01", "http-01"}, nil, v1.ACMEDeviceAttestConfig{AllowNotSecure: true})
		assert.Equal(t, []string{"http-01"}, challengeKeys(got))
	})
}

func TestBuildChallengeMap_DeviceAttestPolicy(t *testing.T) {
	for _, allow := range []bool{false, true} {
		seen := stubDeviceAttestVerifier(t)
		buildChallengeMap([]string{"device-attest-01"}, nil, v1.ACMEDeviceAttestConfig{AllowNotSecure: allow})
		require.Len(t, *seen, 1)
		assert.Equal(t, allow, (*seen)[0].AllowNotSecure)
	}

	refused := v1.ACMEConfig{
		Challenges:   []string{"http-01"},
		DeviceAttest: v1.ACMEDeviceAttestConfig{AllowNotSecure: true},
	}
	assert.ErrorIs(t, refused.ValidateDeviceAttest(), v1.ErrAllowNotSecureWithoutDeviceAttest)
}
