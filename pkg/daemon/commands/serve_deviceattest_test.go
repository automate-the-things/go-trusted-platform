package commands

import (
	"fmt"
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

// noDeviceAttestVerifier makes the test run as this build does: no SDK
// device-attest-01 verifier.
func noDeviceAttestVerifier(t *testing.T) {
	t.Helper()
	prev := newDeviceAttestVerifier
	newDeviceAttestVerifier = nil
	t.Cleanup(func() { newDeviceAttestVerifier = prev })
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

		got, err := buildChallengeMap([]string{"http-01", "dns-01", "enroll-01", "endorse-01"}, nil, v1.ACMEDeviceAttestConfig{})
		require.NoError(t, err)
		assert.Equal(t, []string{"dns-01", "endorse-01", "enroll-01", "http-01"}, challengeKeys(got))
		assert.Empty(t, *seen, "the verifier is not built when device-attest-01 is not listed")

		got, err = buildChallengeMap([]string{"http-01", "dns-01", "enroll-01", "endorse-01", "device-attest-01", "device-attest-01"}, nil, v1.ACMEDeviceAttestConfig{})
		require.NoError(t, err)
		assert.Equal(t, []string{"device-attest-01", "dns-01", "endorse-01", "enroll-01", "http-01"}, challengeKeys(got))
		require.NotNil(t, got["device-attest-01"])
		assert.Len(t, *seen, 1)
	})

	t.Run("without an SDK verifier it is refused, not silently dropped", func(t *testing.T) {
		noDeviceAttestVerifier(t)

		got, err := buildChallengeMap([]string{"device-attest-01", "http-01", "device-attest-01"}, nil, v1.ACMEDeviceAttestConfig{})
		require.ErrorIs(t, err, ErrChallengeVerifierUnavailable)
		assert.Contains(t, err.Error(), "device-attest-01")
		assert.Nil(t, got)
	})

	t.Run("without an SDK verifier the admission policy is refused", func(t *testing.T) {
		noDeviceAttestVerifier(t)

		got, err := buildChallengeMap([]string{"device-attest-01", "http-01"}, nil, v1.ACMEDeviceAttestConfig{AllowNotSecure: true})
		require.ErrorIs(t, err, ErrChallengeVerifierUnavailable)
		assert.Nil(t, got)
	})
}

// TestBuildChallengeMap_RefusesDeviceAttestWithoutAVerifier checks that a
// listed device-attest-01 this build cannot serve is refused whatever the
// admission policy, and wherever it stands in the list.
func TestBuildChallengeMap_RefusesDeviceAttestWithoutAVerifier(t *testing.T) {
	noDeviceAttestVerifier(t)
	for _, allow := range []bool{false, true} {
		for _, challenges := range [][]string{
			{"device-attest-01", "http-01"},
			{"http-01", "device-attest-01"},
		} {
			t.Run(fmt.Sprintf("allow-not-secure %t, %s first", allow, challenges[0]), func(t *testing.T) {
				got, err := buildChallengeMap(challenges, nil, v1.ACMEDeviceAttestConfig{AllowNotSecure: allow})
				require.ErrorIs(t, err, ErrChallengeVerifierUnavailable)
				assert.Contains(t, err.Error(), "device-attest-01")
				assert.Nil(t, got)
			})
		}
	}
}

func TestBuildChallengeMap_RefusesAnUnknownChallenge(t *testing.T) {
	got, err := buildChallengeMap([]string{"dns-01", "tls-alpn-01"}, nil, v1.ACMEDeviceAttestConfig{})
	require.ErrorIs(t, err, ErrChallengeVerifierUnavailable)
	assert.Contains(t, err.Error(), "tls-alpn-01")
	assert.Nil(t, got)
}

func TestBuildChallengeMap_DeviceAttestPolicy(t *testing.T) {
	for _, allow := range []bool{false, true} {
		seen := stubDeviceAttestVerifier(t)
		_, err := buildChallengeMap([]string{"device-attest-01"}, nil, v1.ACMEDeviceAttestConfig{AllowNotSecure: allow})
		require.NoError(t, err)
		require.Len(t, *seen, 1)
		assert.Equal(t, allow, (*seen)[0].AllowNotSecure)
	}

	refused := v1.ACMEConfig{
		Challenges:   []string{"http-01"},
		DeviceAttest: v1.ACMEDeviceAttestConfig{AllowNotSecure: true},
	}
	assert.ErrorIs(t, refused.ValidateDeviceAttest(), v1.ErrAllowNotSecureWithoutDeviceAttest)
}

// acmeWebService is a web service with ACME enabled and the given
// challenges and admission policy.
func acmeWebService(name string, allowNotSecure bool, challenges ...string) *v1.Config {
	return &v1.Config{
		Name: name,
		ACME: &v1.ACMEConfig{
			Enabled:      true,
			Challenges:   challenges,
			DeviceAttest: v1.ACMEDeviceAttestConfig{AllowNotSecure: allowNotSecure},
		},
	}
}

// TestACMEChallengeMaps_RefusesAnyInvalidWebService checks the start-up
// preflight: one web service with a refused ACME policy fails the whole
// preflight, wherever it sits, so start-up stops before any listener opens.
func TestACMEChallengeMaps_RefusesAnyInvalidWebService(t *testing.T) {
	noDeviceAttestVerifier(t)
	valid := acmeWebService("public", false, "http-01")

	cases := map[string]struct {
		bad  *v1.Config
		want error
	}{
		"allow-not-secure without device-attest-01": {
			bad:  acmeWebService("bench", true, "http-01"),
			want: v1.ErrAllowNotSecureWithoutDeviceAttest,
		},
		"allow-not-secure with no verifier in this build": {
			bad:  acmeWebService("bench", true, "device-attest-01"),
			want: ErrChallengeVerifierUnavailable,
		},
		"device-attest-01 with no verifier in this build": {
			bad:  acmeWebService("bench", false, "device-attest-01"),
			want: ErrChallengeVerifierUnavailable,
		},
		"an unknown challenge": {
			bad:  acmeWebService("bench", false, "tls-alpn-01"),
			want: ErrChallengeVerifierUnavailable,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for _, order := range [][]*v1.Config{{valid, tc.bad}, {tc.bad, valid}} {
				maps, err := acmeChallengeMaps(order, nil, nil)
				require.ErrorIs(t, err, tc.want)
				assert.Contains(t, err.Error(), "webservice bench")
				assert.Nil(t, maps)
			}
		})
	}
}

func TestACMEChallengeMaps_BuildsEachEnabledWebService(t *testing.T) {
	seen := stubDeviceAttestVerifier(t)
	disabled := acmeWebService("off", true, "tls-alpn-01")
	disabled.ACME.Enabled = false

	maps, err := acmeChallengeMaps([]*v1.Config{
		nil,
		{Name: "no-acme"},
		disabled,
		acmeWebService("", false, "http-01", "dns-01"),
		acmeWebService("bench", true, "device-attest-01"),
	}, nil, nil)
	require.NoError(t, err)
	assert.Len(t, maps, 2, "only web services with ACME enabled get a map")
	assert.Equal(t, []string{"dns-01", "http-01"}, challengeKeys(maps["default"]))
	assert.Equal(t, []string{"device-attest-01"}, challengeKeys(maps["bench"]))
	require.Len(t, *seen, 1)
	assert.True(t, (*seen)[0].AllowNotSecure)
}
