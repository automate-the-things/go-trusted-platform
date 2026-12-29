package v1

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// TestACMEConfig_DeviceAttestDefaultsOff checks that a configuration
// without the device-attest block admits no notSecure (soft-rooted DICE)
// device, from YAML and from JSON (row #1095).
func TestACMEConfig_DeviceAttestDefaultsOff(t *testing.T) {
	var fromYAML ACMEConfig
	require.NoError(t, yaml.Unmarshal([]byte("enabled: true\nchallenges: [http-01, device-attest-01]\n"), &fromYAML))
	assert.False(t, fromYAML.DeviceAttest.AllowNotSecure)

	var fromJSON ACMEConfig
	require.NoError(t, json.Unmarshal([]byte(`{"enabled":true,"challenges":["device-attest-01"]}`), &fromJSON))
	assert.False(t, fromJSON.DeviceAttest.AllowNotSecure)
}

func TestACMEConfig_DeviceAttestDecodes(t *testing.T) {
	var fromYAML ACMEConfig
	require.NoError(t, yaml.Unmarshal([]byte("challenges: [device-attest-01]\ndevice-attest:\n  allow-not-secure: true\n"), &fromYAML))
	assert.True(t, fromYAML.DeviceAttest.AllowNotSecure)

	var fromJSON ACMEConfig
	require.NoError(t, json.Unmarshal([]byte(`{"challenges":["device-attest-01"],"device_attest":{"allow_not_secure":true}}`), &fromJSON))
	assert.True(t, fromJSON.DeviceAttest.AllowNotSecure)
}

// TestACMEConfig_ValidateDeviceAttest checks that allow-not-secure is
// refused unless device-attest-01 is a configured challenge.
func TestACMEConfig_ValidateDeviceAttest(t *testing.T) {
	cases := []struct {
		name    string
		cfg     ACMEConfig
		wantErr bool
	}{
		{"off without challenge", ACMEConfig{Challenges: []string{"http-01"}}, false},
		{"off with challenge", ACMEConfig{Challenges: []string{"device-attest-01"}}, false},
		{"on with challenge", ACMEConfig{
			Challenges:   []string{"http-01", "device-attest-01"},
			DeviceAttest: ACMEDeviceAttestConfig{AllowNotSecure: true},
		}, false},
		{"on without challenge", ACMEConfig{
			Challenges:   []string{"http-01", "enroll-01"},
			DeviceAttest: ACMEDeviceAttestConfig{AllowNotSecure: true},
		}, true},
		{"on with no challenges", ACMEConfig{
			DeviceAttest: ACMEDeviceAttestConfig{AllowNotSecure: true},
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.ValidateDeviceAttest()
			if tc.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrAllowNotSecureWithoutDeviceAttest)
				return
			}
			assert.NoError(t, err)
		})
	}
}
