// Package platformpolicy maps the platform-policy switch the platform's
// configuration carries (a bool, as in PlatformSRKConfig.PlatformPolicy) to
// the TPM policy reference go-xkms key attributes carry since go-xkms
// v0.49.1-alpha (KeyAttributes.TPMPolicy): the built-in platform policy, or
// none.
package platformpolicy

import xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

// Name returns the TPM policy reference for the switch: the built-in
// platform policy when enabled, none ("") otherwise.
func Name(enabled bool) string {
	if enabled {
		return xkmssdk.TPMPolicyPlatform
	}
	return ""
}

// Enabled reports whether attrs carry the built-in platform policy.
func Enabled(attrs *xkmssdk.KeyAttributes) bool {
	return attrs != nil && attrs.TPMPolicy == xkmssdk.TPMPolicyPlatform
}
