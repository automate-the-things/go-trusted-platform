package platformpolicy

import (
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

func TestName(t *testing.T) {
	if got := Name(true); got != xkmssdk.TPMPolicyPlatform {
		t.Errorf("Name(true) = %q, want %q", got, xkmssdk.TPMPolicyPlatform)
	}
	if got := Name(false); got != "" {
		t.Errorf("Name(false) = %q, want none", got)
	}
}

func TestEnabled(t *testing.T) {
	if Enabled(nil) {
		t.Error("nil attrs carry no policy")
	}
	if Enabled(&xkmssdk.KeyAttributes{}) {
		t.Error("attrs without a policy reported enabled")
	}
	if !Enabled(&xkmssdk.KeyAttributes{TPMPolicy: xkmssdk.TPMPolicyPlatform}) {
		t.Error("attrs with the platform policy reported disabled")
	}
	if Enabled(&xkmssdk.KeyAttributes{TPMPolicy: "custom"}) {
		t.Error("a named policy is not the platform policy")
	}
}
