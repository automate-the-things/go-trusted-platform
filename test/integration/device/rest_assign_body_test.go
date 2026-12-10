//go:build integration

package device

import (
	"encoding/json"
	"testing"

	wsdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
)

// TestRESTAssignProfileBodyDecodes pins the REST assignment body to the
// handler's wire form: profile_id is a JSON number the server decodes into
// AssignProfileToDeviceRequest.ProfileID (uint64) (#3000).
func TestRESTAssignProfileBodyDecodes(t *testing.T) {
	body, err := restAssignProfileBody(AssignProfileToDeviceOptions{TenantID: "t1", ProfileID: "42", EKSerial: "ek-1"})
	if err != nil {
		t.Fatalf("restAssignProfileBody: %v", err)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got wsdevice.AssignProfileToDeviceRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("handler request decode of %s: %v", raw, err)
	}
	if got.ProfileID != 42 || got.EKSerial != "ek-1" {
		t.Fatalf("decoded %+v from %s, want profile 42 and ek-1", got, raw)
	}
}

// TestRESTAssignProfileBodyRejectsNonNumericID refuses a profile ID the
// handler could never decode instead of sending it.
func TestRESTAssignProfileBodyRejectsNonNumericID(t *testing.T) {
	if _, err := restAssignProfileBody(AssignProfileToDeviceOptions{ProfileID: "not-a-number"}); err == nil {
		t.Fatal("restAssignProfileBody accepted a non-numeric profile id")
	}
}
