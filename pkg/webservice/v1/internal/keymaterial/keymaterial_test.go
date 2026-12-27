package keymaterial

import (
	"encoding/json"
	"testing"

	"gopkg.in/yaml.v2"
)

type payload struct {
	Key []byte `json:"key" yaml:"key"`
}

// Wrap marks a payload without changing how it encodes.
func TestWrap_MarksAndEncodesAsBare(t *testing.T) {
	bare := &payload{Key: []byte("k")}
	wrapped := Wrap(bare)
	if !Carries(wrapped) {
		t.Fatal("Carries(Wrap(p)) = false")
	}
	if Carries(bare) || Carries(nil) {
		t.Fatal("Carries reports an unmarked payload as marked")
	}

	wantJSON, _ := json.Marshal(bare)
	gotJSON, err := json.Marshal(wrapped)
	if err != nil || string(gotJSON) != string(wantJSON) {
		t.Fatalf("json = %s, %v; want %s", gotJSON, err, wantJSON)
	}
	wantYAML, _ := yaml.Marshal(bare)
	gotYAML, err := yaml.Marshal(wrapped)
	if err != nil || string(gotYAML) != string(wantYAML) {
		t.Fatalf("yaml = %s, %v; want %s", gotYAML, err, wantYAML)
	}
}
