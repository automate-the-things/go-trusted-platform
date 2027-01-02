package provisioning

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestOrDefaultTimeout(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		want    time.Duration
	}{
		{name: "zero falls back to the default", timeout: 0, want: 30 * time.Second},
		{name: "explicit timeout is kept", timeout: 5 * time.Second, want: 5 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, orDefaultTimeout(tt.timeout))
		})
	}
}
