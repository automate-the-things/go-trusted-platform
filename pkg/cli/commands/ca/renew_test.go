package ca

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRenewCommand_HelpStatesWhatRenewalDoes checks that the help names the
// revocation of the old certificate and what --force leaves out, and promises
// no expiry check.
func TestRenewCommand_HelpStatesWhatRenewalDoes(t *testing.T) {
	cmd := newRenewCommand(testGetFlags())

	assert.Contains(t, cmd.Long, "The old certificate is revoked")
	assert.Contains(t, cmd.Long, "at any time before or after it expires")
	assert.Contains(t, cmd.Long, "With --force the new certificate has no SANs")
	assert.NotContains(t, cmd.Long, "NOT automatically revoked")
	assert.NotContains(t, cmd.Long, "close to expiration")

	force := cmd.Flag("force")
	require.NotNil(t, force)
	assert.Contains(t, force.Usage, "SANs")
	assert.NotContains(t, force.Usage, "near expiration")
}
