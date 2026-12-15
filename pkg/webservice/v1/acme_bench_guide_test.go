package v1

import (
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// benchGuide is the AVR bench guide whose platformd configuration the
// bench host applies (row #1095, issue #3106).
const benchGuide = "../../../docs/firmware/avr-attestation.md"

// benchGuideSection returns the text of the guide's "### <title>" section.
func benchGuideSection(t *testing.T, guide, title string) string {
	t.Helper()
	start := strings.Index(guide, "\n### "+title+"\n")
	require.GreaterOrEqual(t, start, 0, "section %q not found", title)
	rest := guide[start+len("\n### "+title+"\n"):]
	if end := strings.Index(rest, "\n#"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// TestAVRBenchGuide_ConfigBindsLoopback decodes the guide's bench
// configuration and checks that it keeps the soft-root admission policy on
// loopback: bind-host is a loopback address and the ACME directory URL names
// that address and the service's TLS port.
func TestAVRBenchGuide_ConfigBindsLoopback(t *testing.T) {
	raw, err := os.ReadFile(benchGuide)
	require.NoError(t, err)
	policy := benchGuideSection(t, string(raw), "Policy")

	start := strings.Index(policy, "```yaml\n")
	require.GreaterOrEqual(t, start, 0, "Policy section has no yaml block")
	block := policy[start+len("```yaml\n"):]
	end := strings.Index(block, "```")
	require.GreaterOrEqual(t, end, 0)

	var doc struct {
		Webservices []Config `yaml:"webservices"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(block[:end]), &doc))
	require.Len(t, doc.Webservices, 1)
	ws := doc.Webservices[0]

	ip := net.ParseIP(ws.BindHost)
	require.NotNil(t, ip, "bind-host %q is not an IP literal", ws.BindHost)
	assert.True(t, ip.IsLoopback(), "bind-host %q is not loopback", ws.BindHost)
	require.NotZero(t, ws.TLSPort)

	require.NotNil(t, ws.ACME)
	assert.True(t, ws.ACME.Enabled)
	assert.True(t, ws.ACME.DeviceAttest.AllowNotSecure)
	require.NoError(t, ws.ACME.ValidateDeviceAttest())
	dir, err := url.Parse(ws.ACME.DirectoryURL)
	require.NoError(t, err)
	assert.Equal(t, "https", dir.Scheme)
	assert.Equal(t, ws.BindHost, dir.Hostname())
	assert.Equal(t, strconv.Itoa(ws.TLSPort), dir.Port())
}

// TestAVRBenchGuide_AttestationOnlyAndOwners checks that the guide calls the
// bench run attestation only (it exercises neither enroll-01, the mTLS
// configuration fetch nor endorse-01) and that its Owner section assigns the
// driver, the CSR finalize and the registry to #1095, as docs/plans/1095.md
// does, not to the closed #698 and #774.
func TestAVRBenchGuide_AttestationOnlyAndOwners(t *testing.T) {
	raw, err := os.ReadFile(benchGuide)
	require.NoError(t, err)
	guide := string(raw)

	proves := benchGuideSection(t, guide, "What the run proves")
	assert.Contains(t, proves, "**attestation only**")
	for _, step := range []string{"enroll-01", "mTLS", "endorse-01"} {
		assert.Contains(t, proves, step)
	}

	owner := benchGuideSection(t, guide, "Owner")
	assert.Contains(t, owner, "**#1095**")
	for _, closed := range []string{"**#698**", "**#774**"} {
		assert.NotContains(t, owner, closed)
	}
	for _, section := range []string{"Order", "Status"} {
		body := benchGuideSection(t, guide, section)
		for _, closed := range []string{"#698", "#774"} {
			assert.NotContains(t, body, closed, "section %s", section)
		}
	}
}
