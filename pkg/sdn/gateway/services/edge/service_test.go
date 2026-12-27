package edge

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeVerifier stands in for the control plane's attestation verbs.
type fakeVerifier struct {
	mu        sync.Mutex
	verdict   Verdict
	attestErr error
	attests   int
	evidence  [][]byte
}

func (v *fakeVerifier) Challenge(_ context.Context, deviceID uint64) (Challenge, error) {
	return Challenge{ID: "ch-1", Nonce: []byte("nonce")}, nil
}

func (v *fakeVerifier) Attest(_ context.Context, _ uint64, challengeID string, evidence []byte) (Verdict, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.attests++
	v.evidence = append(v.evidence, evidence)
	if challengeID != "ch-1" {
		return Verdict{}, errors.New("unknown challenge")
	}
	return v.verdict, v.attestErr
}

func (v *fakeVerifier) attestCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.attests
}

func startService(t *testing.T, verifier Verifier, maxDevices int) *Service {
	t.Helper()
	svc, err := New(Config{Listen: "127.0.0.1:0", MaxDevices: maxDevices, Verifier: verifier, SessionTimeout: 5 * time.Second})
	require.NoError(t, err)
	require.NoError(t, svc.Start(context.Background()))
	t.Cleanup(func() { _ = svc.Stop() })
	return svc
}

type device struct {
	conn   net.Conn
	reader *bufio.Reader
}

func dial(t *testing.T, svc *Service) *device {
	t.Helper()
	conn, err := net.Dial("tcp", svc.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return &device{conn: conn, reader: bufio.NewReader(conn)}
}

func (d *device) send(t *testing.T, line string) {
	t.Helper()
	_, err := d.conn.Write([]byte(line + "\n"))
	require.NoError(t, err)
}

func (d *device) read(t *testing.T, into any) {
	t.Helper()
	line, err := d.reader.ReadBytes('\n')
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(line, into))
}

// onboard runs the exchange to the result with the given evidence line.
func (d *device) onboard(t *testing.T, evidenceLine string) Result {
	t.Helper()
	d.send(t, `{"device_id":7}`)
	var challenge ChallengeMessage
	d.read(t, &challenge)
	assert.Equal(t, "ch-1", challenge.ChallengeID)
	assert.Equal(t, []byte("nonce"), challenge.Nonce)
	d.send(t, evidenceLine)
	var result Result
	d.read(t, &result)
	return result
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, 5*time.Second, 10*time.Millisecond)
}

func TestNew_RefusesAMissingVerifierOrBadConfig(t *testing.T) {
	_, err := New(Config{Listen: "127.0.0.1:0", MaxDevices: 1})
	assert.ErrorIs(t, err, ErrNoVerifier)
	_, err = New(Config{Listen: "", MaxDevices: 1, Verifier: &fakeVerifier{}})
	assert.ErrorIs(t, err, ErrInvalidConfig)
	_, err = New(Config{Listen: "127.0.0.1:0", MaxDevices: 0, Verifier: &fakeVerifier{}})
	assert.ErrorIs(t, err, ErrInvalidConfig)
}

func TestService_AdmitsOnlyOnAPassedVerdict(t *testing.T) {
	verifier := &fakeVerifier{verdict: Verdict{Verified: true}}
	svc := startService(t, verifier, 4)
	d := dial(t, svc)

	result := d.onboard(t, `{"evidence":"ZXZpZGVuY2U="}`)
	assert.True(t, result.Admitted, result.Reason)
	assert.Equal(t, [][]byte{[]byte("evidence")}, verifier.evidence)
	eventually(t, func() bool { return len(svc.Admitted()) == 1 })
	assert.Equal(t, []uint64{7}, svc.Admitted())

	// The session ends when the device leaves; so does its admission.
	require.NoError(t, d.conn.Close())
	eventually(t, func() bool { return len(svc.Admitted()) == 0 })

	failed := &fakeVerifier{verdict: Verdict{Verified: false, Message: "pcr mismatch"}}
	svc2 := startService(t, failed, 4)
	d2 := dial(t, svc2)
	result = d2.onboard(t, `{"evidence":"ZXZpZGVuY2U="}`)
	assert.False(t, result.Admitted)
	assert.Contains(t, result.Reason, "pcr mismatch")
	assert.Empty(t, svc2.Admitted())
}

func TestService_VerifierErrorRefusesTheDevice(t *testing.T) {
	// A verifier error refuses even a verdict that says verified.
	verifier := &fakeVerifier{verdict: Verdict{Verified: true}, attestErr: errors.New("control plane unreachable")}
	svc := startService(t, verifier, 4)
	d := dial(t, svc)

	result := d.onboard(t, `{"evidence":"ZXZpZGVuY2U="}`)
	assert.False(t, result.Admitted)
	assert.Empty(t, svc.Admitted())
	// The session is closed after a refusal.
	_, err := d.reader.ReadByte()
	assert.Error(t, err)
}

func TestService_EmptyOrMalformedEvidenceNeverReachesAdmission(t *testing.T) {
	verifier := &fakeVerifier{verdict: Verdict{Verified: true}}
	svc := startService(t, verifier, 8)

	for _, line := range []string{
		`{"evidence":""}`,
		`{}`,
		`{"evidence":"not base64!"}`,
		`{"evidence":"ZXZpZGVuY2U=","extra":1}`,
		`not json`,
	} {
		d := dial(t, svc)
		result := d.onboard(t, line)
		assert.False(t, result.Admitted, line)
	}

	// A malformed hello or an oversized line is refused before a challenge.
	for _, line := range []string{`{"device_id":0}`, `{"device_id":"x"}`} {
		d := dial(t, svc)
		d.send(t, line)
		var result Result
		d.read(t, &result)
		assert.False(t, result.Admitted)
	}
	// The gateway stops reading an oversized line; the device sees a
	// refusal or a reset, never a challenge.
	d := dial(t, svc)
	_, _ = d.conn.Write([]byte(strings.Repeat("a", maxLineBytes+10) + "\n"))
	if line, err := d.reader.ReadBytes('\n'); err == nil {
		var result Result
		require.NoError(t, json.Unmarshal(line, &result))
		assert.False(t, result.Admitted)
	}
	assert.Zero(t, verifier.attestCount())
	assert.Empty(t, svc.Admitted())
}

func TestService_MaxDevicesBound(t *testing.T) {
	verifier := &fakeVerifier{verdict: Verdict{Verified: true}}
	svc := startService(t, verifier, 1)

	first := dial(t, svc)
	assert.True(t, first.onboard(t, `{"evidence":"ZXZpZGVuY2U="}`).Admitted)

	// The second session is refused before it is read.
	second := dial(t, svc)
	var result Result
	second.read(t, &result)
	assert.False(t, result.Admitted)
	assert.Contains(t, result.Reason, "max-devices")
	assert.Equal(t, 1, verifier.attestCount())

	// When the first leaves, a seat opens.
	require.NoError(t, first.conn.Close())
	eventually(t, func() bool { return len(svc.Admitted()) == 0 })
	third := dial(t, svc)
	assert.True(t, third.onboard(t, `{"evidence":"ZXZpZGVuY2U="}`).Admitted)
}

func TestService_StopEndsSessionsAndRunning(t *testing.T) {
	verifier := &fakeVerifier{verdict: Verdict{Verified: true}}
	svc := startService(t, verifier, 2)
	assert.True(t, svc.Running())
	d := dial(t, svc)
	assert.True(t, d.onboard(t, `{"evidence":"ZXZpZGVuY2U="}`).Admitted)

	require.NoError(t, svc.Stop())
	assert.False(t, svc.Running())
	assert.Empty(t, svc.Admitted())
	_, err := d.reader.ReadByte()
	assert.Error(t, err)
}
