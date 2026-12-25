// Package edge is the gateway's edge onboarding service: devices the
// platform does not trust yet connect to it, prove their identity (TPM EK,
// quote and IDevID, carried as one evidence blob) against a challenge the
// control plane issues, and are admitted only on the control plane's
// passed verdict. The gateway appraises nothing itself, and every error,
// malformed message or verdict short of verified refuses the device.
//
// The exchange is newline-delimited JSON on one TCP connection:
//
//	device  -> {"device_id": <uint64>}
//	gateway -> {"challenge_id": "<id>", "nonce": "<base64>"}
//	device  -> {"evidence": "<base64>"}
//	gateway -> {"admitted": <bool>, "reason": "<text>"}
//
// An admitted device keeps the connection open: its admission lasts as long
// as the session. A refused device's connection is closed.
package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	// maxLineBytes bounds every message a device sends.
	maxLineBytes = 64 * 1024

	// defaultSessionTimeout bounds the exchange up to the verdict.
	defaultSessionTimeout = 30 * time.Second
)

// Challenge is a control-plane attestation challenge for one device.
type Challenge struct {
	ID    string
	Nonce []byte
}

// Verdict is the control plane's appraisal of a device's evidence.
type Verdict struct {
	// Verified is true only when every check the control plane ran passed.
	Verified bool
	// Message is the control plane's reason, passed to a refused device.
	Message string
}

// Verifier is the control plane's attestation verbs, reached over the SDK.
type Verifier interface {
	// Challenge issues a fresh challenge for the device.
	Challenge(ctx context.Context, deviceID uint64) (Challenge, error)
	// Attest submits the device's evidence against the challenge and
	// returns the control plane's verdict.
	Attest(ctx context.Context, deviceID uint64, challengeID string, evidence []byte) (Verdict, error)
}

// Config configures the service.
type Config struct {
	// Listen is the TCP address the onboarding listener binds.
	Listen string
	// MaxDevices bounds the sessions open at once.
	MaxDevices int
	// Verifier is the control plane's attestation verbs; required.
	Verifier Verifier
	// SessionTimeout bounds the exchange up to the verdict; 0 is 30 s.
	SessionTimeout time.Duration
	// Logger receives refusals; nil discards.
	Logger *slog.Logger
}

// HelloMessage is the device's first message.
type HelloMessage struct {
	DeviceID uint64 `json:"device_id"`
}

// ChallengeMessage is the gateway's challenge to the device.
type ChallengeMessage struct {
	ChallengeID string `json:"challenge_id"`
	Nonce       []byte `json:"nonce"`
}

// EvidenceMessage carries the device's evidence for the challenge.
type EvidenceMessage struct {
	Evidence []byte `json:"evidence"`
}

// Result is the gateway's admission decision.
type Result struct {
	Admitted bool   `json:"admitted"`
	Reason   string `json:"reason,omitempty"`
}

// Service is the edge onboarding listener.
type Service struct {
	config Config
	logger *slog.Logger

	mu       sync.Mutex
	listener net.Listener
	cancel   context.CancelFunc
	sessions map[net.Conn]struct{}
	admitted map[net.Conn]uint64
	wg       sync.WaitGroup
}

// New validates the configuration and builds a stopped service.
func New(cfg Config) (*Service, error) {
	if cfg.Verifier == nil {
		return nil, ErrNoVerifier
	}
	if cfg.Listen == "" || cfg.MaxDevices <= 0 {
		return nil, ErrInvalidConfig
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = defaultSessionTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Service{config: cfg, logger: logger}, nil
}

// Start binds the listener and serves sessions until Stop.
func (s *Service) Start(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return nil
	}
	listener, err := net.Listen("tcp", s.config.Listen)
	if err != nil {
		return &ErrListen{Address: s.config.Listen, Cause: err}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.listener = listener
	s.cancel = cancel
	s.sessions = make(map[net.Conn]struct{})
	s.admitted = make(map[net.Conn]uint64)
	s.wg.Add(1)
	go s.accept(ctx, listener)
	return nil
}

// Stop closes the listener and every session, and waits for them to end.
func (s *Service) Stop() error {
	s.mu.Lock()
	if s.listener == nil {
		s.mu.Unlock()
		return nil
	}
	err := s.listener.Close()
	s.listener = nil
	s.cancel()
	for conn := range s.sessions {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.mu.Lock()
	s.sessions = nil
	s.admitted = nil
	s.mu.Unlock()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Running reports whether the listener is bound.
func (s *Service) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listener != nil
}

// Addr is the bound listener address, nil when stopped.
func (s *Service) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Admitted lists the device IDs admitted on open sessions, ascending.
func (s *Service) Admitted() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.admitted))
	for _, id := range s.admitted {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func (s *Service) accept(ctx context.Context, listener net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go s.serve(ctx, conn)
	}
}

// open registers the session; false when max-devices sessions are open or
// the service is stopping.
func (s *Service) open(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil || s.listener == nil || len(s.sessions) >= s.config.MaxDevices {
		return false
	}
	s.sessions[conn] = struct{}{}
	return true
}

func (s *Service) close(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, conn)
	delete(s.admitted, conn)
}

// admit records the device on its session; false when the device is
// already admitted on another session.
func (s *Service) admit(conn net.Conn, deviceID uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, open := s.sessions[conn]; !open {
		return false
	}
	for _, id := range s.admitted {
		if id == deviceID {
			return false
		}
	}
	s.admitted[conn] = deviceID
	return true
}

func (s *Service) serve(ctx context.Context, conn net.Conn) {
	defer s.wg.Done()
	defer func() { _ = conn.Close() }()
	if !s.open(conn) {
		s.refuse(conn, 0, "max-devices sessions are open")
		return
	}
	defer s.close(conn)

	_ = conn.SetDeadline(time.Now().Add(s.config.SessionTimeout))
	reader := bufio.NewReaderSize(conn, maxLineBytes)
	ctx, cancel := context.WithTimeout(ctx, s.config.SessionTimeout)
	defer cancel()

	var hello HelloMessage
	if err := readMessage(reader, &hello); err != nil || hello.DeviceID == 0 {
		s.refuse(conn, 0, "malformed hello")
		return
	}
	challenge, err := s.config.Verifier.Challenge(ctx, hello.DeviceID)
	if err != nil || challenge.ID == "" || len(challenge.Nonce) == 0 {
		s.logger.Warn("edge: challenge failed", "device", hello.DeviceID, "error", err)
		s.refuse(conn, hello.DeviceID, "no attestation challenge")
		return
	}
	if err := writeMessage(conn, ChallengeMessage{ChallengeID: challenge.ID, Nonce: challenge.Nonce}); err != nil {
		return
	}

	var evidence EvidenceMessage
	if err := readMessage(reader, &evidence); err != nil || len(evidence.Evidence) == 0 {
		s.refuse(conn, hello.DeviceID, "malformed or empty evidence")
		return
	}
	verdict, err := s.config.Verifier.Attest(ctx, hello.DeviceID, challenge.ID, evidence.Evidence)
	if err != nil {
		s.logger.Warn("edge: attestation failed", "device", hello.DeviceID, "error", err)
		s.refuse(conn, hello.DeviceID, "attestation could not be verified")
		return
	}
	if !verdict.Verified {
		s.refuse(conn, hello.DeviceID, "attestation not verified: "+verdict.Message)
		return
	}
	if !s.admit(conn, hello.DeviceID) {
		s.refuse(conn, hello.DeviceID, "device already admitted on another session")
		return
	}
	if err := writeMessage(conn, Result{Admitted: true}); err != nil {
		return
	}

	// The admission lasts as long as the session; the device sends nothing
	// more, and whatever it sends is discarded.
	_ = conn.SetDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, reader)
}

func (s *Service) refuse(conn net.Conn, deviceID uint64, reason string) {
	s.logger.Info("edge: device refused", "device", deviceID, "reason", reason)
	_ = writeMessage(conn, Result{Admitted: false, Reason: reason})
}

// readMessage reads one bounded line and decodes exactly one JSON object
// with no unknown fields.
func readMessage(reader *bufio.Reader, into any) error {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data")
	}
	return nil
}

func writeMessage(conn net.Conn, message any) error {
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	_, err = conn.Write(append(data, '\n'))
	return err
}
