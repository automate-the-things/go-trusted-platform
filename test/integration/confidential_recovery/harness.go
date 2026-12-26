// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build integration

package confidential_recovery

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	ceremonysvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/ceremony"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// Environment variables that name the binaries under test. Unset, the harness
// takes the ones run-integration-tests.sh builds.
const (
	EnvPlatformdBinary   = "PLATFORM_CONFIDENTIAL_RECOVERY_BIN"
	EnvPlatformctlBinary = "PLATFORM_CONFIDENTIAL_RECOVERY_CTL"
)

const (
	// gateAddr is the loopback address of the init gate. The daemon gives no
	// way to override it.
	gateAddr = "127.0.0.1:9446"

	// quorumThreshold of quorumShares officers open the barrier.
	quorumThreshold = 2
	quorumShares    = 3

	nodePin = "123456"

	gateReadyTimeout = 90 * time.Second
	servingTimeout   = 180 * time.Second
	stopTimeout      = 60 * time.Second
	swtpmTimeout     = 15 * time.Second
	pollInterval     = 200 * time.Millisecond
	requestTimeout   = 60 * time.Second
	logTailBytes     = 8 << 10
)

// ErrWaitTimeout is returned when a condition did not hold before its deadline.
type ErrWaitTimeout struct {
	What string
	Last error
}

func (e *ErrWaitTimeout) Error() string {
	return fmt.Sprintf("confidential_recovery: timed out waiting for %s: %v", e.What, e.Last)
}

func (e *ErrWaitTimeout) Unwrap() error { return e.Last }

// ErrProcessExited is returned when a process ended while the harness waited
// for it to serve.
type ErrProcessExited struct {
	Name  string
	Cause error
}

func (e *ErrProcessExited) Error() string {
	return fmt.Sprintf("confidential_recovery: %s exited: %v", e.Name, e.Cause)
}

func (e *ErrProcessExited) Unwrap() error { return e.Cause }

// ErrGateState is returned when the gate reports another state than the wanted
// one.
type ErrGateState struct {
	Want rest.PlatformState
	Got  rest.PlatformState
}

func (e *ErrGateState) Error() string {
	return fmt.Sprintf("confidential_recovery: gate state is %q, want %q", e.Got, e.Want)
}

// ErrGateStatus is returned when the gate answers a request with another
// status than 200.
type ErrGateStatus struct {
	Path   string
	Status int
	Body   string
}

func (e *ErrGateStatus) Error() string {
	return fmt.Sprintf("confidential_recovery: %s answered HTTP %d: %s", e.Path, e.Status, e.Body)
}

// ErrCommand is returned when a command line tool failed.
type ErrCommand struct {
	Command string
	Output  string
	Cause   error
}

func (e *ErrCommand) Error() string {
	return fmt.Sprintf("confidential_recovery: %s: %v: %s", e.Command, e.Cause, e.Output)
}

func (e *ErrCommand) Unwrap() error { return e.Cause }

// ErrListenerBound is returned when an address accepts connections that must
// not.
type ErrListenerBound struct {
	Addr string
}

func (e *ErrListenerBound) Error() string {
	return fmt.Sprintf("confidential_recovery: %s accepts connections", e.Addr)
}

// process is a child process whose exit is observed as soon as it happens.
type process struct {
	name string
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

// startProcess runs name with args and appends its output to logPath.
func startProcess(name, logPath string, args ...string) (*process, error) {
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(err, logFile.Close())
	}
	p := &process{name: name, cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = errors.Join(cmd.Wait(), logFile.Close())
		close(p.done)
	}()
	return p, nil
}

// exited returns an error when the process has ended.
func (p *process) exited() error {
	select {
	case <-p.done:
		return &ErrProcessExited{Name: p.name, Cause: p.err}
	default:
		return nil
	}
}

// stop ends the process with SIGTERM, and with SIGKILL when it has not ended
// after stopTimeout.
func (p *process) stop() error {
	if p.exited() != nil {
		return nil
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(stopTimeout):
	}
	if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	<-p.done
	return nil
}

// officer is one member of the quorum: the key and the request the node
// certifies at init, and the share the officer claims.
type officer struct {
	name  string
	key   *ecdsa.PrivateKey
	csr   string
	ctl   string
	share string
}

// officerTenant is the tenant an officer's certificate names in its
// organizational unit. The node refuses a client certificate without one, and
// the officers of the platform barrier act for the system tenant.
const officerTenant = "system"

// newOfficer generates the officer's P-256 key and certificate request.
func newOfficer(name string) (*officer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name, OrganizationalUnit: []string{officerTenant}},
	}, key)
	if err != nil {
		return nil, err
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	return &officer{name: name, key: key, csr: string(csr)}, nil
}

// sign returns the base64 of the officer's signature over the bytes of a hex
// encoded nonce.
func (o *officer) sign(nonce string) (string, error) {
	raw, err := hex.DecodeString(nonce)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	sig, err := ecdsa.SignASN1(rand.Reader, o.key, digest[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// Node is one platformd with its data directory and its software TPM. The
// directory outlives Stop, so Start boots the same node again.
type Node struct {
	dir      string
	binary   string
	ctl      string
	config   string
	ctlFile  string
	restPort int
	grpcPort int
	quicPort int
	mcpPort  int
	officers []*officer
	daemon   *process
}

// NewNode prepares a node in a new directory and starts its software TPM. The
// test's cleanup stops both processes, and prints the end of the platformd log
// when the test failed.
func NewNode(t *testing.T) *Node {
	t.Helper()

	n := &Node{
		dir:    t.TempDir(),
		binary: envOr(EnvPlatformdBinary, "/tmp/platformd"),
		ctl:    envOr(EnvPlatformctlBinary, "/tmp/platformctl"),
	}
	for _, port := range []*int{&n.restPort, &n.grpcPort, &n.quicPort, &n.mcpPort} {
		free, err := freePort()
		if err != nil {
			t.Fatalf("reserve a port: %v", err)
		}
		*port = free
	}
	for i := range quorumShares {
		o, err := newOfficer("officer-" + strconv.Itoa(i+1))
		if err != nil {
			t.Fatalf("create officer %d: %v", i+1, err)
		}
		n.officers = append(n.officers, o)
	}
	n.config = filepath.Join(n.dir, "platform.yaml")
	if err := os.WriteFile(n.config, []byte(n.renderConfig()), 0o600); err != nil {
		t.Fatalf("write the node configuration: %v", err)
	}

	t.Cleanup(func() {
		if err := n.Stop(); err != nil {
			t.Errorf("stop platformd: %v", err)
		}
		if t.Failed() {
			t.Logf("end of the platformd log:\n%s", tail(n.logPath(), logTailBytes))
		}
	})
	n.startTPM(t)
	return n
}

// startTPM provisions a software TPM for this node and serves it on the
// node's own socket. The shared one of run-integration-tests.sh holds the
// state of another daemon.
func (n *Node) startTPM(t *testing.T) {
	t.Helper()

	state := n.tpmDir()
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatalf("create the TPM state directory: %v", err)
	}
	setup := exec.Command("swtpm_setup", "--tpm2", "--tpmstate", state,
		"--createek", "--overwrite", "--pcr-banks", "sha256")
	if out, err := setup.CombinedOutput(); err != nil {
		t.Fatalf("provision the software TPM: %v\n%s", err, out)
	}
	socket := n.tpmSocket()
	tpm, err := startProcess("swtpm", filepath.Join(n.dir, "swtpm.log"),
		"socket", "--tpm2", "--tpmstate", "dir="+state,
		"--server", "type=unixio,path="+socket,
		"--ctrl", "type=unixio,path="+socket+".ctrl",
		"--flags", "startup-clear,not-need-init")
	if err != nil {
		t.Fatalf("start the software TPM: %v", err)
	}
	t.Cleanup(func() {
		if err := tpm.stop(); err != nil {
			t.Errorf("stop the software TPM: %v", err)
		}
	})
	err = poll(t.Context(), swtpmTimeout, "the software TPM socket", tpm, func(context.Context) error {
		_, err := os.Stat(socket)
		return err
	})
	if err != nil {
		t.Fatalf("software TPM: %v", err)
	}
}

func (n *Node) tpmDir() string    { return filepath.Join(n.dir, "swtpm") }
func (n *Node) tpmSocket() string { return filepath.Join(n.tpmDir(), "tpm.sock") }
func (n *Node) dataDir() string   { return filepath.Join(n.dir, "data") }
func (n *Node) socket() string    { return filepath.Join(n.dir, "platformd.sock") }
func (n *Node) logPath() string   { return filepath.Join(n.dir, "platformd.log") }

func (n *Node) grpcAddr() string { return loopback(n.grpcPort) }

// Start boots platformd on the node's data directory and returns when the gate
// reports the wanted state.
func (n *Node) Start(ctx context.Context, want rest.PlatformState) error {
	if err := refused(ctx, gateAddr); err != nil {
		return err
	}
	daemon, err := startProcess(n.binary, n.logPath(),
		"serve",
		"--config", n.config,
		"--platform-dir", n.dataDir(),
		"--log-dir", filepath.Join(n.dataDir(), "log"),
		"--ca-dir", filepath.Join(n.dataDir(), "ca"),
		"--socket-path", n.socket(),
		"--rest-port", strconv.Itoa(n.restPort),
		"--grpc-port", strconv.Itoa(n.grpcPort),
		"--quic-port", strconv.Itoa(n.quicPort),
		"--mcp-port", strconv.Itoa(n.mcpPort),
		"--raw-so-pin", nodePin,
		"--raw-pin", nodePin,
		"--enable-mtls",
		"--debug",
	)
	if err != nil {
		return err
	}
	n.daemon = daemon
	return poll(ctx, gateReadyTimeout, "the init gate", daemon, func(ctx context.Context) error {
		return n.expectState(ctx, want)
	})
}

// Stop ends platformd and leaves its data directory in place.
func (n *Node) Stop() error {
	if n.daemon == nil {
		return nil
	}
	err := n.daemon.stop()
	n.daemon = nil
	return err
}

// State returns what the gate reports.
func (n *Node) State(ctx context.Context) (*rest.BarrierHealthResponse, error) {
	var out rest.BarrierHealthResponse
	if err := gateCall(ctx, http.MethodGet, "/healthz", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (n *Node) expectState(ctx context.Context, want rest.PlatformState) error {
	got, err := n.State(ctx)
	if err != nil {
		return err
	}
	if got.State != want {
		return &ErrGateState{Want: want, Got: got.State}
	}
	return nil
}

// InitQuorum initialises the barrier under the Shamir quorum.
func (n *Node) InitQuorum(ctx context.Context) error {
	req := &rest.BarrierInitRequest{
		SOPIN:     nodePin,
		UserPIN:   nodePin,
		Threshold: quorumThreshold,
		Shares:    quorumShares,
		Hostname:  "localhost",
		SANs:      []string{"localhost", "127.0.0.1"},
	}
	for _, o := range n.officers {
		req.Officers = append(req.Officers, rest.BarrierInitOfficer{Username: o.name, CSRPEM: o.csr})
	}
	return gateCall(ctx, http.MethodPost, "/init", req, &rest.BarrierInitResponse{})
}

// Unseal hands one share to the gate.
func (n *Node) Unseal(ctx context.Context, share string) (*rest.BarrierUnsealResponse, error) {
	var out rest.BarrierUnsealResponse
	if err := gateCall(ctx, http.MethodPost, "/unseal", &rest.BarrierUnsealRequest{Share: share}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WaitServing returns when the gate is gone and the node answers a tenant
// secrets request, and points platformctl at the node.
func (n *Node) WaitServing(t *testing.T) error {
	t.Helper()

	tlsDir := filepath.Join(n.dataDir(), "tls")
	bundle := filepath.Join(tlsDir, "client-bundle.pem")
	err := poll(t.Context(), servingTimeout, "the production listeners", n.daemon, func(ctx context.Context) error {
		if err := refused(ctx, gateAddr); err != nil {
			return err
		}
		if err := accepted(ctx, n.grpcAddr()); err != nil {
			return err
		}
		_, err := os.Stat(bundle)
		return err
	})
	if err != nil {
		return err
	}

	t.Setenv(helpers.EnvCACert, filepath.Join(tlsDir, "ca-bundle.crt"))
	t.Setenv(helpers.EnvClientCert, bundle)
	t.Setenv(helpers.EnvClientKey, bundle)
	n.ctlFile, err = helpers.WriteLocalCLIConfig(n.dir, n.socket(), n.grpcAddr())
	return err
}

// ClaimShares has every officer claim the certificate and then the share.
func (n *Node) ClaimShares(ctx context.Context) error {
	for _, o := range n.officers {
		var cert ceremonysvc.ClaimCertBeginResponse
		if err := n.officerCall(ctx, o, &cert, "claim-cert", "begin", "--authenticator-type", "software"); err != nil {
			return err
		}
		signature, err := o.sign(cert.Nonce)
		if err != nil {
			return err
		}
		var issued ceremonysvc.ClaimCertCompleteResponse
		err = n.officerCall(ctx, o, &issued,
			"claim-cert", "complete", "--nonce", cert.Nonce, "--signature", signature)
		if err != nil {
			return err
		}
		if err := n.writeOfficerConfig(o, issued.Certificate); err != nil {
			return err
		}

		var begin ceremonysvc.ClaimShareBeginResponse
		if err := n.officerCall(ctx, o, &begin, "claim-share", "begin"); err != nil {
			return err
		}
		if signature, err = o.sign(begin.Nonce); err != nil {
			return err
		}
		var claimed ceremonysvc.ClaimShareCompleteResponse
		err = n.officerCall(ctx, o, &claimed,
			"claim-share", "complete", "--nonce", begin.Nonce, "--signature", signature)
		if err != nil {
			return err
		}
		if o.share, err = shareValue(claimed.Share); err != nil {
			return err
		}
	}
	return nil
}

// shareValue returns the part of a claimed share that the gate takes. The
// ceremony releases the share as a JSON envelope, and the gate accepts only the
// base64 value inside it.
func shareValue(envelope string) (string, error) {
	var share struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal([]byte(envelope), &share); err != nil {
		return "", fmt.Errorf("confidential_recovery: claimed share: %w", err)
	}
	return share.Value, nil
}

// writeOfficerConfig writes the officer's certificate and key and a platformctl
// context that dials the node with them. The node releases a share only to the
// connection whose client certificate is the officer's own.
func (n *Node) writeOfficerConfig(o *officer, certificate string) error {
	der, err := x509.MarshalECPrivateKey(o.key)
	if err != nil {
		return err
	}
	bundle := filepath.Join(n.dir, o.name+".pem")
	key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(bundle, append([]byte(certificate+"\n"), key...), 0o600); err != nil {
		return err
	}
	o.ctl = filepath.Join(n.dir, o.name+".yaml")
	return os.WriteFile(o.ctl, []byte(fmt.Sprintf(officerConfig,
		n.grpcAddr(), filepath.Join(n.dataDir(), "tls", "ca-bundle.crt"), bundle)), 0o600)
}

func (n *Node) officerCall(ctx context.Context, o *officer, out any, args ...string) error {
	config := n.ctlFile
	if o.ctl != "" {
		config = o.ctl
	}
	args = append([]string{"ceremony"}, args...)
	raw, err := n.platformctl(ctx, config, append(args, "--username", o.name)...)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// Secrets returns the tenant secrets verbs of platformctl against this node.
func (n *Node) Secrets() helpers.SecretsCLI {
	return helpers.SecretsCLI{Run: func(ctx context.Context, args ...string) ([]byte, error) {
		return n.platformctl(ctx, n.ctlFile, args...)
	}}
}

// platformctl runs the CLI against the node and returns its standard output.
func (n *Node) platformctl(ctx context.Context, config string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, n.ctl, append([]string{"--config", config, "--output", "json"}, args...)...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, &ErrCommand{
			Command: "platformctl " + strings.Join(args[:min(3, len(args))], " "),
			Output:  strings.TrimSpace(stderr.String()),
			Cause:   err,
		}
	}
	return stdout.Bytes(), nil
}

// ProductionRefused returns an error when a remote transport of the node
// accepts connections.
func (n *Node) ProductionRefused(ctx context.Context) error {
	return errors.Join(
		refused(ctx, loopback(n.restPort)),
		refused(ctx, n.grpcAddr()),
		refused(ctx, loopback(n.mcpPort)),
	)
}

// gateCall sends one JSON request to the gate and decodes the answer into out.
func gateCall(ctx context.Context, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	var body io.Reader
	if in != nil {
		payload, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+gateAddr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	raw, readErr := io.ReadAll(resp.Body)
	if err := errors.Join(readErr, resp.Body.Close()); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &ErrGateStatus{Path: path, Status: resp.StatusCode, Body: string(raw)}
	}
	return json.Unmarshal(raw, out)
}

// poll calls check until it returns nil, the process ends or timeout passes.
func poll(ctx context.Context, timeout time.Duration, what string, p *process, check func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	var last error
	for {
		err := check(ctx)
		if err == nil {
			return nil
		}
		// A check cut off by the deadline says nothing about the node: keep
		// the reason the check before it gave.
		if last == nil || ctx.Err() == nil {
			last = err
		}
		if err := p.exited(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return &ErrWaitTimeout{What: what, Last: last}
		case <-ticker.C:
		}
	}
}

// accepted returns nil when addr accepts a TCP connection.
func accepted(ctx context.Context, addr string) error {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// refused returns nil only when a TCP connection to addr is refused.
func refused(ctx context.Context, addr string) error {
	err := accepted(ctx, addr)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return nil
	}
	if err != nil {
		return err
	}
	return &ErrListenerBound{Addr: addr}
}

// freePort returns a TCP port no process listens on.
func freePort() (int, error) {
	listener, err := net.Listen("tcp", loopback(0))
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	return port, listener.Close()
}

func loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// tail returns the last size bytes of the file at path.
func tail(path string, size int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err.Error()
	}
	return string(raw[max(0, len(raw)-size):])
}

// renderConfig returns the node's configuration: a barrier under the quorum,
// an embedded quicbaas node and software CA keys, all inside the node's
// directory.
func (n *Node) renderConfig() string {
	return fmt.Sprintf(nodeConfig,
		n.dataDir(), quorumThreshold, quorumShares, n.tpmSocket())
}

// officerConfig is the platformctl context of a share officer: the node address,
// its CA bundle and the officer's certificate and key.
const officerConfig = `current_context: officer
contexts:
  - name: officer
    type: remote
    remote:
      server: %[1]s
      protocol: grpc
      ca_cert: %[2]s
      client_cert: %[3]s
      client_key: %[3]s
      server_name: localhost
`

const nodeConfig = `debug: true
platform-dir: %[1]s
config-dir: %[1]s/etc
log-dir: %[1]s/log
ca-dir: %[1]s/ca
domain: localhost

barrier:
  seal_strategy: shamir
  shamir_threshold: %[2]d
  shamir_shares: %[3]d

quicbaas:
  data-dir: %[1]s/quicbaas
  node-id: 1
  spiffe-trust-domain: example.internal
  cache-size: 67108864
  log-level: warn
  consistency-level: linearizable

certificate-authority:
  selected-ca: 1
  auto-import-issuing-ca: true
  system-cert-pool: false
  default-validity: 365
  default-idevid-cn: test-device-id
  sans-include-localhost: true
  require-password: true
  identity:
    - max-path-length: 1
      is-root: true
      key-algorithm: RSA
      key-size: 2048
      keystore-type: software
      keystores:
        software:
          platform-policy: true
      keys:
        - algorithm: RSA
          rsa:
            size: 2048
          signature-algorithm: SHA256-RSA
          hash: SHA-256
          store: software
          password: "123456"
          platform-policy: true
      valid: 50
      subject:
        cn: root-ca.localhost
        organization: Trusted Platform Integration Tests
        country: US
      sans:
        dns:
          - root-ca.localhost
    - key-algorithm: RSA
      key-size: 2048
      keystore-type: software
      keystores:
        software:
          platform-policy: true
      keys:
        - algorithm: RSA
          rsa:
            size: 2048
          signature-algorithm: SHA256-RSA
          hash: SHA-256
          store: software
          password: "123456"
          platform-policy: true
      valid: 10
      subject:
        cn: ca01.localhost
        organization: Trusted Platform Integration Tests
        country: US
      sans:
        dns:
          - ca01.localhost

tpm:
  device: %[4]s
  hash: SHA-256
  ek:
    handle: 0x81010001
    hash: SHA-256
    rsa:
      size: 2048
  ssrk:
    handle: 0x81000001
    rsa:
      size: 2048
  platform-pcr: 23
  platform-pcr-bank: sha256
  platform-srk:
    srk-handle: 0x81000002
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=base64"
    platform-policy: true

vtpm:
  base-dir: %[1]s/vtpm
  pcr-banks:
    - sha256
  ek-algorithm: RSA

argon2:
  memory: 1
  iterations: 1
  parallelism: 1
  saltLen: 16
  keyLen: 32
`
